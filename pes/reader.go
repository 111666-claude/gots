/*
MIT License

Copyright 2016 Comcast Cable Communications Management, LLC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package pes

import (
	"io"

	"github.com/Comcast/gots/v3"
	"github.com/Comcast/gots/v3/packet"
)

// DefaultMaxPESSize is the largest PES packet, in bytes, a Reader will buffer
// when the PES_packet_length field does not bound it. Length 0 is only
// meaningful for video streams, where a PES packet ends at the next payload
// unit start rather than at a declared length, so the reader needs a hard
// limit to keep its memory use bounded.
const DefaultMaxPESSize = 8 << 20 // 8 MiB

// PES is a complete packetized elementary stream packet reassembled from a
// transport stream.
type PES struct {
	// PID is the transport stream PID the PES packet was carried on.
	PID int
	// StreamID is the PES stream_id.
	StreamID uint8
	// PacketStartCodePrefix is the 24-bit packet_start_code_prefix. For a
	// valid PES packet it is always 0x000001.
	PacketStartCodePrefix uint32
	// PacketLength is the PES_packet_length field as read from the PES
	// header. A value of 0 means the PES packet is unbounded (video only).
	PacketLength uint16
	// PTS is the presentation timestamp, valid only when HasPTS is true.
	PTS uint64
	// DTS is the decoding timestamp, valid only when HasDTS is true.
	DTS uint64
	// HasPTS reports whether the PES header carries a PTS.
	HasPTS bool
	// HasDTS reports whether the PES header carries a DTS.
	HasDTS bool
	// DataAligned reports the data_alignment_indicator of the PES header.
	DataAligned bool
	// Data is the elementary stream payload that follows the PES header.
	// It is a copy owned by the caller.
	Data []byte
}

// Reader reassembles PES packets for a single PID from a stream of 188-byte
// transport stream packets.
//
// Packets of other PIDs, including null packets, are ignored, so PES packets
// of different elementary streams may be interleaved freely. A PES packet is
// started by a packet with the payload unit start indicator set and continues
// through the payload of subsequent packets on the same PID. When the PES
// header declares a length, reassembly stops as soon as that many bytes have
// been gathered; otherwise (video PES packets with a length of 0) it ends at
// the next payload unit start or at end of stream.
//
// Continuity counters are enforced for packets with a payload. A packet
// repeating the previous continuity counter is treated as a duplicate and
// dropped; any other gap is reported as gots.ErrPESContinuity and the partial
// PES packet is discarded. Reassembly resumes at the next payload unit start.
// An adaptation field discontinuity indicator disables the continuity check
// for the packet that carries it.
//
// Reader is not safe for concurrent use.
type Reader struct {
	r   io.Reader
	pid int
	max int

	pkt     packet.Packet
	pending *packet.Packet

	// reassembly state
	active      bool
	buf         []byte
	lengthKnown bool
	unbounded   bool
	declared    int // total PES size including the 6 byte prefix; 0 if unbounded

	// continuity state
	haveCC bool
	lastCC uint8
}

// NewReader returns a Reader that reassembles PES packets for pid from r.
// pid must be a valid transport stream PID. The maximum buffered size of an
// unbounded PES packet defaults to DefaultMaxPESSize and may be changed with
// SetMaxPESSize.
func NewReader(r io.Reader, pid int) *Reader {
	return &Reader{
		r:   r,
		pid: pid,
		max: DefaultMaxPESSize,
	}
}

// PID returns the PID the Reader reassembles.
func (r *Reader) PID() int {
	return r.pid
}

// SetMaxPESSize sets the largest PES packet, in bytes, the Reader will
// buffer. Values less than or equal to zero restore DefaultMaxPESSize.
// A PES packet that would exceed the limit is abandoned with
// gots.ErrPESTooLarge, and reassembly resumes at the next payload unit start.
func (r *Reader) SetMaxPESSize(n int) {
	if n <= 0 {
		n = DefaultMaxPESSize
	}
	r.max = n
}

// MaxPESSize returns the current maximum PES packet size the Reader will
// buffer.
func (r *Reader) MaxPESSize() int {
	return r.max
}

// ReadPES returns the next complete PES packet for the reader's PID. It
// returns io.EOF when the stream has ended cleanly. A truncated or otherwise
// invalid PES packet is reported once and dropped; the reader then resumes at
// the next payload unit start, so a following call may succeed.
func (r *Reader) ReadPES() (*PES, error) {
	for {
		var (
			pkt      *packet.Packet
			replayed bool
		)
		if r.pending != nil {
			pkt = r.pending
			r.pending = nil
			replayed = true
		} else if _, err := io.ReadFull(r.r, r.pkt[:]); err != nil {
			return r.handleReadError(err)
		} else {
			pkt = &r.pkt
		}

		p, err := r.handlePacket(pkt, replayed)
		if p != nil || err != nil {
			return p, err
		}
	}
}

// ReadPES reads the next complete PES packet for pid from a transport stream
// reader. It returns io.EOF when the stream ends before or exactly at a PES
// packet boundary.
func ReadPES(r io.Reader, pid int) (*PES, error) {
	return NewReader(r, pid).ReadPES()
}

func (r *Reader) handleReadError(err error) (*PES, error) {
	if err != io.EOF && err != io.ErrUnexpectedEOF {
		r.resetAssembly()
		return nil, err
	}

	if !r.active {
		return nil, err
	}

	if r.unbounded {
		// An unbounded video PES packet is complete at the end of the stream,
		// even though there is no following payload unit start to delimit it.
		return r.finishUnbounded()
	}

	// A length-delimited PES packet that did not reach its declared length
	// before the stream ended is truncated.
	r.resetAssembly()
	return nil, gots.ErrPESTruncated
}

func (r *Reader) handlePacket(pkt *packet.Packet, replayed bool) (*PES, error) {
	if pkt[0] != packet.SyncByte {
		r.resetAssembly()
		return nil, gots.ErrBadSyncByte
	}

	// Other PIDs are ignored entirely; in particular they never take part in
	// the continuity counter of the target PID.
	if pkt.PID() != r.pid {
		return nil, nil
	}

	if err := pkt.CheckErrors(); err != nil {
		r.resetAssembly()
		return nil, err
	}

	// An adaptation field discontinuity indicator resets the continuity
	// baseline even when it arrives on a packet without payload. A replayed
	// packet already consumed it on the first pass.
	if !replayed && r.isDiscontinuous(pkt) {
		r.haveCC = false
	}

	// Packets without payload (adaptation field only) carry no PES data and
	// do not advance the continuity counter.
	if !pkt.HasPayload() {
		return nil, nil
	}

	payload, err := packet.Payload(pkt)
	if err != nil {
		r.resetAssembly()
		return nil, err
	}

	// A replayed payload unit start was already accepted when it was read, so
	// it must not be checked against the continuity counter a second time.
	if !replayed {
		cc := uint8(pkt.ContinuityCounter())
		gap := false
		if r.haveCC {
			switch {
			case cc == r.lastCC:
				// A repeated packet: its payload was already processed.
				return nil, nil
			case cc != (r.lastCC+1)&0x0f:
				gap = true
			}
		}
		r.lastCC = cc
		r.haveCC = true

		pusi := pkt.PayloadUnitStartIndicator()

		// The payload unit start of an unbounded video PES packet is its
		// natural end. Even if the counter jumped, the packet in hand still
		// delimits the previous unit correctly, so the gap must not throw
		// that data away; it is handled by the unit boundary below.
		salvageable := pusi && r.unbounded

		if gap && !salvageable {
			if r.active {
				r.resetAssembly()
				if pusi {
					// The start of the next PES packet is already in hand;
					// replay it so an entire unit is not lost to the counter
					// jump.
					cp := &packet.Packet{}
					*cp = *pkt
					r.pending = cp
				}
				return nil, gots.ErrPESContinuity
			}
			// Nothing was being assembled, so the jump cost no data. This is
			// the normal case when a reader joins a stream mid-unit.
		}
	}

	if !pkt.PayloadUnitStartIndicator() {
		if !r.active {
			// A continuation whose start was before the stream began, or that
			// follows a discarded PES packet, is ignored.
			return nil, nil
		}
		return r.appendPayload(payload)
	}

	// A new payload unit starts here. Complete or discard the previous one
	// first; the current packet is replayed on the next call so its payload is
	// not lost.
	if r.active {
		// A new payload unit starts before the previous PES packet was
		// complete. An unbounded video packet ends exactly here; a packet
		// with a declared length that was not reached is truncated.
		var prev *PES
		prevErr := gots.ErrPESTruncated
		if r.unbounded {
			prev, prevErr = r.finishUnbounded()
		} else {
			r.resetAssembly()
		}

		cp := &packet.Packet{}
		*cp = *pkt
		r.pending = cp
		return prev, prevErr
	}

	r.active = true
	r.buf = r.buf[:0]
	r.lengthKnown = false
	r.unbounded = false
	r.declared = 0

	return r.appendPayload(payload)
}

// isDiscontinuous reports whether the packet carries an adaptation field
// discontinuity indicator. An adaptation field of length zero has no flags.
func (r *Reader) isDiscontinuous(pkt *packet.Packet) bool {
	if !pkt.HasAdaptationField() {
		return false
	}
	afLen := int(pkt[4])
	return afLen > 0 && pkt[5]&0x80 != 0
}

// appendPayload adds payload bytes to the PES packet being assembled and
// returns the completed packet, if any.
func (r *Reader) appendPayload(payload []byte) (*PES, error) {
	n := len(payload)

	if r.declared > 0 {
		// Never buffer past the declared length. Any bytes following the PES
		// packet in the same transport packet cannot start a new PES packet
		// because only a payload unit start may do that.
		if room := r.declared - len(r.buf); n > room {
			n = room
		}
	}

	r.buf = append(r.buf, payload[:n]...)

	if len(r.buf) >= 3 &&
		(r.buf[0] != 0x00 || r.buf[1] != 0x00 || r.buf[2] != 0x01) {
		r.resetAssembly()
		return nil, gots.ErrPESStartCode
	}

	if !r.lengthKnown && len(r.buf) >= 6 {
		r.lengthKnown = true
		packetLength := int(r.buf[4])<<8 | int(r.buf[5])
		if packetLength == 0 {
			// A length of 0 means the PES packet is not length-delimited. This
			// is only legal for video, and such a packet ends at the next
			// payload unit start or at end of stream.
			r.unbounded = true
		} else {
			// PES_packet_length counts every byte after the 16-bit length
			// field, so the total includes the 6 byte prefix.
			r.declared = packetLength + 6
			if r.max > 0 && r.declared > r.max {
				r.resetAssembly()
				return nil, gots.ErrPESTooLarge
			}
		}
	}

	if r.declared > 0 {
		if len(r.buf) > r.declared {
			// The header was only learned after this payload was appended, so
			// trim any bytes that follow the declared end of the PES packet.
			r.buf = r.buf[:r.declared]
		}
		if len(r.buf) == r.declared {
			return r.finishDeclared()
		}
		return nil, nil
	}

	// The PES packet is unbounded, or its length field has not arrived yet in
	// full. The configured limit is the only bound on memory use.
	if r.max > 0 && len(r.buf) > r.max {
		r.resetAssembly()
		return nil, gots.ErrPESTooLarge
	}

	return nil, nil
}

func (r *Reader) finishDeclared() (*PES, error) {
	p, err := buildPES(r.pid, r.buf)
	r.resetAssembly()
	return p, err
}

func (r *Reader) finishUnbounded() (*PES, error) {
	if len(r.buf) < 6 {
		r.resetAssembly()
		return nil, gots.ErrPESTruncated
	}
	p, err := buildPES(r.pid, r.buf)
	r.resetAssembly()
	return p, err
}

func (r *Reader) resetAssembly() {
	r.active = false
	r.buf = r.buf[:0]
	r.lengthKnown = false
	r.unbounded = false
	r.declared = 0
}

// buildPES parses a complete PES packet and copies out its elementary stream
// payload. The returned PES does not alias pesBytes.
func buildPES(pid int, pesBytes []byte) (*PES, error) {
	if len(pesBytes) < 6 {
		return nil, gots.ErrPESInvalidLength
	}
	if pesBytes[0] != 0x00 || pesBytes[1] != 0x00 || pesBytes[2] != 0x01 {
		return nil, gots.ErrPESStartCode
	}

	p := &PES{
		PID:                   pid,
		StreamID:              pesBytes[3],
		PacketStartCodePrefix: uint32(pesBytes[0])<<16 | uint32(pesBytes[1])<<8 | uint32(pesBytes[2]),
		PacketLength:          uint16(pesBytes[4])<<8 | uint16(pesBytes[5]),
	}

	dataStart := 6
	if hasOptionalPESFields(p.StreamID) {
		if len(pesBytes) < 9 {
			return nil, gots.ErrPESInvalidLength
		}

		p.DataAligned = pesBytes[6]&0x04 != 0
		ptsDtsIndicator := pesBytes[7] >> 6
		headerLength := int(pesBytes[8])
		dataStart = 9 + headerLength

		switch ptsDtsIndicator {
		case gots.PTS_DTS_INDICATOR_NONE:
		case gots.PTS_DTS_INDICATOR_ONLY_PTS:
			if headerLength < 5 {
				return nil, gots.ErrPESInvalidLength
			}
		case gots.PTS_DTS_INDICATOR_BOTH:
			if headerLength < 10 {
				return nil, gots.ErrPESInvalidLength
			}
		default: // 01 is reserved
			return nil, gots.ErrPESInvalidLength
		}

		end := dataStart
		if p.PacketLength > 0 {
			// The PES header may not claim more bytes than the declared packet
			// holds. Only the packet length field itself plus its optional
			// fields exist before the data.
			if end > int(p.PacketLength)+6 {
				return nil, gots.ErrPESInvalidLength
			}
		}

		if ptsDtsIndicator == gots.PTS_DTS_INDICATOR_ONLY_PTS ||
			ptsDtsIndicator == gots.PTS_DTS_INDICATOR_BOTH {
			if len(pesBytes) < 14 {
				return nil, gots.ErrPESInvalidLength
			}
			p.PTS = gots.ExtractTime(pesBytes[9:14])
			p.HasPTS = true
		}
		if ptsDtsIndicator == gots.PTS_DTS_INDICATOR_BOTH {
			if len(pesBytes) < 19 {
				return nil, gots.ErrPESInvalidLength
			}
			p.DTS = gots.ExtractTime(pesBytes[14:19])
			p.HasDTS = true
		}
	}

	if dataStart > len(pesBytes) {
		return nil, gots.ErrPESInvalidLength
	}

	p.Data = append([]byte(nil), pesBytes[dataStart:]...)
	if p.Data == nil {
		p.Data = []byte{}
	}
	return p, nil
}

// hasOptionalPESFields reports whether the stream_id carries an optional PES
// header. The stream ids that do not are listed in ISO/IEC 13818-1.
func hasOptionalPESFields(streamID uint8) bool {
	switch streamID {
	case STREAM_ID_PROGRAM_STREAM_MAP,
		STREAM_ID_PADDNG_STREAM,
		STREAM_ID_PRIVATE_STREAM_2,
		STREAM_ID_ECM_STREAM,
		STREAM_ID_EMM_STREAM,
		STREAM_ID_DSM_CC_STREAM,
		STREAM_ID_ITU_T_H222_1_TYPE_E,
		STREAM_ID_PROGRAM_STREAM_DIRECTORY:
		return false
	}
	return true
}
