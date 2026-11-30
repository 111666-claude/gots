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

package packet

import (
	"io"

	"github.com/Comcast/gots/v2"
)

const (
	// M2TSPrefixSize is the size of the prefix prepended to each packet in
	// M2TS (Blu-ray) streams.
	M2TSPrefixSize = 4
	// RSTrailerSize is the size of the trailer appended to each packet in
	// RS-FEC protected streams.
	RSTrailerSize = 16
	// M2TSPacketSize is the on-the-wire size of an M2TS packet
	// (4-byte prefix + 188-byte TS packet).
	M2TSPacketSize = M2TSPrefixSize + PacketSize
	// RSPacketSize is the on-the-wire size of a TS packet carrying a
	// 16-byte trailer (e.g. Reed-Solomon FEC parity).
	RSPacketSize = PacketSize + RSTrailerSize
)

// PacketFormat selects the on-the-wire framing of transport stream packets.
type PacketFormat int

const (
	// FormatTS is raw 188-byte MPEG-TS packets.
	FormatTS PacketFormat = iota
	// FormatM2TS is 192-byte packets: a 4-byte prefix (e.g. a Blu-ray
	// arrival timestamp) followed by a 188-byte MPEG-TS packet.
	FormatM2TS
	// FormatRS is 204-byte packets: a 188-byte MPEG-TS packet followed by
	// a 16-byte trailer (e.g. Reed-Solomon FEC parity).
	FormatRS
)

// Reader reads transport stream packets from an io.Reader using an explicit
// packet framing, normalizing 188, 192 (M2TS) and 204 (RS-FEC) byte
// framings to raw 188-byte packets.
//
// The Reader trusts the fixed frame size of the selected format: packet
// boundaries are determined by frame alignment alone, never by scanning the
// stream for sync bytes, so a 0x47 byte inside a payload or trailer is
// never mistaken for a packet header.
type Reader struct {
	r          io.Reader
	frame      []byte
	syncOffset int
	prefix     [M2TSPrefixSize]byte
}

// NewReader returns a Reader that reads packets of the given format from r.
// It returns gots.ErrInvalidPacketFormat if the format is not one of
// FormatTS, FormatM2TS or FormatRS.
func NewReader(r io.Reader, format PacketFormat) (*Reader, error) {
	var frameSize, syncOffset int
	switch format {
	case FormatTS:
		frameSize, syncOffset = PacketSize, 0
	case FormatM2TS:
		frameSize, syncOffset = M2TSPacketSize, M2TSPrefixSize
	case FormatRS:
		frameSize, syncOffset = RSPacketSize, 0
	default:
		return nil, gots.ErrInvalidPacketFormat
	}
	return &Reader{
		r:          r,
		frame:      make([]byte, frameSize),
		syncOffset: syncOffset,
	}, nil
}

// ReadPacket reads exactly one framed packet from the underlying reader and
// stores the normalized 188-byte TS packet in pkt. Any M2TS prefix is
// available via Prefix; any trailer bytes are discarded and never enter the
// packet payload.
//
// ReadPacket returns io.EOF when the stream ends cleanly on a packet
// boundary and io.ErrUnexpectedEOF when the stream ends mid-packet. If the
// sync byte of the frame is not valid, gots.ErrBadSyncByte is returned and
// the offending frame is consumed.
func (r *Reader) ReadPacket(pkt *Packet) error {
	if _, err := io.ReadFull(r.r, r.frame); err != nil {
		return err
	}
	if r.frame[r.syncOffset] != SyncByte {
		return gots.ErrBadSyncByte
	}
	if r.syncOffset != 0 {
		copy(r.prefix[:], r.frame[:M2TSPrefixSize])
	}
	copy(pkt[:], r.frame[r.syncOffset:r.syncOffset+PacketSize])
	return nil
}

// Prefix returns the 4-byte M2TS prefix of the most recently read packet.
// It is the zero value for formats without a prefix and before the first
// successful read.
func (r *Reader) Prefix() [M2TSPrefixSize]byte {
	return r.prefix
}
