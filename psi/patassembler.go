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

package psi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/Comcast/gots/v3"
	"github.com/Comcast/gots/v3/packet"
)

// Bounds and fixed sizes of a PAT section per ISO/IEC 13818-1.
const (
	patTableID = 0x00

	// patMinSectionLength is the smallest legal section_length for a PAT:
	// the five fixed header bytes (transport_stream_id through
	// last_section_number) plus the 4-byte CRC32.
	patMinSectionLength uint16 = 9
	// patMaxSectionLength is the section_length ceiling for any PSI section.
	patMaxSectionLength uint16 = 1021
	// patHeaderLen is the section byte offset at which the program loop
	// starts: table_id(1) + section header fields(7).
	patHeaderLen = 8
	// patProgramEntryLen is the size of one program_number/PID loop entry.
	patProgramEntryLen = 4
	// patMaxLastSectionNumber bounds last_section_number and therefore the
	// number of sections in one PAT version.
	patMaxLastSectionNumber = 255
	// patMaxBufferedBytes is the largest amount of section data the
	// assembler will hold at any time (one full-size table).
	patMaxBufferedBytes = (patMaxLastSectionNumber + 1) * (3 + int(patMaxSectionLength))
)

// FullPAT is a Program Association Table that has been reassembled from every
// section of one table version and validated with a CRC32 check per section.
type FullPAT interface {
	PAT
	// VersionNumber returns the table version_number that was assembled.
	VersionNumber() uint8
	// NetworkPID returns the PID carried by the program_number 0 (NIT)
	// entry. The boolean is false when the table has no NIT entry.
	NetworkPID() (int, bool)
}

// PATAssembler reassembles a complete, multi-section PAT from a stream of
// transport packets. It is not safe for concurrent use.
//
// Assembly rules:
//   - Sections may arrive out of order, repeated, or split across any number
//     of PID 0 packets; the pointer_field and 0xFF stuffing are honored.
//   - Only sections with current_next_indicator == 1 are collected.
//   - A result is published only when every section number from 0 through
//     last_section_number of one version_number has been received and every
//     section passes its CRC32 check.
//   - When a section with a new version_number or transport_stream_id
//     arrives, the buffered sections of the previous, superseded version are
//     discarded and assembly restarts (ErrPATVersionMismatch is returned for
//     that packet).
//   - Malformed sections, CRC failures, continuity errors and conflicting
//     program mappings do not corrupt assembly: the offending data is
//     discarded while already collected valid sections are retained, except
//     where the error invalidates the whole table (version switch or
//     conflicting program map).
//   - After a result is published, WritePacket keeps returning
//     gots.ErrAccumulatorDone until Reset is called to arm the next table.
type PATAssembler interface {
	// WritePacket feeds one transport packet. Non-PAT packets and
	// adaptation-field-only PAT packets are ignored. It returns
	// gots.ErrAccumulatorDone once a complete table has been published;
	// recoverable stream errors (see gots PAT/Continuity errors) may be
	// returned while assembly continues.
	WritePacket(pkt *packet.Packet) (int, error)
	// Result returns the completed PAT, or nil while assembly is incomplete.
	Result() FullPAT
	// Reset clears all state, including any published result, so a new table
	// (for example a new PAT version) can be assembled.
	Reset()
}

type fullPAT struct {
	version    uint8
	programs   map[int]int
	networkPID int
	hasNetwork bool
}

func (p *fullPAT) NumPrograms() int {
	return len(p.programs)
}

func (p *fullPAT) ProgramMap() map[int]int {
	m := make(map[int]int, len(p.programs))
	for programNum, pid := range p.programs {
		m[programNum] = pid
	}
	return m
}

func (p *fullPAT) SPTSpmtPID() (int, error) {
	if len(p.programs) > 1 {
		return 0, errors.New("Not a single program transport stream")
	}
	for _, pid := range p.programs {
		return pid, nil
	}
	return 0, errors.New("No programs in transport stream")
}

func (p *fullPAT) VersionNumber() uint8 {
	return p.version
}

func (p *fullPAT) NetworkPID() (int, bool) {
	return p.networkPID, p.hasNetwork
}

type patAssembler struct {
	// continuity counter tracking for PID 0 packets carrying a payload
	haveCC bool
	cc     uint8

	// table currently being assembled
	version     uint8
	tsid        uint16
	lastSection int
	sections    map[int][]byte
	// buffered counts every section byte held in sections and sectionBuf.
	buffered int

	// section currently being filled across packets
	sectionBuf []byte
	sectionLen int

	// seen is true once a structurally valid PAT table_id section was
	// observed, even if it later failed CRC; it distinguishes an incomplete
	// table from a stream containing no PAT at all.
	seen   bool
	result FullPAT
}

// NewPATAssembler creates a PATAssembler ready to receive packets.
func NewPATAssembler() PATAssembler {
	return &patAssembler{sections: make(map[int][]byte)}
}

func (a *patAssembler) WritePacket(pkt *packet.Packet) (int, error) {
	if !packet.IsPat(pkt) {
		return packet.PacketSize, nil
	}
	if a.result != nil {
		return packet.PacketSize, gots.ErrAccumulatorDone
	}
	// Adaptation-field-only packets carry no bytes and do not increment the
	// continuity counter.
	if !packet.ContainsPayload(pkt) {
		return packet.PacketSize, nil
	}

	nextCC := packet.ContinuityCounter(pkt)
	var ccErr error
	if a.haveCC {
		switch {
		case nextCC == a.cc:
			// Repeated packet: same payload, safe to ignore.
			return packet.PacketSize, nil
		case nextCC != (a.cc+1)&0x0f:
			// Packets were lost: any section spanning the gap cannot be
			// completed; drop only the partial section. Collected sections
			// remain usable for retransmission. The current packet is still
			// parsed below (a PUSI may begin a complete new section); the
			// continuity error is reported alongside any later result.
			a.dropPartial()
			ccErr = gots.ErrContinuityError
		}
	}
	a.cc = nextCC
	a.haveCC = true

	pay, err := packet.Payload(pkt)
	if err != nil {
		return packet.PacketSize, err
	}
	if packet.PayloadUnitStartIndicator(pkt) {
		err = a.handlePayloadStart(pay)
	} else {
		err = a.consume(pay)
	}
	if err != nil {
		return packet.PacketSize, err
	}
	if a.result != nil {
		return packet.PacketSize, gots.ErrAccumulatorDone
	}
	if ccErr != nil {
		return packet.PacketSize, ccErr
	}
	return packet.PacketSize, nil
}

func (a *patAssembler) Result() FullPAT {
	return a.result
}

func (a *patAssembler) Reset() {
	a.haveCC = false
	a.cc = 0
	a.version = 0
	a.tsid = 0
	a.lastSection = 0
	a.sections = make(map[int][]byte)
	a.buffered = 0
	a.sectionBuf = nil
	a.sectionLen = 0
	a.seen = false
	a.result = nil
}

// handlePayloadStart processes a payload with a payload_unit_start_indicator.
// The first byte is the pointer_field: it marks the end of any section that
// was continued from earlier packets, after which a new section begins.
func (a *patAssembler) handlePayloadStart(pay []byte) error {
	if len(pay) == 0 {
		return gots.ErrInvalidPATSection
	}
	pointer := int(pay[0])
	// A new section must start somewhere after the pointer field.
	if 1+pointer >= len(pay) {
		a.dropPartial()
		return gots.ErrInvalidPATSection
	}
	if pointer > 0 {
		tail := pay[1 : 1+pointer]
		if a.sectionBuf != nil {
			// A PUSI also terminates the section carried over from earlier
			// packets. Its error does not stop parsing the new section that
			// begins after the pointer bytes; the first error is reported.
			if err := a.consume(tail); err != nil {
				// Release anything the failed section still held so its
				// buffered bytes are accounted for before restarting.
				a.dropPartial()
				if err2 := a.consume(pay[1+pointer:]); err2 != nil {
					return err2
				}
				return err
			}
		}
	}
	// A section boundary starts here. If a previous section was still open
	// it cannot have been completed, so release its partial bytes first.
	a.dropPartial()
	return a.consume(pay[1+pointer:])
}

// consume appends payload bytes to the section under construction and
// finalizes sections as their section_length is reached. Back-to-back
// sections in one payload and 0xFF stuffing are supported.
func (a *patAssembler) consume(data []byte) error {
	for len(data) > 0 {
		if a.sectionBuf == nil {
			if data[0] == 0xFF {
				// Stuffing between sections or after the final section.
				data = data[1:]
				continue
			}
			// Capacity exactly covers the header; it grows once the
			// section length is known, so len() always tracks buffered bytes.
			a.sectionBuf = make([]byte, 0, 3)
		}

		// Accumulate the three header bytes needed to read section_length.
		if a.sectionLen == 0 {
			take := 3 - len(a.sectionBuf)
			if take > len(data) {
				take = len(data)
			}
			a.sectionBuf = append(a.sectionBuf, data[:take]...)
			a.buffered += take
			data = data[take:]
			if a.buffered > patMaxBufferedBytes {
				a.dropPartial()
				return gots.ErrPATBufferLimit
			}
			if len(a.sectionBuf) < 3 {
				return nil
			}
			sl := sectionLength(a.sectionBuf)
			if sl < patMinSectionLength || sl > patMaxSectionLength {
				a.dropPartial()
				return gots.ErrInvalidPATSection
			}
			a.sectionLen = 3 + int(sl)
			// The section may finish entirely within the remaining bytes of
			// this payload; fall through rather than waiting for more packets.
		}

		take := a.sectionLen - len(a.sectionBuf)
		if take > len(data) {
			take = len(data)
		}
		a.sectionBuf = append(a.sectionBuf, data[:take]...)
		a.buffered += take
		data = data[take:]
		if a.buffered > patMaxBufferedBytes {
			a.dropPartial()
			return gots.ErrPATBufferLimit
		}

		if len(a.sectionBuf) == a.sectionLen {
			if err := a.finalizeSection(); err != nil {
				return err
			}
			// Continue parsing any back-to-back sections or stuffing that
			// remain in this payload.
		}
	}
	return nil
}

// finalizeSection validates a fully accumulated section and, when valid,
// merges it into the table version currently being assembled.
func (a *patAssembler) finalizeSection() error {
	sec := a.sectionBuf
	a.sectionBuf = nil
	a.sectionLen = 0

	if tableID(sec) != patTableID || !sectionSyntaxIndicator(sec) {
		a.buffered -= len(sec)
		return gots.ErrInvalidPATSection
	}
	sectionNumber := int(sec[6])
	lastSection := int(sec[7])
	if sectionNumber > lastSection || lastSection > patMaxLastSectionNumber {
		a.buffered -= len(sec)
		return gots.ErrInvalidPATSection
	}
	a.seen = true

	version, cni, err := tableVersionAndCNI(sec)
	if err != nil {
		a.buffered -= len(sec)
		return gots.ErrInvalidPATSection
	}

	storedCRC := binary.BigEndian.Uint32(sec[len(sec)-4:])
	calcCRC := binary.BigEndian.Uint32(gots.ComputeCRC(sec[:len(sec)-4]))
	if storedCRC != calcCRC {
		a.buffered -= len(sec)
		return gots.ErrPATCRC
	}

	// Sections describing a not-yet-current table are not assembled.
	if !cni {
		a.buffered -= len(sec)
		return nil
	}

	tsid := binary.BigEndian.Uint16(sec[3:5])
	if len(a.sections) == 0 {
		a.version = version
		a.tsid = tsid
		a.lastSection = lastSection
	} else if version != a.version || tsid != a.tsid {
		// Version switch: discard every section of the superseded version
		// and restart assembly with the newly received version.
		a.resetTable()
		a.version = version
		a.tsid = tsid
		a.lastSection = lastSection
		cp := make([]byte, len(sec))
		copy(cp, sec)
		a.buffered = len(sec)
		a.sections[sectionNumber] = cp
		return gots.ErrPATVersionMismatch
	} else if lastSection != a.lastSection {
		// Sections of one table must agree on last_section_number.
		a.buffered -= len(sec)
		return gots.ErrInvalidPATSection
	}

	if existing, ok := a.sections[sectionNumber]; ok {
		if !bytes.Equal(existing, sec) {
			a.buffered -= len(sec)
			return gots.ErrInvalidPATSection
		}
		// Identical retransmission: keep the first copy, no double counting.
		a.buffered -= len(sec)
		return nil
	}

	cp := make([]byte, len(sec))
	copy(cp, sec)
	a.sections[sectionNumber] = cp

	if len(a.sections) == a.lastSection+1 {
		return a.publish()
	}
	return nil
}

// publish merges the collected, individually validated sections in section
// order and builds the resulting FullPAT. Conflicting program mappings
// invalidate the whole table.
func (a *patAssembler) publish() error {
	programs := make(map[int]int)
	networkPID := 0
	hasNetwork := false

	for i := 0; i <= a.lastSection; i++ {
		sec := a.sections[i]
		loopEnd := 3 + int(sectionLength(sec)) - 4 // exclude CRC32
		for off := patHeaderLen; off+patProgramEntryLen <= loopEnd; off += patProgramEntryLen {
			programNumber := int(binary.BigEndian.Uint16(sec[off : off+2]))
			pid := int(binary.BigEndian.Uint16(sec[off+2:off+4])) & 0x1fff

			if programNumber == 0 {
				if hasNetwork && networkPID != pid {
					a.resetTable()
					return gots.ErrPATProgramConflict
				}
				networkPID = pid
				hasNetwork = true
				continue
			}
			if existing, ok := programs[programNumber]; ok && existing != pid {
				a.resetTable()
				return gots.ErrPATProgramConflict
			}
			programs[programNumber] = pid
		}
	}

	a.result = &fullPAT{
		version:    a.version,
		programs:   programs,
		networkPID: networkPID,
		hasNetwork: hasNetwork,
	}
	// The result owns the merged map; release the cached section bytes.
	a.sections = make(map[int][]byte)
	a.buffered = 0
	return nil
}

// dropPartial discards a section that was being filled across packets, for
// example after a continuity gap or malformed header. Collected sections are
// retained.
func (a *patAssembler) dropPartial() {
	if a.sectionBuf != nil {
		a.buffered -= len(a.sectionBuf)
	}
	a.sectionBuf = nil
	a.sectionLen = 0
}

// resetTable discards every buffered section of the table currently being
// assembled. Continuity-counter state is intentionally preserved.
func (a *patAssembler) resetTable() {
	a.sections = make(map[int][]byte)
	a.buffered = 0
	a.lastSection = 0
}

// ReadFullPAT reads transport packets from r until a complete PAT is
// reassembled: all sections numbered 0 through last_section_number, belonging
// to one version_number, each with a valid CRC32. It returns the merged
// program-number to PMT-PID mapping, or gots.ErrPATNotFound when the stream
// contains no parseable PAT, gots.ErrPATIncomplete when PAT sections were
// observed but the stream ended before the table was complete, and any other
// reader error encountered.
//
// The legacy ReadPAT entry point, which returns the first PAT packet without
// waiting for the full table, is unchanged.
func ReadFullPAT(r io.Reader) (FullPAT, error) {
	a := &patAssembler{sections: make(map[int][]byte)}
	var pkt packet.Packet
	for {
		if _, err := io.ReadFull(r, pkt[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, err
		}
		if _, err := a.WritePacket(&pkt); err == gots.ErrAccumulatorDone {
			return a.Result(), nil
		}
	}
	if !a.seen {
		return nil, gots.ErrPATNotFound
	}
	return nil, gots.ErrPATIncomplete
}
