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
	"errors"
	"reflect"
	"testing"

	"github.com/Comcast/gots/v3"
	"github.com/Comcast/gots/v3/packet"
)

// --- synthetic TS / PAT sample builders -----------------------------------

// buildPATSection creates one valid, CRC-protected PAT section. programs maps
// program_number (0 = NIT) to its PID.
func buildPATSection(version uint8, sectionNumber, lastSection int, tsid uint16, programs map[int]int) []byte {
	sectionLength := 5 + 4 + len(programs)*patProgramEntryLen // fixed header + CRC + loop
	sec := make([]byte, 3+sectionLength)
	sec[0] = patTableID
	sec[1] = 0xB0 | byte(sectionLength>>8)
	sec[2] = byte(sectionLength)
	sec[3] = byte(tsid >> 8)
	sec[4] = byte(tsid)
	sec[5] = 0xC1 | (version << 1) // reserved bits set, current_next=1
	sec[6] = byte(sectionNumber)
	sec[7] = byte(lastSection)
	off := patHeaderLen
	for pn, pid := range programs {
		sec[off] = byte(pn >> 8)
		sec[off+1] = byte(pn)
		sec[off+2] = 0xE0 | byte(pid>>8)
		sec[off+3] = byte(pid)
		off += patProgramEntryLen
	}
	copy(sec[off:], gots.ComputeCRC(sec[:off]))
	return sec
}

// tsStreamBuilder emits 188-byte packets on a single running continuity
// counter. Payloads are padded with 0xFF stuffing.
type tsStreamBuilder struct {
	packets []*packet.Packet
	cc      uint8
}

func (b *tsStreamBuilder) emit(pusi bool, payload []byte) *packet.Packet {
	var pkt packet.Packet
	pkt[0] = packet.SyncByte
	if pusi {
		pkt[1] = 0x40 // payload_unit_start_indicator, PID 0
	}
	pkt[2] = 0x00                 // PID 0 low byte
	pkt[3] = 0x10 | (b.cc & 0x0f) // adaptation field control: payload only
	b.cc = (b.cc + 1) & 0x0f
	copy(pkt[4:], payload)
	for i := 4 + len(payload); i < packet.PacketSize; i++ {
		pkt[i] = 0xFF
	}
	b.packets = append(b.packets, &pkt)
	return &pkt
}

// pushSection packetizes one section. splitAfter == 0 puts the whole section
// (preceded by a zero pointer field) into one PUSI packet. A positive
// splitAfter splits the section across a PUSI packet and one or more
// continuation packets, exercising cross-packet assembly. Payloads are
// consecutive section bytes; only the final packet is padded with 0xFF.
func (b *tsStreamBuilder) pushSection(sec []byte, splitAfter int) {
	if splitAfter <= 0 {
		b.emit(true, append([]byte{0}, sec...))
		return
	}
	if splitAfter > len(sec) {
		splitAfter = len(sec)
	}
	// PUSI packet holds the pointer field plus exactly splitAfter section
	// bytes. If it is not full it is padded; continuation packets then carry
	// the rest of the section in consecutive payloads.
	b.emit(true, append([]byte{0}, sec[:splitAfter]...))
	rest := sec[splitAfter:]
	for len(rest) > 0 {
		chunk := rest
		if len(chunk) > 184 {
			chunk = chunk[:184]
		}
		b.emit(false, chunk)
		rest = rest[len(chunk):]
	}
}

// pushSectionSplit packetizes one section across a fully used PUSI packet
// (pointer field + 183 section bytes) and one continuation packet, matching
// how a section longer than 183 bytes is carried in a real transport stream.
// It panics if the section is too short to fill the first packet.
func (b *tsStreamBuilder) pushSectionSplit(sec []byte) {
	if len(sec) <= 183 {
		panic("pushSectionSplit requires a section longer than 183 bytes")
	}
	b.emit(true, append([]byte{0}, sec[:183]...))
	b.emit(false, sec[183:])
}

// pushRaw appends a fully formed packet (for corruption/duplicate injection).
func (b *tsStreamBuilder) pushRaw(pkt *packet.Packet) {
	cp := *pkt
	b.packets = append(b.packets, &cp)
}

// pushNonPAT emits a packet on a different PID; assemblers must ignore it,
// and it does not participate in the PAT continuity counter.
func (b *tsStreamBuilder) pushNonPAT(pid int) {
	var pkt packet.Packet
	pkt[0] = packet.SyncByte
	pkt[1] = byte(pid >> 8)
	pkt[2] = byte(pid)
	pkt[3] = 0x10 // payload only; no PAT continuity counter contribution
	b.packets = append(b.packets, &pkt)
}

// pushAdaptationOnly emits an AFC=0b10 PAT packet that carries no payload.
func (b *tsStreamBuilder) pushAdaptationOnly() {
	var pkt packet.Packet
	pkt[0] = packet.SyncByte
	pkt[2] = 0x00
	pkt[3] = 0x20 | (b.cc & 0x0f)
	// Adaptation-field-only packets do not increment the continuity counter.
	b.packets = append(b.packets, &pkt)
}

func feed(t *testing.T, a PATAssembler, pkts []*packet.Packet) error {
	t.Helper()
	var lastErr error
	for _, p := range pkts {
		if _, err := a.WritePacket(p); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// --- tests ----------------------------------------------------------------

func twoProgramSections(version uint8) ([]byte, []byte) {
	sec0 := buildPATSection(version, 0, 1, 1, map[int]int{1: 100})
	sec1 := buildPATSection(version, 1, 1, 1, map[int]int{2: 200})
	return sec0, sec1
}

func TestPATAssemblerTwoSectionsInOrder(t *testing.T) {
	sec0, sec1 := twoProgramSections(7)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected ErrAccumulatorDone on complete table, got %v", err)
	}
	fp := a.Result()
	if fp == nil {
		t.Fatal("expected published result")
	}
	if fp.VersionNumber() != 7 {
		t.Errorf("version: got %d want 7", fp.VersionNumber())
	}
	want := map[int]int{1: 100, 2: 200}
	if got := fp.ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
	if fp.NumPrograms() != 2 {
		t.Errorf("NumPrograms: got %d want 2", fp.NumPrograms())
	}
	if _, err := fp.SPTSpmtPID(); err == nil {
		t.Error("SPTSpmtPID should error on an MPTS PAT")
	}
}

func TestPATAssemblerPublishesOnlyWhenComplete(t *testing.T) {
	sec0, sec1 := twoProgramSections(1)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)

	a := NewPATAssembler()
	if err := feed(t, a, b.packets); err != nil {
		t.Fatalf("unexpected error after first section: %v", err)
	}
	if a.Result() != nil {
		t.Fatal("must not publish with only one of two sections")
	}

	b.pushSection(sec1, 0)
	if _, err := a.WritePacket(b.packets[len(b.packets)-1]); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected done on second section, got %v", err)
	}
	if a.Result() == nil {
		t.Fatal("expected result after both sections")
	}
}

func TestPATAssemblerSectionsOutOfOrder(t *testing.T) {
	sec0, sec1 := twoProgramSections(3)
	b := &tsStreamBuilder{}
	b.pushSection(sec1, 0) // section 1 first
	b.pushSection(sec0, 0) // then section 0

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected completion with out-of-order sections, got %v", err)
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerDuplicateSection(t *testing.T) {
	sec0, sec1 := twoProgramSections(2)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	b.pushSection(sec0, 0) // retransmission of section 0
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("duplicate section should be tolerated, got %v", err)
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerConflictSameSectionNumber(t *testing.T) {
	sec0, sec1 := twoProgramSections(2)
	rogue := buildPATSection(2, 0, 1, 1, map[int]int{9: 999})
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	b.pushSection(rogue, 0) // same section number 0, different content
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	// The rogue section is rejected on its own packet; the valid sections
	// still complete the table without being corrupted.
	var sawInvalid bool
	for i, p := range b.packets {
		_, err := a.WritePacket(p)
		if i == 1 && !errors.Is(err, gots.ErrInvalidPATSection) {
			t.Fatalf("rogue section: expected ErrInvalidPATSection, got %v", err)
		}
		if errors.Is(err, gots.ErrInvalidPATSection) {
			sawInvalid = true
		}
	}
	if !sawInvalid {
		t.Fatal("expected the conflicting section to be rejected")
	}
	if a.Result() == nil {
		t.Fatal("valid sections should still complete the table")
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerVersionSwitchDiscardsOldTable(t *testing.T) {
	v1sec0, v1sec1 := twoProgramSections(1)
	v2sec0 := buildPATSection(2, 0, 1, 1, map[int]int{1: 100})
	v2sec1 := buildPATSection(2, 1, 1, 1, map[int]int{2: 200})

	b := &tsStreamBuilder{}
	b.pushSection(v1sec0, 0) // incomplete version 1
	b.pushSection(v2sec0, 0) // version 2 starts: v1 must be dropped
	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrPATVersionMismatch) {
		t.Fatalf("expected ErrPATVersionMismatch, got %v", err)
	}
	if a.Result() != nil {
		t.Fatal("no result expected mid-table")
	}

	// A retransmitted v1 section now belongs to the superseded version and
	// triggers another switch rather than completing the old table.
	b2 := &tsStreamBuilder{cc: 2}
	b2.pushSection(v1sec1, 0)
	err = feed(t, a, b2.packets)
	if !errors.Is(err, gots.ErrPATVersionMismatch) {
		t.Fatalf("expected ErrPATVersionMismatch for retransmitted old version, got %v", err)
	}

	b3 := &tsStreamBuilder{cc: 3}
	b3.pushSection(v2sec0, 0)
	b3.pushSection(v2sec1, 0)
	err = feed(t, a, b3.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("version 2 table should complete, got %v", err)
	}
	if got := a.Result().VersionNumber(); got != 2 {
		t.Errorf("version: got %d want 2", got)
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerVersionMixedThenReassemble(t *testing.T) {
	v1sec0, v1sec1 := twoProgramSections(1)
	v2sec0 := buildPATSection(2, 0, 0, 1, map[int]int{5: 555})

	b := &tsStreamBuilder{}
	b.pushSection(v1sec0, 0)
	b.pushSection(v2sec0, 0) // switch before v1 completes
	b.pushSection(v1sec1, 0) // this belongs to v1 again, switches back

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrPATVersionMismatch) {
		t.Fatalf("expected version mismatch, got %v", err)
	}
	// v1sec1 is now section 1 of a fresh v1 table; section 0 is still missing.
	if a.Result() != nil {
		t.Fatal("must not publish an incomplete re-assembled table")
	}

	b2 := &tsStreamBuilder{cc: 3}
	b2.pushSection(v1sec0, 0)
	err = feed(t, a, b2.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("retransmitted section 0 should complete v1, got %v", err)
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerBadCRCRejectsSection(t *testing.T) {
	sec0, sec1 := twoProgramSections(4)
	bad := make([]byte, len(sec0))
	copy(bad, sec0)
	bad[10] ^= 0xFF // corrupt a program loop byte; CRC now mismatches

	b := &tsStreamBuilder{}
	b.pushSection(bad, 0)
	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrPATCRC) {
		t.Fatalf("expected ErrPATCRC, got %v", err)
	}
	if a.Result() != nil {
		t.Fatal("corrupt section must not be published")
	}

	// Good retransmission plus section 1 completes the table.
	b2 := &tsStreamBuilder{cc: 1}
	b2.pushSection(sec0, 0)
	b2.pushSection(sec1, 0)
	err = feed(t, a, b2.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected completion after good retransmission, got %v", err)
	}
}

func TestPATAssemblerContinuityError(t *testing.T) {
	// A large section 0 split across two full packets, plus section 1, so a
	// genuine continuation packet can be lost.
	programs0 := map[int]int{}
	for i := 1; i <= 43; i++ {
		programs0[i] = 0x100 + i
	}
	// 43 programs make section 0 184 bytes: it cannot fit in one PUSI
	// payload (pointer field + section) and therefore spans two packets.
	sec0 := buildPATSection(5, 0, 1, 1, programs0)
	sec1 := buildPATSection(5, 1, 1, 1, map[int]int{44: 0x12c})
	if len(sec0) <= 183 {
		t.Fatalf("setup: section 0 must span two packets, got %d", len(sec0))
	}

	b := &tsStreamBuilder{}
	b.pushSectionSplit(sec0) // cc 0 (PUSI, 183 section bytes), cc 1 (continuation)
	keep := b.packets

	// Drop the continuation packet (cc 1): a later packet jumps the counter
	// from 0 to 2 while carrying section 1.
	gapStream := &tsStreamBuilder{cc: 2}
	gapStream.pushSection(sec1, 0) // cc 2
	stream := []*packet.Packet{keep[0], gapStream.packets[0]}

	a := NewPATAssembler()
	err := feed(t, a, stream)
	if !errors.Is(err, gots.ErrContinuityError) {
		t.Fatalf("expected ErrContinuityError, got %v", err)
	}
	// The packet that signaled the gap still contains a complete, valid
	// section 1, which the assembler retains independently of the gap.
	if a.Result() != nil {
		t.Fatal("gap must prevent publishing an incomplete table")
	}

	// Retransmit section 0 across two packets with a fresh, contiguous
	// continuity counter; section 1 is already collected, so this completes.
	b2 := &tsStreamBuilder{cc: 0x03}
	b2.pushSectionSplit(sec0) // cc 3, 4
	err = feed(t, a, b2.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected completion after retransmission, got %v", err)
	}
	want := map[int]int{}
	for i := 1; i <= 43; i++ {
		want[i] = 0x100 + i
	}
	want[44] = 0x12c
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map mismatch: got %d entries want %d", len(got), len(want))
	}
}

func TestPATAssemblerRepeatedPacketIsIgnored(t *testing.T) {
	sec0, sec1 := twoProgramSections(0)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	// Re-emit the exact previous packet, keeping the same continuity counter.
	dup := *b.packets[0]
	b.pushRaw(&dup)
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("duplicated packet should be ignored, got %v", err)
	}
	want := map[int]int{1: 100, 2: 200}
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestPATAssemblerProgramNumberConflictAcrossSections(t *testing.T) {
	sec0 := buildPATSection(6, 0, 1, 1, map[int]int{1: 100})
	// Section 1 redefines program 1 with a different PID.
	sec1 := buildPATSection(6, 1, 1, 1, map[int]int{1: 333, 2: 200})
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrPATProgramConflict) {
		t.Fatalf("expected ErrPATProgramConflict, got %v", err)
	}
	if a.Result() != nil {
		t.Fatal("conflicting program mappings must not be published")
	}
}

func TestPATAssemblerNITAndNetworkPID(t *testing.T) {
	sec0 := buildPATSection(0, 0, 0, 0x0001, map[int]int{0: 0x10, 1: 0x100})
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("single section should complete, got %v", err)
	}
	fp := a.Result()
	if got := fp.ProgramMap(); !reflect.DeepEqual(got, map[int]int{1: 0x100}) {
		t.Errorf("program map must exclude NIT entry, got %v", got)
	}
	npid, ok := fp.NetworkPID()
	if !ok || npid != 0x10 {
		t.Errorf("network PID: got (%d,%v) want (0x10,true)", npid, ok)
	}
	if pid, err := fp.SPTSpmtPID(); err != nil || pid != 0x100 {
		t.Errorf("SPTSpmtPID: got (%d,%v) want 0x100,nil", pid, err)
	}
}

func TestPATAssemblerCrossPacketAndPointerField(t *testing.T) {
	// A large section 0 spanning two full packets, plus a normal section 1.
	programs0 := map[int]int{0: 0x10}
	for i := 1; i <= 44; i++ {
		programs0[i] = 0x100 + i
	}
	sec0 := buildPATSection(8, 0, 1, 1, programs0) // 9 + 45*4 = 189 bytes
	sec1 := buildPATSection(8, 1, 1, 1, map[int]int{45: 0x12d})
	if len(sec0) <= 183 {
		t.Fatalf("test setup: section 0 must exceed one payload, got %d", len(sec0))
	}

	b := &tsStreamBuilder{}
	b.pushSectionSplit(sec0)
	if len(b.packets) != 2 {
		t.Fatalf("setup: expected 2 packets for split section, got %d", len(b.packets))
	}
	a := NewPATAssembler()
	if err := feed(t, a, b.packets); err != nil {
		t.Fatalf("unexpected error assembling split section: %v", err)
	}
	if a.Result() != nil {
		t.Fatal("section 1 still missing")
	}

	// Section 1 arrives in a PUSI packet whose pointer field carries a few
	// bytes of stuffing (non-zero pointer field handling).
	payload := make([]byte, 0, 1+3+len(sec1))
	payload = append(payload, 3) // pointer field
	payload = append(payload, 0xFF, 0xFF, 0xFF)
	payload = append(payload, sec1...)
	b2 := &tsStreamBuilder{cc: b.cc}
	b2.emit(true, payload)
	if err := feed(t, a, b2.packets); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected completion across pointer field, got %v", err)
	}
	want := map[int]int{}
	for i := 1; i <= 44; i++ {
		want[i] = 0x100 + i
	}
	want[45] = 0x12d
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map mismatch: got %d entries want %d", len(got), len(want))
	}
	if npid, ok := a.Result().NetworkPID(); !ok || npid != 0x10 {
		t.Errorf("network PID: got (%d,%v) want (0x10,true)", npid, ok)
	}
}

func TestPATAssemblerPointerFieldCompletesPreviousSection(t *testing.T) {
	// A large section 0 that cannot fit in one PUSI packet: its final bytes
	// are carried in the pointer-field region of section 1's PUSI packet.
	programs0 := map[int]int{}
	for i := 1; i <= 44; i++ {
		programs0[i] = 0x100 + i
	}
	sec0 := buildPATSection(9, 0, 1, 1, programs0) // total: 3 header + (9 + 44*4) = 188 bytes
	sec1 := buildPATSection(9, 1, 1, 1, map[int]int{45: 0x12d})
	if len(sec0) != 188 {
		t.Fatalf("setup: expected 188-byte section, got %d", len(sec0))
	}

	// First PUSI packet holds 183 of the 185 section bytes; the remaining
	// 2 are delivered through the next packet's pointer field.
	b := &tsStreamBuilder{}
	b.emit(true, append([]byte{0}, sec0[:183]...))
	tail := sec0[183:]
	payload := make([]byte, 0, 1+len(tail)+len(sec1))
	payload = append(payload, byte(len(tail)))
	payload = append(payload, tail...)
	payload = append(payload, sec1...)
	b.emit(true, payload)

	a := NewPATAssembler()
	if err := feed(t, a, b.packets); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("pointer field should complete prior section and start next, got %v", err)
	}
	want := map[int]int{}
	for i := 1; i <= 44; i++ {
		want[i] = 0x100 + i
	}
	want[45] = 0x12d
	if got := a.Result().ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map mismatch: got %d entries want %d", len(got), len(want))
	}
}

func TestPATAssemblerIgnoresNonPATAndAdaptationOnly(t *testing.T) {
	sec0, sec1 := twoProgramSections(0)
	b := &tsStreamBuilder{}
	b.pushNonPAT(0x100)
	b.pushAdaptationOnly()
	b.pushSection(sec0, 0)
	b.pushNonPAT(0x200)
	b.pushSection(sec1, 0)

	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("non-PAT traffic must be ignored, got %v", err)
	}
}

func TestPATAssemblerIgnoresNextTable(t *testing.T) {
	// current_next_indicator == 0 sections must not be assembled.
	notCurrent := buildPATSection(1, 0, 0, 1, map[int]int{1: 100})
	notCurrent[5] &^= 0x01
	// Recompute CRC after the byte change.
	sl := sectionLength(notCurrent)
	copy(notCurrent[3+sl-4:], gots.ComputeCRC(notCurrent[:3+sl-4]))

	b := &tsStreamBuilder{}
	b.pushSection(notCurrent, 0)
	a := NewPATAssembler()
	if err := feed(t, a, b.packets); err != nil {
		t.Fatalf("not-current section should be silently skipped, got %v", err)
	}
	if a.Result() != nil {
		t.Fatal("not-current section must not publish")
	}
}

func TestPATAssemblerInvalidSectionNumber(t *testing.T) {
	bad := buildPATSection(0, 2, 1, 1, map[int]int{1: 100}) // section_number > last
	b := &tsStreamBuilder{}
	b.pushSection(bad, 0)
	a := NewPATAssembler()
	err := feed(t, a, b.packets)
	if !errors.Is(err, gots.ErrInvalidPATSection) {
		t.Fatalf("expected ErrInvalidPATSection, got %v", err)
	}
}

func TestPATAssemblerBufferLimit(t *testing.T) {
	a := &patAssembler{sections: make(map[int][]byte)}
	// Simulate pathological accumulation: fill the budget, then feed one
	// more byte of an open section. The bounded buffer must reject rather
	// than grow without limit.
	a.buffered = patMaxBufferedBytes
	a.sectionBuf = make([]byte, 0, 3)
	a.sectionLen = 0
	err := a.consume([]byte{patTableID})
	if !errors.Is(err, gots.ErrPATBufferLimit) {
		t.Fatalf("expected ErrPATBufferLimit, got %v", err)
	}
	if a.sectionBuf != nil {
		t.Fatal("partial section must be dropped after the limit is hit")
	}

	// Oversized section_length in a header is rejected structurally.
	a2 := &patAssembler{sections: make(map[int][]byte)}
	err = a2.consume([]byte{patTableID, 0xBF, 0xFF}) // section_length 1023
	if !errors.Is(err, gots.ErrInvalidPATSection) {
		t.Fatalf("expected ErrInvalidPATSection for oversized section, got %v", err)
	}
}

func TestReadFullPATEndToEnd(t *testing.T) {
	sec0, sec1 := twoProgramSections(11)
	b := &tsStreamBuilder{}
	b.pushNonPAT(0x300)
	b.pushSection(sec1, 0) // out of order: section 1 first
	b.pushSection(sec0, 0)

	var buf bytes.Buffer
	for _, p := range b.packets {
		buf.Write(p[:])
	}
	fp, err := ReadFullPAT(&buf)
	if err != nil {
		t.Fatalf("ReadFullPAT failed: %v", err)
	}
	if fp.VersionNumber() != 11 {
		t.Errorf("version: got %d want 11", fp.VersionNumber())
	}
	want := map[int]int{1: 100, 2: 200}
	if got := fp.ProgramMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("program map: got %v want %v", got, want)
	}
}

func TestReadFullPATIncompleteAndNotFound(t *testing.T) {
	// Only section 0 of a two-section table.
	sec0, _ := twoProgramSections(1)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	var buf bytes.Buffer
	for _, p := range b.packets {
		buf.Write(p[:])
	}
	if _, err := ReadFullPAT(&buf); !errors.Is(err, gots.ErrPATIncomplete) {
		t.Fatalf("expected ErrPATIncomplete, got %v", err)
	}

	// Stream with no PAT packets at all.
	b2 := &tsStreamBuilder{}
	b2.pushNonPAT(0x100)
	b2.pushNonPAT(0x200)
	var buf2 bytes.Buffer
	for _, p := range b2.packets {
		buf2.Write(p[:])
	}
	if _, err := ReadFullPAT(&buf2); !errors.Is(err, gots.ErrPATNotFound) {
		t.Fatalf("expected ErrPATNotFound, got %v", err)
	}
}

func TestPATAssemblerResetAllowsNextVersion(t *testing.T) {
	sec0, sec1 := twoProgramSections(0)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	b.pushSection(sec1, 0)
	a := NewPATAssembler()
	if err := feed(t, a, b.packets); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected completion, got %v", err)
	}
	// Before reset the assembler stays done.
	if _, err := a.WritePacket(b.packets[0]); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected ErrAccumulatorDone after publish, got %v", err)
	}
	a.Reset()
	if a.Result() != nil {
		t.Fatal("Reset must clear the published result")
	}
	// A new single-section version can now be assembled.
	next := buildPATSection(1, 0, 0, 1, map[int]int{7: 77})
	b2 := &tsStreamBuilder{}
	b2.pushSection(next, 0)
	if err := feed(t, a, b2.packets); !errors.Is(err, gots.ErrAccumulatorDone) {
		t.Fatalf("expected next table after reset, got %v", err)
	}
	if got := a.Result().VersionNumber(); got != 1 {
		t.Errorf("version after reset: got %d want 1", got)
	}
}

// TestReadPATLegacyStillSinglePacket guards the original single-section API
// behavior: it returns the first PAT packet even for a multi-section table.
func TestReadPATLegacyStillSinglePacket(t *testing.T) {
	sec0, _ := twoProgramSections(1)
	b := &tsStreamBuilder{}
	b.pushSection(sec0, 0)
	var buf bytes.Buffer
	for _, p := range b.packets {
		buf.Write(p[:])
	}
	p, err := ReadPAT(&buf)
	if err != nil {
		t.Fatalf("legacy ReadPAT failed: %v", err)
	}
	if got := p.ProgramMap(); !reflect.DeepEqual(got, map[int]int{1: 100}) {
		t.Errorf("legacy ReadPAT map: got %v", got)
	}
}
