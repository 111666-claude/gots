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
	"testing"

	"github.com/Comcast/gots/v2"
)

// modulo is the raw PCR wrap point, mirrored from pcrtimeline.go so the test
// sequences are self-describing.
const modulo = 1 << 33 * 300

// newPCRPacket builds a packet carrying a PCR in its adaptation field.
// When discontinuous is true the adaptation field discontinuity indicator is
// set on the same packet.
func newPCRPacket(t *testing.T, pid int, cc uint8, pcr uint64, discontinuous bool) *Packet {
	t.Helper()
	pkt := Create(pid, WithHasAdaptationFieldFlag, WithHasPayloadFlag)
	// adaptation field length: 1 flags byte + 6 PCR bytes
	pkt[4] = 7
	pkt[5] = 0x10 // PCR flag
	if discontinuous {
		pkt[5] |= 0x80
	}
	gots.InsertPCR(pkt[6:12], pcr)
	return SetCC(pkt, cc)
}

// newDiscontinuityPacket builds a packet whose adaptation field carries a
// discontinuity indicator but no PCR.
func newDiscontinuityPacket(t *testing.T, pid int, cc uint8) *Packet {
	t.Helper()
	pkt := Create(pid, WithHasAdaptationFieldFlag, WithHasPayloadFlag)
	pkt[4] = 1
	pkt[5] = 0x80 // discontinuity indicator only
	return SetCC(pkt, cc)
}

// newAFStuffingPacket builds a packet whose adaptation field length is zero,
// i.e. stuffing only: it carries neither flags nor a PCR.
func newAFStuffingPacket(t *testing.T, pid int, cc uint8) *Packet {
	t.Helper()
	pkt := Create(pid, WithHasAdaptationFieldFlag)
	pkt[4] = 0
	return SetCC(pkt, cc)
}

func TestPCRTimelineWraparound(t *testing.T) {
	// Fixed single-PID sequence crossing the 33-bit PCR base wraparound.
	// Each step is a 1000-tick forward gap at 27 MHz.
	pid := 0x100
	last := uint64(modulo - 500)
	first := uint64(500)
	second := uint64(1500)

	pkts := []*Packet{
		newPCRPacket(t, pid, 0, last, false),
		CreateTestPacket(pid, 1, false, true), // payload only, no PCR
		newPCRPacket(t, pid, 2, first, false), // wraps
		newPCRPacket(t, pid, 3, second, false),
	}

	tl := NewPCRTimeline()
	var samples []*PCRSample
	for i, pkt := range pkts {
		s, err := tl.AddPacket(pkt)
		if err != nil {
			t.Fatalf("packet %d: unexpected error %v", i, err)
		}
		if s != nil {
			samples = append(samples, s)
		}
	}

	if len(samples) != 3 {
		t.Fatalf("expected 3 PCR samples, got %d", len(samples))
	}

	// First sample: segment 0, ticks equal the raw value.
	if samples[0].Segment != 0 || samples[0].Ticks != last || samples[0].Raw != last {
		t.Errorf("sample 0 = %+v, want segment 0, ticks %d", samples[0], last)
	}
	if samples[0].PID != pid || samples[0].PacketIndex != 0 {
		t.Errorf("sample 0 metadata = %+v, want pid %d index 0", samples[0], pid)
	}

	// Second sample: raw value wrapped, but the expanded tick count must be
	// exactly 1000 ticks after the first sample, still in segment 0.
	wantTicks := last + 1000
	if samples[1].Segment != 0 || samples[1].Ticks != wantTicks || samples[1].Raw != first {
		t.Errorf("sample 1 = %+v, want segment 0, ticks %d, raw %d", samples[1], wantTicks, first)
	}
	if samples[1].PacketIndex != 2 {
		t.Errorf("sample 1 packet index = %d, want 2 (no-PCR packet skipped)", samples[1].PacketIndex)
	}
	if got := samples[1].Ticks - samples[0].Ticks; got != 1000 {
		t.Errorf("expanded wraparound delta = %d, want 1000", got)
	}

	// Third sample: ordinary forward step, delta must still be 1000 ticks.
	if samples[2].Segment != 0 || samples[2].Ticks != wantTicks+1000 || samples[2].Raw != second {
		t.Errorf("sample 2 = %+v, want segment 0, ticks %d, raw %d", samples[2], wantTicks+1000, second)
	}
	if got := samples[2].Ticks - samples[1].Ticks; got != 1000 {
		t.Errorf("post-wrap delta = %d, want 1000", got)
	}

	if tl.Segment(pid) != 0 {
		t.Errorf("segment = %d, want 0", tl.Segment(pid))
	}
}

func TestPCRTimelineDualPID(t *testing.T) {
	// Two PCR PIDs interleaved with packets of the other PID and packets
	// carrying no PCR. Each PID must keep an independent timeline.
	pidA, pidB := 0x200, 0x300
	pcrA0, pcrA1 := uint64(10_000), uint64(20_000)
	pcrB0, pcrB1 := uint64(70_000), uint64(90_000)

	pkts := []*Packet{
		newPCRPacket(t, pidA, 0, pcrA0, false),
		newPCRPacket(t, pidB, 0, pcrB0, false),
		CreateTestPacket(pidA, 1, false, true), // no PCR
		New(),                                  // null packet, no PCR
		newAFStuffingPacket(t, pidB, 1),        // AF length zero, no PCR
		newPCRPacket(t, pidA, 2, pcrA1, false),
		CreateTestPacket(pidB, 2, false, true), // no PCR
		newPCRPacket(t, pidB, 3, pcrB1, false),
	}

	tl := NewPCRTimeline()
	var samples []*PCRSample
	for i, pkt := range pkts {
		s, err := tl.AddPacket(pkt)
		if err != nil {
			t.Fatalf("packet %d: unexpected error %v", i, err)
		}
		if s != nil {
			samples = append(samples, s)
		}
	}

	want := []PCRSample{
		{PID: pidA, PacketIndex: 0, Segment: 0, Ticks: pcrA0, Raw: pcrA0},
		{PID: pidB, PacketIndex: 1, Segment: 0, Ticks: pcrB0, Raw: pcrB0},
		{PID: pidA, PacketIndex: 5, Segment: 0, Ticks: pcrA1, Raw: pcrA1},
		{PID: pidB, PacketIndex: 7, Segment: 0, Ticks: pcrB1, Raw: pcrB1},
	}
	if len(samples) != len(want) {
		t.Fatalf("expected %d PCR samples, got %d", len(want), len(samples))
	}
	for i, w := range want {
		got := samples[i]
		if got.PID != w.PID || got.PacketIndex != w.PacketIndex ||
			got.Segment != w.Segment || got.Ticks != w.Ticks || got.Raw != w.Raw {
			t.Errorf("sample %d = %+v, want %+v", i, *got, w)
		}
	}

	// Per-PID deltas are computed against that PID's own previous PCR,
	// unaffected by interleaving.
	if d := samples[2].Ticks - samples[0].Ticks; d != pcrA1-pcrA0 {
		t.Errorf("PID A delta = %d, want %d", d, pcrA1-pcrA0)
	}
	if d := samples[3].Ticks - samples[1].Ticks; d != pcrB1-pcrB0 {
		t.Errorf("PID B delta = %d, want %d", d, pcrB1-pcrB0)
	}
}

func TestPCRTimelineDiscontinuityBreakpoints(t *testing.T) {
	pid := 0x400
	pcr0 := uint64(1_000_000)
	pcr1 := uint64(2_000_000)
	// A large backwards jump that would be an error without a flag; with the
	// discontinuity indicator it must simply open a new segment.
	pcr2 := uint64(100)
	pcr3 := uint64(350)

	pkts := []*Packet{
		newPCRPacket(t, pid, 0, pcr0, false),
		newPCRPacket(t, pid, 1, pcr1, false),
		// Breakpoint 1: flag on a non-PCR packet, consumed by the next PCR.
		newDiscontinuityPacket(t, pid, 2),
		CreateTestPacket(pid, 3, false, true), // no PCR, flag stays pending
		newPCRPacket(t, pid, 4, pcr2, false),
		newPCRPacket(t, pid, 5, pcr3, false),
		// Breakpoint 2: flag carried on the PCR packet itself.
		newPCRPacket(t, pid, 6, pcr0, true),
	}

	tl := NewPCRTimeline()
	var samples []*PCRSample
	for i, pkt := range pkts {
		s, err := tl.AddPacket(pkt)
		if err != nil {
			t.Fatalf("packet %d: unexpected error %v", i, err)
		}
		if s != nil {
			samples = append(samples, s)
		}
	}

	want := []PCRSample{
		{PacketIndex: 0, Segment: 0, Ticks: pcr0, Raw: pcr0},
		{PacketIndex: 1, Segment: 0, Ticks: pcr1, Raw: pcr1},
		{PacketIndex: 4, Segment: 1, Ticks: pcr2, Raw: pcr2},
		{PacketIndex: 5, Segment: 1, Ticks: pcr3, Raw: pcr3},
		{PacketIndex: 6, Segment: 2, Ticks: pcr0, Raw: pcr0},
	}
	if len(samples) != len(want) {
		t.Fatalf("expected %d PCR samples, got %d", len(want), len(samples))
	}
	for i, w := range want {
		got := samples[i]
		if got.PID != pid || got.PacketIndex != w.PacketIndex ||
			got.Segment != w.Segment || got.Ticks != w.Ticks || got.Raw != w.Raw {
			t.Errorf("sample %d = %+v, want segment %d ticks %d raw %d",
				i, *got, w.Segment, w.Ticks, w.Raw)
		}
	}

	// Within each segment the timeline keeps moving forward by raw deltas.
	if d := samples[1].Ticks - samples[0].Ticks; d != pcr1-pcr0 {
		t.Errorf("segment 0 delta = %d, want %d", d, pcr1-pcr0)
	}
	if d := samples[3].Ticks - samples[2].Ticks; d != pcr3-pcr2 {
		t.Errorf("segment 1 delta = %d, want %d", d, pcr3-pcr2)
	}

	if tl.Segment(pid) != 2 {
		t.Errorf("current segment = %d, want 2", tl.Segment(pid))
	}
}

func TestPCRTimelineUnflaggedBackwardJump(t *testing.T) {
	pid := 0x500
	pcr0 := uint64(5_000_000)
	// Backwards jump far larger than the 100 ms maximum PCR interval: this
	// cannot be a 33-bit base wraparound and must be reported, not absorbed.
	pcr1 := uint64(1_000_000)

	tl := NewPCRTimeline()
	if _, err := tl.AddPacket(newPCRPacket(t, pid, 0, pcr0, false)); err != nil {
		t.Fatalf("first packet: %v", err)
	}

	bad := newPCRPacket(t, pid, 1, pcr1, false)
	s, err := tl.AddPacket(bad)
	if err != gots.ErrPCRBackward {
		t.Fatalf("expected gots.ErrPCRBackward, got sample %+v err %v", s, err)
	}

	// The failed packet must not mutate the timeline: another valid forward
	// PCR continues segment 0 from the previous state.
	pcr2 := pcr0 + 250
	s, err = tl.AddPacket(newPCRPacket(t, pid, 2, pcr2, false))
	if err != nil {
		t.Fatalf("recovery packet: %v", err)
	}
	if s == nil || s.Segment != 0 || s.Ticks != pcr2 || s.Raw != pcr2 {
		t.Fatalf("recovery sample = %+v, want segment 0 ticks %d", s, pcr2)
	}
	if tl.Segment(pid) != 0 {
		t.Errorf("segment = %d, want 0", tl.Segment(pid))
	}
}

func TestPCRTimelineFirstPacketDiscontinuity(t *testing.T) {
	// A discontinuity indicator on the very first PCR of a PID has no prior
	// segment to break, so it stays in segment 0.
	pid := 0x600
	pcr := uint64(42)
	tl := NewPCRTimeline()
	s, err := tl.AddPacket(newPCRPacket(t, pid, 0, pcr, true))
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if s == nil || s.Segment != 0 || s.Ticks != pcr {
		t.Fatalf("sample = %+v, want segment 0 ticks %d", s, pcr)
	}

	// A second discontinuity after a PCR opens segment 1.
	s, err = tl.AddPacket(newPCRPacket(t, pid, 1, pcr+10, true))
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if s == nil || s.Segment != 1 || s.Ticks != pcr+10 {
		t.Fatalf("sample = %+v, want segment 1 ticks %d", s, pcr+10)
	}
}

func TestPCRTimelineReset(t *testing.T) {
	pid := 0x700
	tl := NewPCRTimeline()
	if _, err := tl.AddPacket(newPCRPacket(t, pid, 0, 1000, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.AddPacket(newDiscontinuityPacket(t, pid, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.AddPacket(newPCRPacket(t, pid, 2, 50, false)); err != nil {
		t.Fatal(err)
	}
	if tl.Segment(pid) != 1 {
		t.Fatalf("segment before reset = %d, want 1", tl.Segment(pid))
	}

	tl.Reset()
	if tl.Segment(pid) != 0 {
		t.Fatalf("segment after reset = %d, want 0", tl.Segment(pid))
	}
	// After reset the timeline treats the PID as new, and the packet counter
	// restarts at zero as well.
	s, err := tl.AddPacket(newPCRPacket(t, pid, 0, 99, false))
	if err != nil {
		t.Fatal(err)
	}
	if s.Segment != 0 || s.Ticks != 99 || s.PacketIndex != 0 {
		t.Fatalf("post-reset sample = %+v, want segment 0 ticks 99 index 0", s)
	}
}

func TestPCRTimelineIgnoresNonPCRPackets(t *testing.T) {
	tl := NewPCRTimeline()
	// Payload-only packet, null packet and stuffing-only adaptation field
	// produce no sample and no error.
	for i, pkt := range []*Packet{
		CreateTestPacket(0x100, 0, false, true),
		New(),
		newAFStuffingPacket(t, 0x100, 1),
	} {
		s, err := tl.AddPacket(pkt)
		if err != nil {
			t.Fatalf("packet %d: unexpected error %v", i, err)
		}
		if s != nil {
			t.Fatalf("packet %d: unexpected sample %+v", i, s)
		}
	}
}
