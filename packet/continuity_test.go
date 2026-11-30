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
)

// payloadPacket builds a payload-only (AFC == 01) packet for the PID/CC.
func payloadPacket(pid int, cc uint8) *Packet {
	return SetCC(Create(pid, WithHasPayloadFlag), cc)
}

// adaptationOnlyPacket builds an adaptation-field-only (AFC == 10) packet
// with a well-formed one-byte adaptation field.
func adaptationOnlyPacket(pid int, cc uint8, discontinuous bool) *Packet {
	pkt := SetCC(Create(pid, WithHasAdaptationFieldFlag), cc)
	pkt[4] = 1 // adaptation field length, so the flags byte is meaningful
	if discontinuous {
		pkt[5] = 0x80
	}
	return pkt
}

// discontinuousPayloadPacket builds a payload packet (AFC == 11) whose
// adaptation field carries the discontinuity indicator.
func discontinuousPayloadPacket(pid int, cc uint8) *Packet {
	pkt := SetCC(Create(pid, WithHasAdaptationFieldFlag, WithHasPayloadFlag), cc)
	pkt[4] = 1
	pkt[5] = 0x80
	return pkt
}

func TestContinuityDualPIDInterleaving(t *testing.T) {
	c := NewContinuityChecker()
	const pidA, pidB = 0x100, 0x200

	// Interleave two PIDs whose counters are at completely different values;
	// each must be tracked independently and no event should be raised.
	stream := []*Packet{
		payloadPacket(pidA, 0), // idx 0: first packet of A, baseline
		payloadPacket(pidB, 5), // idx 1: first packet of B, baseline
		payloadPacket(pidA, 1), // idx 2
		payloadPacket(pidB, 6), // idx 3
		payloadPacket(pidA, 2), // idx 4
	}
	for i, pkt := range stream {
		if ev := c.WritePacket(pkt); ev != nil {
			t.Fatalf("unexpected event at index %d: %+v", i, ev)
		}
	}

	// Drop two packets on PID A (expected 3, receive 5) while B stays healthy.
	ev := c.WritePacket(payloadPacket(pidA, 5)) // idx 5
	if ev == nil {
		t.Fatal("expected a missing event, got nil")
	}
	if ev.Type != ContinuityMissing || ev.PID != pidA || ev.Lost != 2 ||
		ev.ExpectedCC != 3 || ev.CC != 5 || ev.PacketIndex != 5 || ev.PrevPacketIndex != 4 {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if c.WritePacket(payloadPacket(pidB, 7)) != nil { // idx 6: B unaffected
		t.Fatal("PID B must be tracked independently of PID A's loss")
	}

	stats := c.Stats()
	if len(stats) != 2 || stats[0].PID != pidA || stats[1].PID != pidB {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats[0].PayloadPackets != 4 || stats[0].MissingEvents != 1 || stats[0].LostPackets != 2 {
		t.Fatalf("unexpected PID A stats: %+v", stats[0])
	}
	if stats[1].PayloadPackets != 3 || stats[1].MissingEvents != 0 || stats[1].DuplicateEvents != 0 {
		t.Fatalf("unexpected PID B stats: %+v", stats[1])
	}
}

func TestContinuityCounterWraparound(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x300

	for i, cc := range []uint8{14, 15, 0, 1} {
		ev := c.WritePacket(payloadPacket(pid, cc))
		if ev != nil {
			t.Fatalf("15->0 wraparound raised event at %d: %+v", i, ev)
		}
	}

	// A jump that crosses the wrap boundary must still be reported.
	ev := c.WritePacket(payloadPacket(pid, 4)) // expected 2, lost 2
	if ev == nil || ev.Type != ContinuityMissing || ev.Lost != 2 ||
		ev.ExpectedCC != 2 || ev.CC != 4 || ev.PacketIndex != 4 {
		t.Fatalf("unexpected event after wrap: %+v", ev)
	}
}

func TestContinuityAdaptationOnly(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x301

	// Payload packet, then two adaptation-field-only packets repeating the
	// same CC: the counter must neither be checked nor advanced.
	stream := []*Packet{
		payloadPacket(pid, 3),               // idx 0
		adaptationOnlyPacket(pid, 3, false), // idx 1
		adaptationOnlyPacket(pid, 3, false), // idx 2
		payloadPacket(pid, 4),               // idx 3: normal increment
	}
	for i, pkt := range stream {
		if ev := c.WritePacket(pkt); ev != nil {
			t.Fatalf("adaptation-only handling raised event at %d: %+v", i, ev)
		}
	}

	st := c.Stats()[0]
	if st.PayloadPackets != 2 || st.AdaptationOnly != 2 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if st.MissingEvents != 0 || st.DuplicateEvents != 0 {
		t.Fatalf("adaptation-only packets must not raise events: %+v", st)
	}

	// Two payload packets with the same CC is a genuine duplicate.
	ev := c.WritePacket(payloadPacket(pid, 4)) // idx 4
	if ev == nil || ev.Type != ContinuityDuplicate || ev.CC != 4 ||
		ev.ExpectedCC != 5 || ev.PacketIndex != 4 {
		t.Fatalf("expected duplicate event, got %+v", ev)
	}
}

func TestContinuityMissing(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x302

	c.WritePacket(payloadPacket(pid, 0))       // idx 0: baseline
	ev := c.WritePacket(payloadPacket(pid, 4)) // idx 1: three packets lost
	if ev == nil {
		t.Fatal("expected missing event")
	}
	if got := ev.Type.String(); got != "missing" {
		t.Fatalf("String() = %q, want missing", got)
	}
	if ev.Type != ContinuityMissing || ev.Lost != 3 || ev.ExpectedCC != 1 ||
		ev.CC != 4 || ev.PrevPacketIndex != 0 {
		t.Fatalf("unexpected event: %+v", ev)
	}

	// The observed counter is the new baseline; the next packet is fine.
	if c.WritePacket(payloadPacket(pid, 5)) != nil {
		t.Fatal("checker must re-anchor after a loss")
	}
}

func TestContinuityDiscontinuityReset(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x303

	c.WritePacket(payloadPacket(pid, 0)) // idx 0
	c.WritePacket(payloadPacket(pid, 1)) // idx 1

	// The discontinuity indicator re-anchors the baseline: the jump from 1
	// to 9 must not be reported as missing.
	if ev := c.WritePacket(discontinuousPayloadPacket(pid, 9)); ev != nil { // idx 2
		t.Fatalf("discontinuity must suppress the loss event: %+v", ev)
	}
	if ev := c.WritePacket(payloadPacket(pid, 10)); ev != nil { // idx 3
		t.Fatalf("counter must continue from the reset baseline: %+v", ev)
	}

	// An adaptation-field-only discontinuity resets expectations as well.
	if ev := c.WritePacket(adaptationOnlyPacket(pid, 2, true)); ev != nil { // idx 4
		t.Fatalf("adaptation-only discontinuity raised event: %+v", ev)
	}
	if ev := c.WritePacket(payloadPacket(pid, 3)); ev != nil { // idx 5
		t.Fatalf("payload after AF-only discontinuity should match: %+v", ev)
	}

	st := c.Stats()[0]
	if st.Resets != 2 || st.MissingEvents != 0 || st.DuplicateEvents != 0 {
		t.Fatalf("unexpected stats after resets: %+v", st)
	}
	if st.AdaptationOnly != 1 || st.PayloadPackets != 5 {
		t.Fatalf("unexpected packet accounting: %+v", st)
	}
}

func TestContinuityDuplicate(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x304

	c.WritePacket(payloadPacket(pid, 2))
	ev := c.WritePacket(payloadPacket(pid, 2)) // same CC, both carry payload
	if ev == nil || ev.Type != ContinuityDuplicate || ev.PID != pid ||
		ev.CC != 2 || ev.PacketIndex != 1 || ev.PrevPacketIndex != 0 {
		t.Fatalf("unexpected duplicate event: %+v", ev)
	}
	if c.WritePacket(payloadPacket(pid, 3)) != nil {
		t.Fatal("stream must recover after the duplicate is reported")
	}
	if got := ContinuityDuplicate.String(); got != "duplicate" {
		t.Fatalf("String() = %q, want duplicate", got)
	}
}

func TestContinuityNullPacketsIgnored(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x305

	// Null packets interleave the real stream and consume packet positions
	// but must never appear in the per-PID statistics.
	stream := []*Packet{
		payloadPacket(pid, 0),           // idx 0
		payloadPacket(NullPacketPid, 7), // idx 1: null
		payloadPacket(pid, 1),           // idx 2
		payloadPacket(NullPacketPid, 7), // idx 3: null
		payloadPacket(pid, 3),           // idx 4: one lost (expected 2)
	}
	for _, pkt := range stream {
		c.WritePacket(pkt)
	}

	stats := c.Stats()
	if len(stats) != 1 || stats[0].PID != pid {
		t.Fatalf("null PID must not be tracked, got %+v", stats)
	}
	if stats[0].Packets != 3 || stats[0].LostPackets != 1 {
		t.Fatalf("unexpected stats: %+v", stats[0])
	}
	ev := c.Events()[0]
	if ev.PacketIndex != 4 || ev.PrevPacketIndex != 2 {
		t.Fatalf("packet positions must count null packets: %+v", ev)
	}
}

func TestContinuityEventCap(t *testing.T) {
	c := NewContinuityChecker(WithMaxEvents(2))
	const pid = 0x306

	// Four separate single-packet losses.
	c.WritePacket(payloadPacket(pid, 0))
	for _, cc := range []uint8{2, 4, 6, 8} {
		c.WritePacket(payloadPacket(pid, cc))
	}

	events := c.Events()
	if len(events) != 2 {
		t.Fatalf("retained %d events, want 2", len(events))
	}
	// The ring keeps the two newest events.
	if events[0].CC != 6 || events[1].CC != 8 {
		t.Fatalf("unexpected retained events: %+v", events)
	}
	if c.DroppedEvents() != 2 {
		t.Fatalf("DroppedEvents() = %d, want 2", c.DroppedEvents())
	}
}

func TestContinuityStatsSummary(t *testing.T) {
	c := NewContinuityChecker()
	const pidA, pidB = 0x10, 0x20

	c.WritePacket(payloadPacket(pidA, 0))
	c.WritePacket(payloadPacket(pidB, 10))
	c.WritePacket(adaptationOnlyPacket(pidA, 0, false))
	c.WritePacket(payloadPacket(pidA, 2)) // one lost on A
	c.WritePacket(payloadPacket(pidB, 11))

	stats := c.Stats()
	if len(stats) != 2 {
		t.Fatalf("expected stats for two PIDs, got %d", len(stats))
	}
	if stats[0].PID != pidA || stats[1].PID != pidB {
		t.Fatalf("stats must be sorted by PID: %+v", stats)
	}
	a, b := stats[0], stats[1]
	if a.Packets != 3 || a.PayloadPackets != 2 || a.AdaptationOnly != 1 ||
		a.MissingEvents != 1 || a.LostPackets != 1 || a.LastCC != 2 {
		t.Fatalf("unexpected PID A stats: %+v", a)
	}
	if b.Packets != 2 || b.PayloadPackets != 2 || b.MissingEvents != 0 || b.LastCC != 11 {
		t.Fatalf("unexpected PID B stats: %+v", b)
	}
}

func TestContinuityZeroLengthAdaptationField(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x308

	c.WritePacket(payloadPacket(pid, 7))
	// A zero-length adaptation field is stuffing only: there is no flags
	// byte, so it must neither be read as a discontinuity nor advance the
	// counter, and its repeated CC is harmless because it has no payload.
	pkt := SetCC(Create(pid, WithHasAdaptationFieldFlag), 7)
	if ev := c.WritePacket(pkt); ev != nil {
		t.Fatalf("zero-length AF raised an event: %+v", ev)
	}
	if ev := c.WritePacket(payloadPacket(pid, 8)); ev != nil {
		t.Fatalf("counter must advance normally after a zero-length AF: %+v", ev)
	}
	st := c.Stats()[0]
	if st.AdaptationOnly != 1 || st.Resets != 0 {
		t.Fatalf("zero-length AF must count as adaptation-only, not a reset: %+v", st)
	}
	if got := ContinuityOK.String(); got != "ok" {
		t.Fatalf("String() = %q, want ok", got)
	}
}

func TestContinuityReset(t *testing.T) {
	c := NewContinuityChecker()
	const pid = 0x307

	c.WritePacket(payloadPacket(pid, 0))
	c.WritePacket(payloadPacket(pid, 5)) // loss event
	if len(c.Events()) != 1 || len(c.Stats()) != 1 {
		t.Fatal("test setup did not produce state")
	}

	c.Reset()
	if len(c.Events()) != 0 || c.DroppedEvents() != 0 || len(c.Stats()) != 0 {
		t.Fatal("Reset must clear all state")
	}

	// After reset the packet index restarts at zero and any CC is accepted.
	if ev := c.WritePacket(payloadPacket(pid, 9)); ev != nil {
		t.Fatalf("first packet after reset must be a baseline, got %+v", ev)
	}
	if ev := c.WritePacket(payloadPacket(pid, 10)); ev != nil {
		t.Fatalf("unexpected event after reset: %+v", ev)
	}
}
