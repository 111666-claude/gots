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

package align

import (
	"math/rand"
	"testing"
	"time"
)

// TestRandomizedInvariants feeds a deterministic random mix of in-order,
// duplicate and out-of-order segment EBPs, missing-time and corrupt EBPs, and
// packets on other PIDs, then checks the universal alignment invariants.
func TestRandomizedInvariants(t *testing.T) {
	const limit = 4
	rng := rand.New(rand.NewSource(20240101))
	tolerance := 5 * time.Millisecond
	checker := NewChecker(testPidA, testPidB, tolerance, WithCacheLimit(limit))

	// Timed segment EBPs per side, keyed by their 1-based packet number. Every
	// one must appear in exactly one report.
	timedA := map[uint64]time.Time{}
	timedB := map[uint64]time.Time{}

	var reports []Report
	collect := func(r Report, ok bool) {
		if ok {
			reports = append(reports, r)
		}
	}

	// Two interleaved streams with independently advancing, mostly monotonic
	// clocks and occasional jitter.
	var clockA, clockB time.Time
	addOne := func(side Side) {
		pid := testPidA
		clock := &clockA
		timed := timedA
		if side == SideB {
			pid = testPidB
			clock = &clockB
			timed = timedB
		}

		switch rng.Intn(10) {
		case 0: // packet on an unrelated PID
			collect(checker.AddPacket(side, payloadOnlyPacket(testOtherPid)))
		case 1: // corrupt EBP
			collect(checker.AddPacket(side, ebpPacket(pid, []byte{0xAB, 0x02, 0x00, 0x00})))
		case 2: // segment EBP without a time
			collect(checker.AddPacket(side, ebpPacket(pid, segmentEBPNoTimeBytes())))
		default:
			*clock = clock.Add(time.Duration(1+rng.Intn(3)) * time.Second)
			ts := *clock
			anomaly := false
			switch rng.Intn(12) {
			case 0: // duplicate of the previous time
				ts = ts.Add(-time.Second)
				anomaly = true
			case 1: // out of order
				ts = ts.Add(-time.Duration(2+rng.Intn(3)) * time.Second)
				anomaly = true
			}
			pkt := ebpPacket(pid, segmentEBPBytes(ts))
			pktNum := checker.packetNumber(side) + 1 // packet number about to be assigned
			r, ok := checker.AddPacket(side, pkt)
			collect(r, ok)
			// Only order-valid boundaries are queued and must appear once in
			// the pairing reports; anomalies are reported separately.
			if !anomaly {
				timed[pktNum] = ts
			}
		}
		if len(checker.queueA) > limit || len(checker.queueB) > limit {
			t.Fatalf("cache exceeded limit %d: A=%d B=%d", limit, len(checker.queueA), len(checker.queueB))
		}
	}

	for round := 0; round < 400; round++ {
		addOne(SideA)
		addOne(SideB)
	}
	reports = append(reports, checker.Flush()...)

	seenA := map[uint64]int{}
	seenB := map[uint64]int{}
	for _, r := range reports {
		// Every matched pair must lie within tolerance and cite both packets.
		if r.Status == StatusMatched {
			if r.Offset < -tolerance || r.Offset > tolerance {
				t.Errorf("matched report outside tolerance: %+v", r)
			}
			if r.PacketA == 0 || r.PacketB == 0 {
				t.Errorf("matched report missing a packet ref: %+v", r)
			}
		}
		// Every offset pair must exceed tolerance and cite both packets.
		if r.Status == StatusOffset {
			if d := r.Offset; d <= tolerance && d >= -tolerance {
				t.Errorf("offset report within tolerance: %+v", r)
			}
			if r.PacketA == 0 || r.PacketB == 0 {
				t.Errorf("offset report missing a packet ref: %+v", r)
			}
		}
		if r.PacketA != 0 {
			seenA[r.PacketA]++
		}
		if r.PacketB != 0 {
			seenB[r.PacketB]++
		}
	}

	for pkt := range timedA {
		if seenA[pkt] != 1 {
			t.Errorf("stream A packet %d appears %d times, want exactly 1", pkt, seenA[pkt])
		}
	}
	for pkt := range timedB {
		if seenB[pkt] != 1 {
			t.Errorf("stream B packet %d appears %d times, want exactly 1", pkt, seenB[pkt])
		}
	}
}
