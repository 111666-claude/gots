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
	"testing"
	"time"

	"github.com/Comcast/gots/v3/ebp"
)

func cableLabsSegmentEBPBytes(t time.Time) []byte {
	e := ebp.CreateCableLabsEbp()
	e.SetSegmentFlag(true)
	e.SetTimeFlag(true)
	e.SetEBPTime(t)
	return e.Data()
}

// TestCableLabsEBPSupport verifies alignment works for CableLabs-format EBPs,
// not only Comcast-format ones.
func TestCableLabsEBPSupport(t *testing.T) {
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, cableLabsSegmentEBPBytes(testBaseTime)))
	r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, cableLabsSegmentEBPBytes(testBaseTime.Add(time.Millisecond))))
	if !ok || r.Status != StatusMatched {
		t.Fatalf("CableLabs EBP pair not matched: %+v ok=%v", r, ok)
	}
	if r.Offset != time.Millisecond {
		t.Errorf("offset = %v, want 1ms", r.Offset)
	}
}

// TestInterleavedArrival feeds boundaries out of order across the two streams
// (B arrives first) and in batches, exercising the queue-based matching.
func TestInterleavedArrival(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(2 * time.Second)
	t2 := testBaseTime.Add(4 * time.Second)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)

	// B arrives ahead of A.
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t0))); ok {
		t.Fatalf("first B boundary should buffer: %+v", r)
	}
	if r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0))); !ok || r.Status != StatusMatched {
		t.Fatalf("t0 not matched once A arrives: %+v ok=%v", r, ok)
	}

	// Batch two A boundaries before the B boundaries.
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1)))
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t2)))
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t1))); !ok || r.Status != StatusMatched {
		t.Fatalf("t1 not matched: %+v ok=%v", r, ok)
	}
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t2))); !ok || r.Status != StatusMatched {
		t.Fatalf("t2 not matched: %+v ok=%v", r, ok)
	}
	if leftover := checker.Flush(); len(leftover) != 0 {
		t.Fatalf("expected no leftovers, got %+v", leftover)
	}
}

// TestMissingOnBothSides mixes a boundary missing on B with one missing on A,
// plus matched pairs bracketing them, to exercise both Flush directions.
func TestMissingOnBothSides(t *testing.T) {
	t0 := testBaseTime
	t1 := t0.Add(2 * time.Second)
	t2 := t1.Add(2 * time.Second)
	t3 := t2.Add(2 * time.Second)
	t4 := t3.Add(2 * time.Second)

	// A: t0, t1, t2, t4      (B lacks t1)
	// B: t0,      t2, t3, t4 (A lacks t3)
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	var reports []Report
	collect := func(r Report, ok bool) {
		if ok {
			reports = append(reports, r)
		}
	}
	for _, tt := range []time.Time{t0, t1, t2, t4} {
		collect(checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(tt))))
	}
	for _, tt := range []time.Time{t0, t2, t3, t4} {
		collect(checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(tt))))
	}
	reports = append(reports, checker.Flush()...)

	got := map[time.Time]Report{}
	for _, r := range reports {
		got[r.Time] = r
	}
	want := map[time.Time]Status{
		t0: StatusMatched,
		t1: StatusMissingOnB, // A-only, and A continues afterward
		t2: StatusMatched,
		t3: StatusMissingOnA, // B-only, and B continues afterward
		t4: StatusMatched,
	}
	if len(reports) != len(want) {
		t.Fatalf("got %d reports, want %d: %+v", len(reports), len(want), reports)
	}
	for tt, status := range want {
		if got[tt].Status != status {
			t.Errorf("time %v: got %s, want %s", tt, got[tt].Status, status)
		}
	}
}

// TestReportsCoverEveryBoundary verifies every accepted segment boundary
// appears in exactly one report, and error reports are emitted alongside the
// normal pairing results.
func TestReportsCoverEveryBoundary(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(2 * time.Second)
	t2 := t1.Add(2 * time.Second)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)

	// Accepted boundaries: A at t0, t1, t2 (3); B at t0 (1).
	// Plus two rejected packets: a missing-time EBP and a corrupt EBP.
	var reports []Report
	collect := func(r Report, ok bool) {
		if ok {
			reports = append(reports, r)
		}
	}

	collect(checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0))))
	collect(checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPNoTimeBytes())))
	collect(checker.AddPacket(SideA, ebpPacket(testPidA, []byte{0xAB, 0x02, 0x00, 0x00})))
	collect(checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1))))
	collect(checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t2))))
	collect(checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t0))))

	reports = append(reports, checker.Flush()...)

	var matched, unpaired, missingOnB, missingTime, corrupt int
	for _, r := range reports {
		switch r.Status {
		case StatusMatched:
			matched++
		case StatusUnpaired:
			unpaired++
		case StatusMissingOnB:
			missingOnB++
		case StatusMissingTime:
			missingTime++
		case StatusCorruptEBP:
			corrupt++
		default:
			t.Fatalf("unexpected report status %s: %+v", r.Status, r)
		}
	}
	// t0 matches; t1 is an A-only boundary while A continues (missing-on-B);
	// t2 is A's final boundary with no B counterpart left (unpaired).
	if matched != 1 || unpaired != 1 || missingOnB != 1 || missingTime != 1 || corrupt != 1 {
		t.Fatalf("report counts wrong (matched=%d unpaired=%d missing-on-B=%d missing-time=%d corrupt=%d): %+v",
			matched, unpaired, missingOnB, missingTime, corrupt, reports)
	}
}
