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
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/Comcast/gots/v3/ebp"
	"github.com/Comcast/gots/v3/packet"
	"github.com/Comcast/gots/v3/packet/adaptationfield"
)

const (
	testPidA     = 0x0100
	testPidB     = 0x0200
	testOtherPid = 0x0300
)

var testBaseTime = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

func segmentEBPBytes(t time.Time) []byte {
	e := ebp.CreateComcastEBP()
	e.SetSegmentFlag(true)
	e.SetTimeFlag(true)
	e.SetEBPTime(t)
	return e.Data()
}

func segmentEBPNoTimeBytes() []byte {
	e := ebp.CreateComcastEBP()
	e.SetSegmentFlag(true)
	return e.Data()
}

func fragmentEBPBytes(t time.Time) []byte {
	e := ebp.CreateComcastEBP()
	e.SetFragmentFlag(true)
	e.SetTimeFlag(true)
	e.SetEBPTime(t)
	return e.Data()
}

// ebpPacket builds a 188-byte TS packet carrying the given bytes as transport
// private data of its adaptation field.
func ebpPacket(pid int, data []byte) *packet.Packet {
	pkt := new(packet.Packet)
	pkt[0] = packet.SyncByte
	pkt[1] = byte(pid>>8) & 0x1f
	pkt[2] = byte(pid)
	pkt[3] = 0x30 // adaptation field followed by payload
	afLen := 2 + len(data)
	pkt[4] = byte(afLen)
	pkt[5] = 0x02 // transport private data present
	pkt[6] = byte(len(data))
	copy(pkt[7:], data)
	for i := 7 + len(data); i < packet.PacketSize; i++ {
		pkt[i] = 0xFF
	}
	return pkt
}

func payloadOnlyPacket(pid int) *packet.Packet {
	pkt := new(packet.Packet)
	pkt[0] = packet.SyncByte
	pkt[1] = byte(pid>>8) & 0x1f
	pkt[2] = byte(pid)
	pkt[3] = 0x10 // payload only
	for i := 4; i < packet.PacketSize; i++ {
		pkt[i] = 0xFF
	}
	return pkt
}

func ebpTimeFromPacket(t *testing.T, pkt *packet.Packet) time.Time {
	t.Helper()
	raw, err := adaptationfield.EncoderBoundaryPoint(pkt)
	if err != nil {
		t.Fatalf("test packet has no EBP: %v", err)
	}
	bp, err := ebp.ReadEncoderBoundaryPoint(raw)
	if err != nil {
		t.Fatalf("test EBP does not parse: %v", err)
	}
	return bp.EBPTime()
}

func readerOf(pkts ...*packet.Packet) io.Reader {
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	return &buf
}

// TestMatchedSameTimeDifferentPacketPosition covers requirement 3 case 1:
// both streams carry the same boundary times at different packet positions on
// different PIDs. Packet number / PID differences must not count as
// misalignment.
func TestMatchedSameTimeDifferentPacketPosition(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(2 * time.Second)
	t2 := testBaseTime.Add(4 * time.Second)

	// Stream A: EBPs land on packets 2, 5, 7.
	streamA := []*packet.Packet{
		payloadOnlyPacket(testOtherPid),
		ebpPacket(testPidA, segmentEBPBytes(t0)),
		payloadOnlyPacket(testPidA),
		payloadOnlyPacket(testPidA),
		ebpPacket(testPidA, segmentEBPBytes(t1)),
		payloadOnlyPacket(testPidA),
		ebpPacket(testPidA, segmentEBPBytes(t2)),
	}
	// Stream B: same times but EBPs land on packets 3, 7, 9.
	streamB := []*packet.Packet{
		payloadOnlyPacket(testOtherPid),
		payloadOnlyPacket(testOtherPid),
		ebpPacket(testPidB, segmentEBPBytes(t0)),
		payloadOnlyPacket(testPidB),
		payloadOnlyPacket(testPidB),
		payloadOnlyPacket(testPidB),
		ebpPacket(testPidB, segmentEBPBytes(t1)),
		payloadOnlyPacket(testPidB),
		ebpPacket(testPidB, segmentEBPBytes(t2)),
	}

	reports, err := CompareReaders(readerOf(streamA...), readerOf(streamB...),
		testPidA, testPidB, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("CompareReaders() error = %v", err)
	}
	if len(reports) != 3 {
		t.Fatalf("got %d reports, want 3: %+v", len(reports), reports)
	}

	wantPacketA := []uint64{2, 5, 7}
	wantPacketB := []uint64{3, 7, 9}
	for i, r := range reports {
		if r.Status != StatusMatched {
			t.Errorf("report %d status = %s, want matched", i, r.Status)
		}
		if r.Offset != 0 {
			t.Errorf("report %d offset = %v, want 0", i, r.Offset)
		}
		if r.PacketA != wantPacketA[i] || r.PacketB != wantPacketB[i] {
			t.Errorf("report %d packets = A:%d B:%d, want A:%d B:%d",
				i, r.PacketA, r.PacketB, wantPacketA[i], wantPacketB[i])
		}
		if r.PacketA == r.PacketB {
			t.Errorf("report %d expected differing packet positions", i)
		}
	}
}

// TestMissingBoundary covers requirement 3 case 2: one stream lacks a boundary
// that the other carries.
func TestMissingBoundary(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(2 * time.Second)
	t2 := testBaseTime.Add(4 * time.Second)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)

	// t0 pairs online once the stream B counterpart arrives; then A has an
	// extra t1 boundary that B never signals.
	if r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0))); ok {
		t.Fatalf("first boundary should buffer until B arrives, got %+v", r)
	}
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t0))); !ok || r.Status != StatusMatched {
		t.Fatalf("t0 pair not matched online: %+v ok=%v", r, ok)
	}
	if r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1))); ok {
		t.Fatalf("unpaired boundary should be buffered, got %+v", r)
	}
	if r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t2))); ok {
		t.Fatalf("unpaired boundary should be buffered, got %+v", r)
	}
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t2))); ok {
		t.Fatalf("resolution must wait for Flush, got %+v", r)
	}

	reports := checker.Flush()
	if len(reports) != 2 {
		t.Fatalf("got %d flush reports, want 2: %+v", len(reports), reports)
	}
	if reports[0].Status != StatusMissingOnB || reports[0].Side != SideA {
		t.Errorf("first flush report = %+v, want missing-on-B owned by A", reports[0])
	}
	if reports[0].PacketA == 0 || reports[0].PacketB != 0 {
		t.Errorf("missing report packet refs wrong: %+v", reports[0])
	}
	if !reports[0].Time.Equal(ebpTimeFromPacket(t, ebpPacket(testPidA, segmentEBPBytes(t1)))) {
		t.Errorf("missing report time = %v, want t1", reports[0].Time)
	}
	if reports[1].Status != StatusMatched || reports[1].Offset != 0 {
		t.Errorf("second flush report = %+v, want matched t2", reports[1])
	}
}

// TestOffsetBeyondTolerance covers requirement 3 case 3: both streams have the
// boundary but their times differ beyond the tolerance.
func TestOffsetBeyondTolerance(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(2 * time.Second)
	bT1 := t1.Add(50 * time.Millisecond)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0)))
	if r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t0))); !ok || r.Status != StatusMatched {
		t.Fatalf("t0 pair not matched online: %+v ok=%v", r, ok)
	}
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1)))
	checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(bT1)))

	// The t1 boundaries are beyond tolerance, so their resolution waits for
	// Flush.
	reports := checker.Flush()
	if len(reports) != 1 {
		t.Fatalf("got %d flush reports, want 1 offset report: %+v", len(reports), reports)
	}
	r := reports[0]
	if r.Status != StatusOffset {
		t.Fatalf("flush report = %s, want offset", r.Status)
	}
	if r.Offset <= 5*time.Millisecond {
		t.Errorf("offset = %v, want > 5ms", r.Offset)
	}
	if r.Offset < 49*time.Millisecond || r.Offset > 51*time.Millisecond {
		t.Errorf("offset = %v, want ~50ms", r.Offset)
	}
	if r.PacketA == 0 || r.PacketB == 0 {
		t.Errorf("offset report must reference both packets: %+v", r)
	}
}

// TestNegativeOffset verifies the signed B-minus-A offset when B leads.
func TestNegativeOffset(t *testing.T) {
	t0 := testBaseTime
	bT0 := t0.Add(-50 * time.Millisecond)
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0)))
	checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(bT0)))

	reports := checker.Flush()
	if len(reports) != 1 || reports[0].Status != StatusOffset {
		t.Fatalf("want single offset report, got %+v", reports)
	}
	if reports[0].Offset >= 0 {
		t.Errorf("offset = %v, want negative (B earlier than A)", reports[0].Offset)
	}
}

func TestToleranceInclusive(t *testing.T) {
	t0 := testBaseTime
	// Exactly the tolerance must still be a match.
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0)))
	r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(t0.Add(5*time.Millisecond))))
	if !ok || r.Status != StatusMatched {
		t.Fatalf("boundary exactly at tolerance should match: %+v ok=%v", r, ok)
	}
}

func TestDuplicateAndOutOfOrder(t *testing.T) {
	t0 := testBaseTime
	t1 := testBaseTime.Add(time.Second)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)

	pkt0 := ebpPacket(testPidA, segmentEBPBytes(t0))
	if r, ok := checker.AddPacket(SideA, pkt0); ok {
		t.Fatalf("first boundary buffered, got report %+v", r)
	}
	// Exact same time again on the same stream: duplicate.
	r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0)))
	if !ok || r.Status != StatusDuplicate || r.Side != SideA || r.PacketA != 2 {
		t.Fatalf("duplicate not reported correctly: %+v ok=%v", r, ok)
	}
	// Older time after a newer one: out of order.
	r, ok = checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1)))
	if ok {
		t.Fatalf("t1 boundary should buffer, got %+v", r)
	}
	r, ok = checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0.Add(time.Millisecond))))
	if !ok || r.Status != StatusOutOfOrder || r.Side != SideA {
		t.Fatalf("out-of-order not reported correctly: %+v ok=%v", r, ok)
	}
}

func TestMissingTimeAndCorruptEBP(t *testing.T) {
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)

	// Segment EBP without a time field.
	r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPNoTimeBytes()))
	if !ok || r.Status != StatusMissingTime || r.Side != SideA {
		t.Fatalf("missing-time not reported: %+v ok=%v", r, ok)
	}
	if !r.Time.IsZero() {
		t.Errorf("missing-time report should carry zero time, got %v", r.Time)
	}

	// Unrecognized EBP tag in transport private data.
	corrupt := ebpPacket(testPidA, []byte{0xAB, 0x02, 0x00, 0x00})
	r, ok = checker.AddPacket(SideA, corrupt)
	if !ok || r.Status != StatusCorruptEBP || r.Err == nil {
		t.Fatalf("corrupt EBP not reported with error: %+v ok=%v", r, ok)
	}

	// Advertised length exceeds the available bytes.
	truncated := ebpPacket(testPidA, []byte{0xA9, 0xFF})
	r, ok = checker.AddPacket(SideA, truncated)
	if !ok || r.Status != StatusCorruptEBP || r.Err == nil {
		t.Fatalf("truncated EBP not reported as corrupt: %+v ok=%v", r, ok)
	}

	// A target-PID packet without any EBP is ordinary data, not an error.
	if _, ok := checker.AddPacket(SideA, payloadOnlyPacket(testPidA)); ok {
		t.Fatal("packet without EBP produced a report")
	}

	// Fragment (non-segment) EBPs do not delimit segments.
	if _, ok := checker.AddPacket(SideA, ebpPacket(testPidA, fragmentEBPBytes(testBaseTime))); ok {
		t.Fatal("non-segment EBP produced a report")
	}
}

func TestOtherPIDIgnoredButCounted(t *testing.T) {
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, payloadOnlyPacket(testOtherPid)) // packet 1, ignored
	checker.AddPacket(SideA, payloadOnlyPacket(testOtherPid)) // packet 2, ignored
	r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(testBaseTime)))
	if ok {
		t.Fatalf("boundary should buffer, got %+v", r)
	}
	r, ok = checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(testBaseTime)))
	if !ok || r.Status != StatusMatched {
		t.Fatalf("want one matched report, got %+v ok=%v", r, ok)
	}
	if r.PacketA != 3 {
		t.Errorf("stream A packet number = %d, want 3 (other-PID packets counted)", r.PacketA)
	}
	if r.PacketB != 1 {
		t.Errorf("stream B packet number = %d, want 1", r.PacketB)
	}
}

func TestUnpairedAtEndOfInput(t *testing.T) {
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(testBaseTime)))
	checker.AddPacket(SideB, payloadOnlyPacket(testPidB))

	reports := checker.Flush()
	if len(reports) != 1 {
		t.Fatalf("want 1 report, got %+v", reports)
	}
	r := reports[0]
	if r.Status != StatusUnpaired || r.Side != SideA || r.PacketA != 1 || r.PacketB != 0 {
		t.Fatalf("unpaired report wrong: %+v", r)
	}
}

func TestBoundedCacheEviction(t *testing.T) {
	t0 := testBaseTime
	t1 := t0.Add(time.Second)
	t2 := t1.Add(time.Second)
	t3 := t2.Add(time.Second)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond, WithCacheLimit(2))

	// Feed stream A alone. Once the cache holds two boundaries every further
	// boundary evicts the oldest rather than growing the cache past the limit.
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t0)))
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1)))

	r, ok := checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t2)))
	if !ok || r.Status != StatusCacheEvicted || r.Side != SideA || r.PacketA != 1 || !r.Time.Equal(t0) {
		t.Fatalf("first eviction not reported correctly: %+v ok=%v", r, ok)
	}
	if len(checker.queueA) != 2 {
		t.Fatalf("cache grew to %d, want bounded at 2", len(checker.queueA))
	}

	r, ok = checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t3)))
	if !ok || r.Status != StatusCacheEvicted || r.PacketA != 2 || !r.Time.Equal(t1) {
		t.Fatalf("second eviction not reported correctly: %+v ok=%v", r, ok)
	}
	if len(checker.queueA) != 2 {
		t.Fatalf("cache grew to %d, want bounded at 2", len(checker.queueA))
	}

	// t2 is an A-only boundary while stream A continues, so it is missing on
	// B; t3 is A's final boundary with no counterpart possible, so it is
	// unpaired at the end of input.
	reports := checker.Flush()
	if len(reports) != 2 {
		t.Fatalf("want 2 leftover reports, got %+v", reports)
	}
	if reports[0].Status != StatusMissingOnB || reports[0].Side != SideA || !reports[0].Time.Equal(t2) {
		t.Errorf("first report wrong, want missing-on-B at t2: %+v", reports[0])
	}
	if reports[1].Status != StatusUnpaired || reports[1].Side != SideA || !reports[1].Time.Equal(t3) {
		t.Errorf("second report wrong, want A-side unpaired at t3: %+v", reports[1])
	}
}

// TestFlushLookaheadDistinguishesMissingFromOffset proves Flush does not greedily
// pair the first out-of-tolerance heads: a later within-tolerance partner proves
// the older boundary was missing, while genuinely unpaired heads become offsets.
func TestFlushLookaheadDistinguishesMissingFromOffset(t *testing.T) {
	t0 := testBaseTime
	t1 := t0.Add(2 * time.Second)
	t2 := t1.Add(2 * time.Second)
	// B's only boundary sits within tolerance of A's t2, so A's t1 is proven
	// missing on B rather than offset against B's boundary.
	bT1 := t2.Add(2 * time.Millisecond)

	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	// A: t1, t2 ; B: bT1 only.
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t1)))
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(t2)))
	checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(bT1)))

	reports := checker.Flush()
	if len(reports) != 2 {
		t.Fatalf("want 2 reports, got %+v", reports)
	}
	// t1 on A has no B counterpart at all: missing-on-B, not offset.
	if reports[0].Status != StatusMissingOnB || !reports[0].Time.Equal(t1) {
		t.Errorf("first report = %+v, want missing-on-B at t1", reports[0])
	}
	// t2(A) and bT1(B) pair within tolerance.
	if reports[1].Status != StatusMatched || !reports[1].Time.Equal(t2) {
		t.Errorf("second report = %+v, want matched at t2", reports[1])
	}
	if reports[1].Offset != bT1.Sub(t2) {
		t.Errorf("offset = %v, want %v", reports[1].Offset, bT1.Sub(t2))
	}
}

func TestCompareReadersTruncatedStream(t *testing.T) {
	// A short final read (io.ErrUnexpectedEOF) is treated as end of input.
	full := readerOf(ebpPacket(testPidA, segmentEBPBytes(testBaseTime)))
	truncated := bytes.NewReader([]byte{0x47, 0x01, 0x00})

	reports, err := CompareReaders(full, truncated, testPidA, testPidB, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error on truncated stream: %v", err)
	}
	if len(reports) != 1 || reports[0].Status != StatusUnpaired {
		t.Fatalf("want single unpaired report, got %+v", reports)
	}
}

type failingReader struct{ err error }

func (f *failingReader) Read(p []byte) (int, error) { return 0, f.err }

func TestCompareReadersPropagatesReadError(t *testing.T) {
	readErr := errors.New("disk on fire")
	reports, err := CompareReaders(
		&failingReader{err: readErr},
		readerOf(ebpPacket(testPidB, segmentEBPBytes(testBaseTime))),
		testPidA, testPidB, 5*time.Millisecond)
	if !errors.Is(err, readErr) {
		t.Fatalf("want propagated read error, got %v", err)
	}
	// The stream B boundary must still be resolved by Flush before returning.
	if len(reports) != 1 || reports[0].Status != StatusUnpaired {
		t.Fatalf("want flushed unpaired report, got %+v", reports)
	}
}

func TestFlushResetsCheckerForReuse(t *testing.T) {
	checker := NewChecker(testPidA, testPidB, 5*time.Millisecond)
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(testBaseTime)))
	first := checker.Flush()
	if len(first) != 1 || first[0].Status != StatusUnpaired {
		t.Fatalf("first round want single unpaired report, got %+v", first)
	}

	// Counters and caches reset: the first packet is numbered 1 again and the
	// new pair matches online.
	checker.AddPacket(SideA, ebpPacket(testPidA, segmentEBPBytes(testBaseTime)))
	r, ok := checker.AddPacket(SideB, ebpPacket(testPidB, segmentEBPBytes(testBaseTime)))
	if !ok || r.Status != StatusMatched || r.PacketA != 1 || r.PacketB != 1 {
		t.Fatalf("checker not reusable after Flush: %+v ok=%v", r, ok)
	}
	if leftover := checker.Flush(); len(leftover) != 0 {
		t.Fatalf("Flush after full pairing should be empty, got %+v", leftover)
	}
}

func TestStatusAndSideStrings(t *testing.T) {
	if SideA.String() != "A" || SideB.String() != "B" {
		t.Error("side labels wrong")
	}
	cases := map[Status]string{
		StatusMatched:      "matched",
		StatusOffset:       "offset",
		StatusMissingOnA:   "missing-on-A",
		StatusMissingOnB:   "missing-on-B",
		StatusDuplicate:    "duplicate",
		StatusOutOfOrder:   "out-of-order",
		StatusMissingTime:  "missing-time",
		StatusCorruptEBP:   "corrupt-ebp",
		StatusUnpaired:     "unpaired-at-end",
		StatusCacheEvicted: "cache-evicted",
		Status(0):          "unknown",
	}
	for status, want := range cases {
		if got := status.String(); got != want {
			t.Errorf("status %d String() = %q, want %q", status, got, want)
		}
	}
}
