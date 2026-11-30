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

// Package align provides bounded alignment checking of segment encoder
// boundary points (EBPs) across two MPEG transport streams, such as the
// renditions of an adaptive bitrate ladder.
//
// A Checker consumes packets from each stream on a single configured PID and
// extracts the time of every segment EBP. Boundaries are paired by EBP time,
// not by packet number or PID: the same boundary legitimately sits at
// different packet positions (and on different PIDs) in two renditions.
//
// Within-tolerance pairs are reported online as StatusMatched. Boundaries that
// cannot be paired immediately are retained in per-stream bounded caches until
// Flush, where nearest-neighbor resolution classifies them as StatusOffset
// (both sides have a boundary beyond the tolerance), StatusMissingOnA or
// StatusMissingOnB (only one side has a boundary), or StatusUnpaired
// (leftovers when the input ends). Caches never grow without limit: when a
// cache fills before a partner can arrive, its oldest boundary is reported with
// StatusCacheEvicted.
//
// A Checker is not safe for concurrent use.
package align

import (
	"sort"
	"time"

	"github.com/Comcast/gots/v3/ebp"
	"github.com/Comcast/gots/v3/packet"
	"github.com/Comcast/gots/v3/packet/adaptationfield"
)

// defaultCacheLimit bounds the number of unpaired boundaries buffered per
// stream before StatusCacheEvicted reports are emitted.
const defaultCacheLimit = 1024

// Side identifies one of the two compared streams.
type Side int

const (
	// SideA is the first stream passed to NewChecker / CompareReaders.
	SideA Side = iota + 1
	// SideB is the second stream passed to NewChecker / CompareReaders.
	SideB
)

// String returns a short label for the side.
func (s Side) String() string {
	switch s {
	case SideA:
		return "A"
	case SideB:
		return "B"
	default:
		return "unknown"
	}
}

// Status is the outcome recorded for a boundary (or boundary pair) in a
// Report. Every accepted segment boundary appears in exactly one report.
type Status int

const (
	// StatusMatched means a boundary was found on both streams within the
	// configured tolerance.
	StatusMatched Status = iota + 1
	// StatusOffset means a boundary exists on both streams but the time
	// difference exceeds the configured tolerance. Report.Offset holds the
	// signed (B minus A) difference.
	StatusOffset
	// StatusMissingOnA means a boundary exists on stream B with no
	// within-tolerance counterpart on stream A.
	StatusMissingOnA
	// StatusMissingOnB means a boundary exists on stream A with no
	// within-tolerance counterpart on stream B.
	StatusMissingOnB
	// StatusDuplicate means two segment EBPs on the same stream carry the
	// same EBP time. The second occurrence is not paired.
	StatusDuplicate
	// StatusOutOfOrder means a segment EBP time is earlier than a previously
	// accepted time on the same stream. It is not paired.
	StatusOutOfOrder
	// StatusMissingTime means a segment EBP was present but did not carry a
	// time field, so it cannot be paired.
	StatusMissingTime
	// StatusCorruptEBP means transport private data tagged as an EBP could
	// not be parsed. Report.Err holds the parse error.
	StatusCorruptEBP
	// StatusUnpaired means a boundary remained unpaired when Flush was called
	// because the input ended without a counterpart.
	StatusUnpaired
	// StatusCacheEvicted means a boundary was dropped because the bounded
	// per-stream cache filled before a counterpart arrived.
	StatusCacheEvicted
)

// String returns a stable, human-readable name for the status.
func (s Status) String() string {
	switch s {
	case StatusMatched:
		return "matched"
	case StatusOffset:
		return "offset"
	case StatusMissingOnA:
		return "missing-on-A"
	case StatusMissingOnB:
		return "missing-on-B"
	case StatusDuplicate:
		return "duplicate"
	case StatusOutOfOrder:
		return "out-of-order"
	case StatusMissingTime:
		return "missing-time"
	case StatusCorruptEBP:
		return "corrupt-ebp"
	case StatusUnpaired:
		return "unpaired-at-end"
	case StatusCacheEvicted:
		return "cache-evicted"
	default:
		return "unknown"
	}
}

// Report describes the alignment outcome for one segment boundary or one
// boundary pair.
//
// For pair statuses (StatusMatched, StatusOffset) both PacketA and PacketB are
// set, Time holds the stream A boundary time and Offset is B minus A. For
// single-side statuses Side identifies the owning stream, Time holds that
// boundary's time (zero when no time is available) and the relevant packet
// number is set.
type Report struct {
	// Status is the classification of this report.
	Status Status
	// Side is the stream owning the boundary for single-side statuses. It is
	// zero for pair statuses.
	Side Side
	// Time is the EBP time of the boundary, or the stream A time for pairs.
	// It is the zero time when no time could be extracted.
	Time time.Time
	// PacketA is the 1-based packet number on stream A. Zero means no stream
	// A boundary participates in the report.
	PacketA uint64
	// PacketB is the 1-based packet number on stream B. Zero means no stream
	// B boundary participates in the report.
	PacketB uint64
	// Offset is the signed time difference (stream B time minus stream A
	// time) for pair statuses, and zero otherwise.
	Offset time.Duration
	// Err holds the parse error for StatusCorruptEBP reports.
	Err error
}

// boundary is one accepted segment EBP awaiting a partner.
type boundary struct {
	t      time.Time
	packet uint64
}

// Checker aligns segment EBPs found on one PID per input stream.
type Checker struct {
	pidA       int
	pidB       int
	tolerance  time.Duration
	cacheLimit int

	queueA []boundary
	queueB []boundary

	lastA     time.Time
	lastB     time.Time
	haveLastA bool
	haveLastB bool

	packetCountA uint64
	packetCountB uint64
}

// Option customizes a Checker.
type Option func(*Checker)

// WithCacheLimit sets the maximum number of unpaired boundaries buffered per
// stream. When the limit is reached the oldest boundary is reported as
// StatusCacheEvicted instead of being retained. Non-positive values are
// ignored. The default limit is 1024.
func WithCacheLimit(limit int) Option {
	return func(c *Checker) {
		if limit > 0 {
			c.cacheLimit = limit
		}
	}
}

// NewChecker builds a Checker that compares EBPs on pidA in stream A and pidB
// in stream B. Boundary times within tolerance are considered a match.
func NewChecker(pidA, pidB int, tolerance time.Duration, opts ...Option) *Checker {
	c := &Checker{
		pidA:       pidA,
		pidB:       pidB,
		tolerance:  tolerance,
		cacheLimit: defaultCacheLimit,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// AddPacket feeds one packet from the given side into the checker. Packet
// numbers advance for every packet on the stream, including packets on other
// PIDs, so they reflect the position in the transport stream. The bool result
// reports whether a Report was produced.
func (c *Checker) AddPacket(side Side, pkt *packet.Packet) (Report, bool) {
	targetPID := c.pidA
	if side == SideB {
		targetPID = c.pidB
		c.packetCountB++
	} else {
		c.packetCountA++
	}

	// Only the configured PID carries boundaries relevant to this check.
	if packet.Pid(pkt) != targetPID {
		return Report{}, false
	}

	raw, err := adaptationfield.EncoderBoundaryPoint(pkt)
	if err != nil {
		// No EBP in this packet; it is ordinary stream data.
		return Report{}, false
	}

	bp, err := ebp.ReadEncoderBoundaryPoint(raw)
	if err != nil {
		return c.singleReport(StatusCorruptEBP, side, time.Time{}, err), true
	}

	// Only segment EBPs delimit segment boundaries; fragment-only and empty
	// EBPs are ignored.
	if !bp.SegmentFlag() {
		return Report{}, false
	}

	if !bp.TimeFlag() {
		return c.singleReport(StatusMissingTime, side, time.Time{}, nil), true
	}

	t := bp.EBPTime()

	last, haveLast := c.lastTime(side)
	if haveLast {
		switch {
		case t.Equal(last):
			return c.singleReport(StatusDuplicate, side, t, nil), true
		case t.Before(last):
			return c.singleReport(StatusOutOfOrder, side, t, nil), true
		}
	}
	c.setLastTime(side, t)

	entry := boundary{t: t, packet: c.packetNumber(side)}
	c.enqueue(side, entry)

	if r, ok := c.evictIfFull(side); ok {
		return r, true
	}

	// Only within-tolerance pairs can be confirmed online. Anything farther
	// apart is retained so a later boundary can still prove the older one was
	// missing rather than offset; Flush performs the final resolution.
	if r, ok := c.matchHead(); ok {
		return r, true
	}
	return Report{}, false
}

// taggedBoundary attaches its owning side to a buffered boundary.
type taggedBoundary struct {
	side  Side
	entry boundary
}

// Flush resolves every boundary still buffered. It must be called once both
// input streams have been fully consumed.
//
// Resolution runs in two phases. First, every within-tolerance cross-side pair
// is matched globally with a two-pointer scan, so interleaved missing
// boundaries cannot steal a partner; matched pairs act as segment anchors.
// The unmatched survivors are then merged by time:
//
//   - Two adjacent cross-side survivors with no anchor between them are
//     nearest neighbors in the same segment gap, i.e. an offset pair.
//   - A cross-side survivor separated from its neighbor by an anchor, or any
//     same-side survivor, is missing on the other stream, provided its own
//     stream still continues with later boundaries.
//   - A survivor that is the last boundary of its stream, with no possibility
//     of a later counterpart, is unpaired at the end of input.
//
// The returned reports are ordered by EBP time. After Flush the checker is
// reset and ready for reuse.
func (c *Checker) Flush() []Report {
	usedA := make([]bool, len(c.queueA))
	usedB := make([]bool, len(c.queueB))
	var reports []Report
	var anchorTimes []time.Time

	// Phase 1: global within-tolerance matching. Both queues are time-sorted,
	// so a two-pointer scan pairs each boundary with its closest available
	// counterpart. Matched pair times become anchors that delimit segments.
	i, j := 0, 0
	for i < len(c.queueA) && j < len(c.queueB) {
		diff := c.queueB[j].t.Sub(c.queueA[i].t)
		if absDuration(diff) <= c.tolerance {
			reports = append(reports, pairReport(StatusMatched, c.queueA[i], c.queueB[j]))
			anchorTimes = append(anchorTimes, c.queueA[i].t)
			usedA[i], usedB[j] = true, true
			i++
			j++
			continue
		}
		if diff > 0 {
			i++ // A boundary is older; no later B boundary can be closer.
		} else {
			j++
		}
	}

	// Phase 2: classify the unmatched survivors, merged in time order.
	var lastA, lastB time.Time
	if len(c.queueA) > 0 {
		lastA = c.queueA[len(c.queueA)-1].t
	}
	if len(c.queueB) > 0 {
		lastB = c.queueB[len(c.queueB)-1].t
	}

	var survivors []taggedBoundary
	for k, entry := range c.queueA {
		if !usedA[k] {
			survivors = append(survivors, taggedBoundary{SideA, entry})
		}
	}
	for k, entry := range c.queueB {
		if !usedB[k] {
			survivors = append(survivors, taggedBoundary{SideB, entry})
		}
	}
	sortBoundaries(survivors)

	hasAnchorBetween := func(lo, hi time.Time) bool {
		for _, at := range anchorTimes {
			if at.After(lo) && at.Before(hi) {
				return true
			}
		}
		return false
	}
	isLastOnStream := func(s Side, t time.Time) bool {
		if s == SideA {
			return t.Equal(lastA)
		}
		return t.Equal(lastB)
	}

	for k := 0; k < len(survivors); {
		cur := survivors[k]
		// An offset needs two cross-side survivors in the same gap between
		// matched anchors. An anchor between them means they belong to
		// different segments, so each is an independent missing boundary.
		if k+1 < len(survivors) && cur.side != survivors[k+1].side &&
			!hasAnchorBetween(cur.entry.t, survivors[k+1].entry.t) {
			a, b := cur.entry, survivors[k+1].entry
			if cur.side == SideB {
				a, b = b, a
			}
			reports = append(reports, pairReport(StatusOffset, a, b))
			k += 2
			continue
		}
		// Single survivor. If its stream still has later boundaries the
		// counterpart is genuinely missing; if this is the stream's last
		// boundary no counterpart can arrive anymore.
		if isLastOnStream(cur.side, cur.entry.t) {
			reports = append(reports, c.singleFromEntry(StatusUnpaired, cur.side, cur.entry))
		} else {
			status := StatusMissingOnB
			if cur.side == SideB {
				status = StatusMissingOnA
			}
			reports = append(reports, c.singleFromEntry(status, cur.side, cur.entry))
		}
		k++
	}

	sortReports(reports)
	c.reset()
	return reports
}

// sortBoundaries orders tagged boundaries by EBP time using insertion sort;
// survivor lists are short (bounded by the per-stream cache limit) and already
// nearly sorted because each input queue is itself time-sorted.
func sortBoundaries(in []taggedBoundary) {
	for k := 1; k < len(in); k++ {
		for m := k; m > 0 && in[m].entry.t.Before(in[m-1].entry.t); m-- {
			in[m-1], in[m] = in[m], in[m-1]
		}
	}
}

// sortReports orders Flush results by EBP time, with side and status as
// deterministic tiebreakers.
func sortReports(in []Report) {
	sort.SliceStable(in, func(x, y int) bool {
		if !in[x].Time.Equal(in[y].Time) {
			return in[x].Time.Before(in[y].Time)
		}
		if in[x].Side != in[y].Side {
			return in[x].Side < in[y].Side
		}
		return in[x].Status < in[y].Status
	})
}

func (c *Checker) reset() {
	c.queueA = nil
	c.queueB = nil
	c.lastA = time.Time{}
	c.lastB = time.Time{}
	c.haveLastA = false
	c.haveLastB = false
	c.packetCountA = 0
	c.packetCountB = 0
}

// matchHead emits a pair while both queue heads fall within tolerance.
func (c *Checker) matchHead() (Report, bool) {
	if len(c.queueA) == 0 || len(c.queueB) == 0 {
		return Report{}, false
	}
	a := c.queueA[0]
	b := c.queueB[0]
	if absDuration(b.t.Sub(a.t)) > c.tolerance {
		return Report{}, false
	}
	c.queueA = c.queueA[1:]
	c.queueB = c.queueB[1:]
	return pairReport(StatusMatched, a, b), true
}

// evictIfFull enforces the bounded cache on the side that just received a
// boundary. Eviction happens before head matching so retained entries always
// stay within the configured limit.
func (c *Checker) evictIfFull(side Side) (Report, bool) {
	q := c.queueA
	if side == SideB {
		q = c.queueB
	}
	if len(q) <= c.cacheLimit {
		return Report{}, false
	}
	oldest := q[0]
	if side == SideB {
		c.queueB = c.queueB[1:]
	} else {
		c.queueA = c.queueA[1:]
	}
	return c.singleFromEntry(StatusCacheEvicted, side, oldest), true
}

func (c *Checker) enqueue(side Side, entry boundary) {
	if side == SideB {
		c.queueB = append(c.queueB, entry)
		return
	}
	c.queueA = append(c.queueA, entry)
}

func (c *Checker) lastTime(side Side) (time.Time, bool) {
	if side == SideB {
		return c.lastB, c.haveLastB
	}
	return c.lastA, c.haveLastA
}

func (c *Checker) setLastTime(side Side, t time.Time) {
	if side == SideB {
		c.lastB = t
		c.haveLastB = true
		return
	}
	c.lastA = t
	c.haveLastA = true
}

func (c *Checker) packetNumber(side Side) uint64 {
	if side == SideB {
		return c.packetCountB
	}
	return c.packetCountA
}

func (c *Checker) singleReport(status Status, side Side, t time.Time, parseErr error) Report {
	r := Report{Status: status, Side: side, Time: t, Err: parseErr}
	if side == SideB {
		r.PacketB = c.packetCountB
	} else {
		r.PacketA = c.packetCountA
	}
	return r
}

func (c *Checker) singleFromEntry(status Status, side Side, entry boundary) Report {
	r := Report{Status: status, Side: side, Time: entry.t}
	if side == SideB {
		r.PacketB = entry.packet
	} else {
		r.PacketA = entry.packet
	}
	return r
}

func pairReport(status Status, a, b boundary) Report {
	return Report{
		Status:  status,
		Time:    a.t,
		PacketA: a.packet,
		PacketB: b.packet,
		Offset:  b.t.Sub(a.t),
	}
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
