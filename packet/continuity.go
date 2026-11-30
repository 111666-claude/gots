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

// ContinuityEventType classifies the continuity relationship observed
// between two payload-bearing packets of the same PID.
type ContinuityEventType uint8

const (
	// ContinuityOK means the 4-bit continuity counter advanced by exactly
	// one (modulo 16) from the previous payload packet of the PID.
	ContinuityOK ContinuityEventType = iota
	// ContinuityMissing means one or more packets were lost: the continuity
	// counter jumped forward by more than one (modulo 16). The number of
	// missing payload packets is recorded in ContinuityEvent.Lost.
	ContinuityMissing
	// ContinuityDuplicate means the continuity counter did not advance
	// between two payload-bearing packets of the PID, which is only legal
	// when the previous packet carried no payload.
	ContinuityDuplicate
)

// String returns a human readable name for the event type.
func (t ContinuityEventType) String() string {
	switch t {
	case ContinuityMissing:
		return "missing"
	case ContinuityDuplicate:
		return "duplicate"
	default:
		return "ok"
	}
}

// ContinuityEvent records a single continuity observation for one PID at
// one position in the transport stream.
type ContinuityEvent struct {
	// Type is the kind of continuity observation. OK events are not stored.
	Type ContinuityEventType
	// PID is the packet identifier the event belongs to.
	PID int
	// CC is the 4-bit continuity counter of the packet at PacketIndex.
	CC uint8
	// ExpectedCC is the continuity counter that was expected on this packet.
	// It is only populated for ContinuityMissing events.
	ExpectedCC uint8
	// Lost is the number of payload packets presumed missing between the
	// previous packet and this one. It is only non-zero for ContinuityMissing.
	Lost int
	// PacketIndex is the zero-based position of the packet in the stream as
	// fed to the checker, counting every packet including null packets and
	// adaptation-field-only packets.
	PacketIndex int64
	// PrevPacketIndex is the stream position of the previous packet of the
	// same PID that carried a payload.
	PrevPacketIndex int64
}

// PIDContinuityStats is the accumulated continuity state for one PID.
type PIDContinuityStats struct {
	// PID is the packet identifier these statistics describe.
	PID int
	// Packets is the total number of packets seen for the PID, including
	// adaptation-field-only packets. Null packets are never counted.
	Packets int64
	// PayloadPackets is the number of packets for the PID that carry a
	// payload and therefore participate in continuity-counter checking.
	PayloadPackets int64
	// AdaptationOnly is the number of packets that carry an adaptation
	// field but no payload. Their continuity counter is not incremented.
	AdaptationOnly int64
	// MissingEvents is the number of times a counter jump was observed.
	MissingEvents int64
	// DuplicateEvents is the number of times a counter failed to advance
	// between payload packets.
	DuplicateEvents int64
	// LostPackets is the total number of payload packets presumed missing,
	// summed across every missing event.
	LostPackets int64
	// Resets is the number of times the adaptation-field discontinuity
	// indicator re-anchored the expected counter for the PID.
	Resets int64
	// LastCC is the continuity counter of the most recent payload packet,
	// or -1 if no payload packet has been seen yet.
	LastCC int
}

// ContinuityChecker incrementally verifies the per-PID continuity counters
// of an MPEG transport stream. Feed packets one at a time with WritePacket
// and collect the bounded event log with Events or the per-PID totals with
// Stats once the end of the input is reached.
//
// State is kept per PID only (at most 8192 PIDs) and the retained event log
// is capped, so memory does not grow with the number of packets processed.
// ContinuityChecker is not safe for concurrent use.
type ContinuityChecker interface {
	// WritePacket feeds one transport packet into the checker and returns
	// the continuity event it produced, if any. Adaptation-field-only
	// packets, null packets and the first packet of each PID produce nil.
	WritePacket(pkt *Packet) *ContinuityEvent
	// Events returns the retained events in stream order, oldest first.
	// When the configured cap is reached the oldest events are dropped and
	// counted as reported by DroppedEvents.
	Events() []ContinuityEvent
	// DroppedEvents reports how many events were discarded because the
	// retained event log was full.
	DroppedEvents() int64
	// Stats returns the accumulated continuity state for every PID, sorted
	// by PID. The null PID (0x1fff) is never included.
	Stats() []PIDContinuityStats
	// Reset clears all per-PID state, the event log and the packet index.
	Reset()
}

// defaultMaxEvents bounds the retained event log unless overridden with
// WithMaxEvents.
const defaultMaxEvents = 1024

// ContinuityOption configures a ContinuityChecker at construction time.
type ContinuityOption func(*continuityChecker)

// WithMaxEvents caps the number of events retained by the checker. When the
// cap is reached the oldest retained events are overwritten. A non-positive
// value restores the default cap.
func WithMaxEvents(max int) ContinuityOption {
	return func(c *continuityChecker) {
		if max > 0 {
			c.maxEvents = max
		}
	}
}

// continuityState is the running state for a single PID. It has a fixed size
// so the checker's memory is bounded by the number of distinct PIDs.
type continuityState struct {
	stats           PIDContinuityStats
	lastCC          uint8
	hasLast         bool
	lastPacketIndex int64
}

type continuityChecker struct {
	states      map[int]*continuityState
	events      []ContinuityEvent
	maxEvents   int
	head        int // index of the oldest retained event in the ring
	eventCount  int
	dropped     int64
	packetIndex int64
}

// NewContinuityChecker creates a ContinuityChecker ready to receive packets.
func NewContinuityChecker(options ...ContinuityOption) ContinuityChecker {
	c := &continuityChecker{
		states:    make(map[int]*continuityState),
		maxEvents: defaultMaxEvents,
	}
	for _, option := range options {
		option(c)
	}
	c.events = make([]ContinuityEvent, c.maxEvents)
	return c
}

// discontinuityIndicatorSet reports whether the packet carries an adaptation
// field whose discontinuity indicator (ISO 13818-1, table 2-7) is set. The
// flags byte only exists when the adaptation field length is non-zero.
func discontinuityIndicatorSet(pkt *Packet) bool {
	if !ContainsAdaptationField(pkt) {
		return false
	}
	if pkt[4] == 0 {
		return false // zero-length adaptation field is stuffing only
	}
	return pkt[5]&0x80 != 0
}

func (c *continuityChecker) WritePacket(pkt *Packet) *ContinuityEvent {
	idx := c.packetIndex
	c.packetIndex++

	// Null packets (PID 0x1fff) carry no meaningful continuity counter and
	// are excluded from all checking per the transport stream semantics.
	pid := Pid(pkt)
	if pid == NullPacketPid {
		return nil
	}

	st := c.states[pid]
	if st == nil {
		st = &continuityState{stats: PIDContinuityStats{PID: pid, LastCC: -1}}
		c.states[pid] = st
	}
	st.stats.Packets++

	// The discontinuity indicator re-anchors the expected counter: whatever
	// counter this packet carries becomes the new baseline, so the jump from
	// the previous packet is not reported as a loss.
	if discontinuityIndicatorSet(pkt) {
		st.stats.Resets++
		st.lastCC = ContinuityCounter(pkt)
		st.hasLast = true
		st.lastPacketIndex = idx
		if ContainsPayload(pkt) {
			st.stats.PayloadPackets++
			st.stats.LastCC = int(st.lastCC)
		} else {
			st.stats.AdaptationOnly++
		}
		return nil
	}

	// Packets without a payload (adaptation-field-only, AFC == 10) repeat the
	// previous counter and must not advance it, so they are not checked.
	if !ContainsPayload(pkt) {
		st.stats.AdaptationOnly++
		return nil
	}

	st.stats.PayloadPackets++
	cc := ContinuityCounter(pkt)
	st.stats.LastCC = int(cc)

	if !st.hasLast {
		// First payload packet of the PID: nothing to compare against.
		st.lastCC = cc
		st.hasLast = true
		st.lastPacketIndex = idx
		return nil
	}

	var event *ContinuityEvent
	delta := int((cc - st.lastCC) & 0x0f)
	switch {
	case delta == 0:
		st.stats.DuplicateEvents++
		event = &ContinuityEvent{
			Type:            ContinuityDuplicate,
			PID:             pid,
			CC:              cc,
			ExpectedCC:      (st.lastCC + 1) & 0x0f,
			PacketIndex:     idx,
			PrevPacketIndex: st.lastPacketIndex,
		}
	case delta > 1:
		lost := delta - 1
		st.stats.MissingEvents++
		st.stats.LostPackets += int64(lost)
		event = &ContinuityEvent{
			Type:            ContinuityMissing,
			PID:             pid,
			CC:              cc,
			ExpectedCC:      (st.lastCC + 1) & 0x0f,
			Lost:            lost,
			PacketIndex:     idx,
			PrevPacketIndex: st.lastPacketIndex,
		}
	}

	// The observed counter becomes the baseline for the next payload packet
	// in every case, including duplicates and losses.
	st.lastCC = cc
	st.lastPacketIndex = idx
	if event != nil {
		c.retain(*event)
	}
	return event
}

// retain stores a copy of the event in the fixed-size ring, overwriting the
// oldest event and bumping the dropped counter when the ring is full.
func (c *continuityChecker) retain(event ContinuityEvent) {
	if c.eventCount < c.maxEvents {
		c.events[c.eventCount] = event
		c.eventCount++
		return
	}
	c.events[c.head] = event
	c.head = (c.head + 1) % c.maxEvents
	c.dropped++
}

func (c *continuityChecker) Events() []ContinuityEvent {
	out := make([]ContinuityEvent, c.eventCount)
	for i := 0; i < c.eventCount; i++ {
		out[i] = c.events[(c.head+i)%c.maxEvents]
	}
	return out
}

func (c *continuityChecker) DroppedEvents() int64 {
	return c.dropped
}

func (c *continuityChecker) Stats() []PIDContinuityStats {
	out := make([]PIDContinuityStats, 0, len(c.states))
	for _, st := range c.states {
		out = append(out, st.stats)
	}
	// Sort by PID so the summary is deterministic regardless of map order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].PID > out[j].PID; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

func (c *continuityChecker) Reset() {
	c.states = make(map[int]*continuityState)
	c.events = make([]ContinuityEvent, c.maxEvents)
	c.head = 0
	c.eventCount = 0
	c.dropped = 0
	c.packetIndex = 0
}
