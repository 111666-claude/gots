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
	"github.com/Comcast/gots/v2"
)

const (
	// pcrModuloTicks is the number of 27 MHz ticks represented by the 33-bit
	// PCR base combined with the 9-bit PCR extension. Every raw PCR value is in
	// the range [0, pcrModuloTicks).
	pcrModuloTicks = 1 << 33 * 300 // 2,576,980,377,600 ticks (~26.5 hours)

	// maxPCRIntervalTicks is the maximum permitted time, in 27 MHz ticks,
	// between two consecutive PCR values of the same PID. ISO/IEC 13818-1
	// limits this interval to 100 ms. A backwards jump that still fits inside
	// this window once a PCR base wraparound is assumed is treated as a
	// genuine wraparound; a larger jump is reported as an error.
	maxPCRIntervalTicks = 2_700_000 // 100 ms at 27 MHz
)

// PCRSample is one expanded PCR reading taken from a packet.
type PCRSample struct {
	// PID is the Packet Identifier of the packet carrying the PCR.
	PID int
	// PacketIndex is the zero-based index, within the stream fed to
	// PCRTimeline.AddPacket, of the packet carrying the PCR.
	PacketIndex int
	// Segment is the zero-based timeline segment number for this PID. A new
	// segment is started whenever an adaptation field discontinuity
	// indicator is observed before a PCR.
	Segment int
	// Ticks is the PCR expressed on an unwrapped 27 MHz timeline. Within a
	// segment, 33-bit PCR base wraparounds are expanded so that Ticks keeps
	// increasing; the first sample of each segment restarts at the raw PCR
	// value of that packet.
	Ticks uint64
	// Raw is the unmodified 27 MHz PCR value as extracted from the packet,
	// in the range [0, 2^33*300).
	Raw uint64
}

// pcrState holds the per-PID timeline state.
type pcrState struct {
	// segment is the segment number the next PCR of this PID belongs to.
	segment int
	// lastRaw is the raw PCR value of the previous sample.
	lastRaw uint64
	// lastTicks is the expanded tick count of the previous sample.
	lastTicks uint64
	// pendingDiscontinuity is set when a discontinuity indicator has been
	// seen on a packet of this PID and is consumed by the next PCR.
	pendingDiscontinuity bool
	// hasPCR is true once a PCR has been observed for this PID.
	hasPCR bool
}

// PCRTimeline reconstructs, per PID, a continuous Program Clock Reference
// timeline from the packets of a transport stream.
//
// Raw PCR values are 42-bit 27 MHz counters built from a 33-bit base and a
// 9-bit extension, so they wrap roughly every 26.5 hours. PCRTimeline expands
// these wraparounds into monotonically increasing tick counts and tracks each
// PID independently, so packets of different PIDs and packets without PCRs
// may be interleaved freely.
//
// An adaptation field discontinuity indicator (ISO/IEC 13818-1) ends the
// current segment; the next PCR of that PID starts a new segment. A backwards
// jump without a discontinuity indicator is only accepted when it is
// consistent with a PCR base wraparound, i.e. the implied forward gap does
// not exceed the maximum permitted PCR interval (100 ms). Any other backwards
// jump is reported as gots.ErrPCRBackward and the timeline state is left
// unchanged.
//
// PCRTimeline is not safe for concurrent use. The single-packet helpers
// gots.ExtractPCR and AdaptationField.PCR are unaffected by this type.
type PCRTimeline struct {
	pids        map[int]*pcrState
	packetCount int
}

// NewPCRTimeline creates an empty PCRTimeline.
func NewPCRTimeline() *PCRTimeline {
	return &PCRTimeline{pids: make(map[int]*pcrState)}
}

// Reset drops all per-PID state, including segment numbers and packet
// counters, so the timeline can be reused on a new stream.
func (t *PCRTimeline) Reset() {
	t.pids = make(map[int]*pcrState)
	t.packetCount = 0
}

// Segment returns the current segment number of a PID. PIDs without any PCR
// return 0. The segment of the last sample produced for the PID is returned.
func (t *PCRTimeline) Segment(pid int) int {
	if s, ok := t.pids[pid]; ok {
		return s.segment
	}
	return 0
}

// AddPacket feeds one transport stream packet into the timeline. The packet's
// position in the stream is tracked internally, so packets must be supplied in
// order. Packets without an adaptation field or without a PCR only update the
// stream position.
//
// A non-nil PCRSample is returned when the packet carries a PCR. A backwards
// PCR jump that cannot be explained as a wraparound returns
// gots.ErrPCRBackward together with a nil sample, without changing the
// timeline.
func (t *PCRTimeline) AddPacket(pkt *Packet) (*PCRSample, error) {
	index := t.packetCount
	t.packetCount++

	pid := Pid(pkt)
	state, ok := t.pids[pid]
	if !ok {
		state = &pcrState{}
		t.pids[pid] = state
	}

	af, err := pkt.AdaptationField()
	if err != nil {
		// No adaptation field: nothing that can carry a discontinuity
		// indicator or a PCR.
		return nil, nil
	}

	// An adaptation field length of zero is stuffing only and carries
	// neither flags nor a PCR.
	if af.Length() == 0 {
		return nil, nil
	}

	discontinuous, err := af.Discontinuity()
	if err != nil {
		return nil, err
	}
	if discontinuous {
		state.pendingDiscontinuity = true
	}

	hasPCR, err := af.HasPCR()
	if err != nil {
		return nil, err
	}
	if !hasPCR {
		return nil, nil
	}

	raw, err := af.PCR()
	if err != nil {
		return nil, err
	}

	// A discontinuity indicator takes effect at the next PCR of the PID,
	// which is this packet. The first observed PCR always begins segment 0.
	startNewSegment := state.pendingDiscontinuity && state.hasPCR
	state.pendingDiscontinuity = false

	if startNewSegment {
		state.segment++
		state.lastRaw = raw
		state.lastTicks = raw
		return t.sample(pid, index, raw), nil
	}

	if !state.hasPCR {
		state.hasPCR = true
		state.lastRaw = raw
		state.lastTicks = raw
		return t.sample(pid, index, raw), nil
	}

	if raw >= state.lastRaw {
		// Normal forward movement, including an unchanged PCR.
		state.lastTicks += raw - state.lastRaw
		state.lastRaw = raw
		return t.sample(pid, index, raw), nil
	}

	// The raw value went backwards. This is only valid for a 33-bit PCR
	// base wraparound, which implies a forward gap of (modulo - last + raw).
	delta := pcrModuloTicks - state.lastRaw + raw
	if delta > maxPCRIntervalTicks {
		// Not a plausible wraparound: refuse to silently reinterpret the
		// jump and leave the timeline state untouched.
		return nil, gots.ErrPCRBackward
	}

	state.lastTicks += delta
	state.lastRaw = raw
	return t.sample(pid, index, raw), nil
}

// sample builds the PCRSample for the current state of a PID.
func (t *PCRTimeline) sample(pid, index int, raw uint64) *PCRSample {
	state := t.pids[pid]
	return &PCRSample{
		PID:         pid,
		PacketIndex: index,
		Segment:     state.segment,
		Ticks:       state.lastTicks,
		Raw:         raw,
	}
}
