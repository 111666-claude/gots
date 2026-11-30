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

package scte35

import (
	"github.com/Comcast/gots/v3"
)

// StateSnapshot is an opaque, in-process capture of a State at a single point
// in time. A snapshot copies the open event stack, the de-duplication ring and
// the blackout bookkeeping, so that a State can be forked into independent
// branches: call Snapshot on the shared State, then Restore the same snapshot
// onto separate State values and drive each one with its own descriptor
// sequence. Processing close, duplicate or resumption signals on a restored
// branch never changes the snapshot, any other branch, or the original State.
//
// Snapshots are only valid within the process that created them and can only be
// consumed by State.Restore. They cannot be implemented outside this package.
type StateSnapshot interface {
	// isStateSnapshot seals the interface: only values produced by
	// State.Snapshot can be restored, so hand-built values are rejected by
	// State.Restore instead of being interpreted as state.
	isStateSnapshot()
}

// stateSnapshot is the concrete, package-private capture held behind the
// StateSnapshot interface.
type stateSnapshot struct {
	open         []SegmentationDescriptor
	received     []*receivedElem
	receivedHead int
	blackoutIdx  int
	inBlackout   bool
}

func (*stateSnapshot) isStateSnapshot() {}

// Snapshot returns an independent, in-process capture of the state. The
// captured open events, de-duplication ring entries and blackout flags are
// deep-copied into fresh backing arrays, so later mutations of either the
// state or any state restored from the returned snapshot cannot affect each
// other. The descriptors themselves are treated as immutable values and are
// shared by reference, matching how Open and ProcessDescriptor already pass
// them around.
func (s *state) Snapshot() StateSnapshot {
	snap := &stateSnapshot{
		receivedHead: s.receivedHead,
		blackoutIdx:  s.blackoutIdx,
		inBlackout:   s.inBlackout,
	}
	snap.open = make([]SegmentationDescriptor, len(s.open))
	copy(snap.open, s.open)
	snap.received = make([]*receivedElem, receivedRingLen)
	for i, e := range s.received {
		if e == nil {
			continue
		}
		dup := &receivedElem{pts: e.pts}
		if e.descs != nil {
			dup.descs = make([]SegmentationDescriptor, len(e.descs))
			copy(dup.descs, e.descs)
		}
		snap.received[i] = dup
	}
	return snap
}

// Restore replaces the receiver's state with the captured state. The snapshot
// is validated and deep-copied before the receiver is touched, so an invalid
// snapshot leaves the receiver unchanged and returns
// gots.ErrSCTE35InvalidStateSnapshot. A restored state is fully independent
// of the snapshot: subsequent ProcessDescriptor, Open and Close calls on
// either side never mutate the other.
func (s *state) Restore(snapshot StateSnapshot) error {
	snap, ok := snapshot.(*stateSnapshot)
	if !ok {
		// nil snapshots, foreign implementations and hand-built values all
		// land here and are rejected deterministically.
		return gots.ErrSCTE35InvalidStateSnapshot
	}
	if err := validateSnapshot(snap); err != nil {
		return err
	}

	restored := &state{
		receivedHead: snap.receivedHead,
		blackoutIdx:  snap.blackoutIdx,
		inBlackout:   snap.inBlackout,
		open:         make([]SegmentationDescriptor, len(snap.open)),
		received:     make([]*receivedElem, len(snap.received)),
	}
	copy(restored.open, snap.open)
	for i, e := range snap.received {
		if e == nil {
			continue
		}
		dup := &receivedElem{pts: e.pts}
		if e.descs != nil {
			dup.descs = make([]SegmentationDescriptor, len(e.descs))
			copy(dup.descs, e.descs)
		}
		restored.received[i] = dup
	}
	// Only swap in the new state once every copy has succeeded, keeping the
	// receiver untouched on any failure.
	s.open = restored.open
	s.received = restored.received
	s.receivedHead = restored.receivedHead
	s.blackoutIdx = restored.blackoutIdx
	s.inBlackout = restored.inBlackout
	return nil
}

// validateSnapshot enforces a deterministic contract on the captured state.
// A zero-value state (empty open stack, empty de-duplication ring, no
// blackout) is valid; every index and slice relationship must otherwise be
// consistent with what ProcessDescriptor can produce.
func validateSnapshot(snap *stateSnapshot) error {
	if len(snap.received) != receivedRingLen {
		return gots.ErrSCTE35InvalidStateSnapshot
	}
	if snap.receivedHead < 0 || snap.receivedHead >= receivedRingLen {
		return gots.ErrSCTE35InvalidStateSnapshot
	}
	if snap.blackoutIdx < 0 || snap.blackoutIdx > len(snap.open) {
		return gots.ErrSCTE35InvalidStateSnapshot
	}
	// Note: a ProgramResumption clears inBlackout without resetting
	// blackoutIdx (see ProcessDescriptor), so a non-zero blackoutIdx with
	// inBlackout == false is a state the existing code legitimately produces.
	for _, d := range snap.open {
		if d == nil {
			return gots.ErrSCTE35InvalidStateSnapshot
		}
	}
	for _, e := range snap.received {
		if e == nil {
			continue
		}
		if len(e.descs) == 0 {
			return gots.ErrSCTE35InvalidStateSnapshot
		}
		for _, d := range e.descs {
			if d == nil {
				return gots.ErrSCTE35InvalidStateSnapshot
			}
		}
	}
	return nil
}
