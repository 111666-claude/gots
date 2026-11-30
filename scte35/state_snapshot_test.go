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
	"encoding/base64"
	"testing"

	"github.com/Comcast/gots/v3"
)

// mustDescriptor parses a base64 SCTE-35 signal (with a leading pointer-field
// zero byte) and returns its first descriptor, failing the test on any error.
func mustDescriptor(t *testing.T, b64 string) SegmentationDescriptor {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	scte, err := NewSCTE35(append([]byte{0x00}, raw...))
	if err != nil {
		t.Fatalf("NewSCTE35 failed: %v", err)
	}
	if len(scte.Descriptors()) == 0 {
		t.Fatal("parsed signal contains no descriptors")
	}
	return scte.Descriptors()[0]
}

// mustParseBytes parses a raw SCTE-35 byte slice and returns its first
// descriptor, failing the test on any error.
func mustParseBytes(t *testing.T, data []byte) SegmentationDescriptor {
	t.Helper()
	scte, err := NewSCTE35(data)
	if err != nil {
		t.Fatalf("NewSCTE35 failed: %v", err)
	}
	if len(scte.Descriptors()) == 0 {
		t.Fatal("parsed signal contains no descriptors")
	}
	return scte.Descriptors()[0]
}

// openTypeIDs returns the TypeID of every currently open descriptor, in
// stack order.
func openTypeIDs(s State) []SegDescType {
	got := make([]SegDescType, 0)
	for _, d := range s.Open() {
		got = append(got, d.TypeID())
	}
	return got
}

// assertOpenCount fails the test unless exactly n descriptors are open.
func assertOpenCount(t *testing.T, s State, n int, label string) {
	t.Helper()
	if got := len(s.Open()); got != n {
		t.Errorf("%s: expected %d open descriptors, got %d", label, n, got)
	}
}

// assertEqualStates checks that two states expose the same open stack and the
// same internal de-duplication/blackout bookkeeping.
func assertEqualStates(t *testing.T, a, b *state, label string) {
	t.Helper()
	if len(a.open) != len(b.open) {
		t.Errorf("%s: open length %d != %d", label, len(a.open), len(b.open))
	}
	for i := range a.open {
		if i >= len(b.open) || !a.open[i].Equal(b.open[i]) {
			t.Errorf("%s: open[%d] differs", label, i)
		}
	}
	if a.receivedHead != b.receivedHead {
		t.Errorf("%s: receivedHead %d != %d", label, a.receivedHead, b.receivedHead)
	}
	if a.inBlackout != b.inBlackout || a.blackoutIdx != b.blackoutIdx {
		t.Errorf("%s: blackout flags differ (%v/%d vs %v/%d)", label,
			a.inBlackout, a.blackoutIdx, b.inBlackout, b.blackoutIdx)
	}
	for i := range a.received {
		ae, be := a.received[i], b.received[i]
		if (ae == nil) != (be == nil) {
			t.Errorf("%s: received[%d] nil-ness differs", label, i)
			continue
		}
		if ae == nil {
			continue
		}
		if ae.pts != be.pts || len(ae.descs) != len(be.descs) {
			t.Errorf("%s: received[%d] content differs", label, i)
		}
	}
}

// Snapshot/restore on an unused state yields an equivalent, usable empty
// state and never produces a half-initialized de-duplication ring.
func TestSnapshotEmptyState(t *testing.T) {
	original := NewState().(*state)
	snap := original.Snapshot()

	fork := NewState()
	if err := fork.Restore(snap); err != nil {
		t.Fatalf("Restore of empty snapshot failed: %v", err)
	}
	assertOpenCount(t, fork, 0, "empty fork")
	assertEqualStates(t, original, fork.(*state), "empty fork vs original")

	// The restored fork must behave exactly like a fresh state: an out signal
	// opens normally and is de-duplicated on the second pass.
	out := mustParseBytes(t, poOpen1)
	if _, err := fork.ProcessDescriptor(out); err != nil {
		t.Fatalf("ProcessDescriptor on restored empty state failed: %v", err)
	}
	assertOpenCount(t, fork, 1, "fork after open")
	if _, err := fork.ProcessDescriptor(out); err != gots.ErrSCTE35DuplicateDescriptor {
		t.Errorf("expected duplicate error on fork, got %v", err)
	}
	// The original stays empty: the fork owns its own backing storage.
	assertOpenCount(t, original, 0, "original after fork activity")
}

// Fixed sequence: open one event, fork into two branches, close on only one
// branch. The other branch and the original state must keep the event open,
// and both branches must retain independent de-duplication windows.
func TestSnapshotForkOneBranchCloses(t *testing.T) {
	root := NewState().(*state)
	out := mustParseBytes(t, poOpen1)
	closeSignal := mustParseBytes(t, poClose1)

	if _, err := root.ProcessDescriptor(out); err != nil {
		t.Fatalf("open failed: %v", err)
	}
	assertOpenCount(t, root, 1, "root")

	snap := root.Snapshot()
	branchA := NewState().(*state)
	branchB := NewState().(*state)
	if err := branchA.Restore(snap); err != nil {
		t.Fatalf("branchA Restore failed: %v", err)
	}
	if err := branchB.Restore(snap); err != nil {
		t.Fatalf("branchB Restore failed: %v", err)
	}
	assertOpenCount(t, branchA, 1, "branchA after restore")
	assertOpenCount(t, branchB, 1, "branchB after restore")

	// Only branch A receives the close.
	closed, err := branchA.ProcessDescriptor(closeSignal)
	if err != nil {
		t.Fatalf("close on branchA failed: %v", err)
	}
	if len(closed) != 1 || !closed[0].Equal(out) {
		t.Errorf("branchA expected to close the open event, got %d descriptors", len(closed))
	}
	assertOpenCount(t, branchA, 0, "branchA after close")
	assertOpenCount(t, branchB, 1, "branchB must stay open")
	assertOpenCount(t, root, 1, "root must stay open")

	// Each branch restored its own independent de-duplication ring, but both
	// rings were copied from the same snapshot and therefore remember the out
	// signal - so replaying it is a duplicate on every branch and on the root.
	if _, err := branchA.ProcessDescriptor(out); err != gots.ErrSCTE35DuplicateDescriptor {
		t.Errorf("branchA: expected duplicate error, got %v", err)
	}
	// Branch B independently flags the same signal as a duplicate.
	if _, err := branchB.ProcessDescriptor(out); err != gots.ErrSCTE35DuplicateDescriptor {
		t.Errorf("branchB: expected duplicate error, got %v", err)
	}
	// Root was never touched by either branch.
	if _, err := root.ProcessDescriptor(out); err != gots.ErrSCTE35DuplicateDescriptor {
		t.Errorf("root: expected duplicate error, got %v", err)
	}
	assertOpenCount(t, root, 1, "root still open after duplicate")

	// A second restore from the same snapshot is still valid and independent:
	// mutating branchA cannot have corrupted the snapshot.
	branchC := NewState().(*state)
	if err := branchC.Restore(snap); err != nil {
		t.Fatalf("branchC Restore from reused snapshot failed: %v", err)
	}
	assertOpenCount(t, branchC, 1, "branchC from reused snapshot")
	assertEqualStates(t, root, branchC, "branchC vs root")
}

// Fixed breakaway sequence: ProgramStart, then fork at the open event; one
// branch drives ProgramBreakaway -> ProgramResumption while the other keeps
// processing nested events. Blackout state and the open stack must stay
// independent between the branches.
func TestSnapshotBreakawayFork(t *testing.T) {
	root := NewState().(*state)
	progStart := mustParseBytes(t, progStart)
	breakaway := mustParseBytes(t, progBreakaway)
	resumption := mustParseBytes(t, progResumption)
	chapterStart := mustDescriptor(t, scteDesc20Signal)
	chapterEnd := mustDescriptor(t, scteDesc21Signal)

	if _, err := root.ProcessDescriptor(progStart); err != nil {
		t.Fatalf("ProgramStart failed: %v", err)
	}
	assertOpenCount(t, root, 1, "root")

	snap := root.Snapshot()
	blackoutBranch := NewState().(*state)
	nestedBranch := NewState().(*state)
	if err := blackoutBranch.Restore(snap); err != nil {
		t.Fatalf("blackoutBranch Restore failed: %v", err)
	}
	if err := nestedBranch.Restore(snap); err != nil {
		t.Fatalf("nestedBranch Restore failed: %v", err)
	}

	// Branch 1: enter blackout via breakaway. Open() hides the breakaway
	// descriptor while inBlackout is set.
	if _, err := blackoutBranch.ProcessDescriptor(breakaway); err != nil {
		t.Fatalf("breakaway failed: %v", err)
	}
	if !blackoutBranch.inBlackout {
		t.Error("blackoutBranch: expected inBlackout == true after breakaway")
	}
	// Internal stack holds ProgramStart + Breakaway; Open() suppresses the
	// breakaway element.
	if len(blackoutBranch.open) != 2 {
		t.Errorf("blackoutBranch: expected internal stack of 2, got %d", len(blackoutBranch.open))
	}
	assertOpenCount(t, blackoutBranch, 1, "blackoutBranch Open() while blacked out")

	// A resumption on branch 1 exits the blackout and truncates the stack back
	// to the breakaway index. Note ProcessDescriptor's fallthrough then appends
	// the resumption descriptor itself, so the stack ends as
	// [ProgramStart, ProgramResumption].
	if _, err := blackoutBranch.ProcessDescriptor(resumption); err != nil {
		t.Fatalf("resumption failed: %v", err)
	}
	if blackoutBranch.inBlackout {
		t.Error("blackoutBranch: expected inBlackout == false after resumption")
	}
	if ids := openTypeIDs(blackoutBranch); len(ids) != 2 ||
		ids[0] != SegDescProgramStart || ids[1] != SegDescProgramResumption {
		t.Errorf("blackoutBranch: expected [ProgramStart, ProgramResumption], got %v", ids)
	}

	// Branch 2 never saw the breakaway: it is not in blackout and can nest a
	// Chapter event on top of ProgramStart.
	if nestedBranch.inBlackout {
		t.Error("nestedBranch must not be in blackout")
	}
	if _, err := nestedBranch.ProcessDescriptor(chapterStart); err != nil {
		t.Fatalf("chapterStart on nestedBranch failed: %v", err)
	}
	assertOpenCount(t, nestedBranch, 2, "nestedBranch after chapter start")
	if _, err := nestedBranch.ProcessDescriptor(chapterEnd); err != nil {
		t.Fatalf("chapterEnd on nestedBranch failed: %v", err)
	}
	assertOpenCount(t, nestedBranch, 1, "nestedBranch after chapter end")

	// Root remains exactly as it was at the fork point.
	assertOpenCount(t, root, 1, "root after both branches diverged")
	if root.inBlackout {
		t.Error("root must not be in blackout")
	}
	if ids := openTypeIDs(root); len(ids) != 1 || ids[0] != SegDescProgramStart {
		t.Errorf("root: expected only ProgramStart open, got %v", ids)
	}

	// A resumption without a preceding breakaway is invalid - and must fail
	// identically on a freshly restored branch without disturbing the branch.
	fresh := NewState().(*state)
	if err := fresh.Restore(root.Snapshot()); err != nil {
		t.Fatalf("fresh Restore failed: %v", err)
	}
	if _, err := fresh.ProcessDescriptor(resumption); err != gots.ErrSCTE35InvalidDescriptor {
		t.Errorf("resumption without breakaway: expected ErrSCTE35InvalidDescriptor, got %v", err)
	}
	// With no active breakaway the invalid resumption must not create blackout
	// bookkeeping. It still appends itself to the stack via the fallthrough in
	// ProcessDescriptor, which is the existing deterministic behavior we lock
	// in here.
	if fresh.inBlackout {
		t.Error("invalid resumption unexpectedly set blackout state")
	}
	if ids := openTypeIDs(fresh); len(ids) != 1 || ids[0] != SegDescProgramResumption {
		t.Errorf("fresh branch: expected stack [ProgramResumption] after invalid resumption, got %v", ids)
	}
}

// Nested events captured in a snapshot restore in stack order, and closing
// the inner event on a fork does not touch the same event on the original.
func TestSnapshotNestedEvents(t *testing.T) {
	root := NewState().(*state)
	ppoStart := mustParseBytes(t, ppoStartSubsegments)
	dpoStart := mustParseBytes(t, dpoStartSubsegments)
	dpoEnd1 := mustParseBytes(t, dpoFirstEndSubsegments)
	dpoEnd2 := mustParseBytes(t, dpoSecondEndSubsegments)
	ppoEnd := mustParseBytes(t, ppoEndSubsegments)

	for _, d := range []SegmentationDescriptor{ppoStart, dpoStart} {
		if _, err := root.ProcessDescriptor(d); err != nil {
			t.Fatalf("nested open failed: %v", err)
		}
	}
	assertOpenCount(t, root, 2, "root with nested events")

	fork := NewState().(*state)
	if err := fork.Restore(root.Snapshot()); err != nil {
		t.Fatalf("fork Restore failed: %v", err)
	}
	assertEqualStates(t, root, fork, "nested fork vs root")
	if ids := openTypeIDs(fork); len(ids) != 2 ||
		ids[0] != SegDescProviderPOStart || ids[1] != SegDescDistributorPOStart {
		t.Errorf("fork: nested stack order not preserved, got %v", ids)
	}

	// Drive the full subsegment close sequence on the fork only.
	if _, err := fork.ProcessDescriptor(dpoEnd1); err != nil {
		t.Fatalf("dpoEnd1 failed: %v", err)
	}
	assertOpenCount(t, fork, 2, "fork after first subsegment end")
	closed, err := fork.ProcessDescriptor(dpoEnd2)
	if err != nil {
		t.Fatalf("dpoEnd2 failed: %v", err)
	}
	if len(closed) != 1 {
		t.Errorf("fork: expected 1 closed descriptor, got %d", len(closed))
	}
	assertOpenCount(t, fork, 1, "fork after DPO close")
	closed, err = fork.ProcessDescriptor(ppoEnd)
	if err != nil {
		t.Fatalf("ppoEnd failed: %v", err)
	}
	if len(closed) != 1 {
		t.Errorf("fork: expected 1 closed descriptor, got %d", len(closed))
	}
	assertOpenCount(t, fork, 0, "fork fully closed")

	// The root's nested stack is untouched by the fork's close sequence.
	assertOpenCount(t, root, 2, "root nested stack untouched")
	if _, err := root.ProcessDescriptor(dpoEnd1); err != nil {
		t.Fatalf("root dpoEnd1 failed: %v", err)
	}
	closed, err = root.ProcessDescriptor(dpoEnd2)
	if err != nil {
		t.Fatalf("root dpoEnd2 failed: %v", err)
	}
	if len(closed) != 1 {
		t.Errorf("root: expected 1 closed descriptor, got %d", len(closed))
	}
	assertOpenCount(t, root, 1, "root after its own DPO close")
}

// The de-duplication ring wraps around: once receivedRingLen distinct signals
// have been seen, the oldest entries are overwritten. A snapshot taken after
// the wrap must preserve exactly that wrapped window, and a restored branch
// must evolve independently of the state it was forked from.
func TestSnapshotDedupWindowWraparound(t *testing.T) {
	root := NewState().(*state)
	// Twelve distinct real-world signals - more than the ten-slot ring, so the
	// first two entries are evicted by the time the loop finishes.
	signals := []string{
		scteDesc10Signal, scteDesc20Signal, scteDesc22Signal, scteDesc30Signal,
		scteDesc34Signal, scteDesc36Signal, scteDesc40Signal, scteDesc44Signal,
		scteDesc50Signal, scteDesc30Signal1, scteDesc20Signal1, scteDesc22Signal1,
	}
	descs := make([]SegmentationDescriptor, len(signals))
	for i, sig := range signals {
		descs[i] = mustDescriptor(t, sig)
		if _, err := root.ProcessDescriptor(descs[i]); err != nil {
			t.Fatalf("signal %d (%s) failed: %v", i, sig, err)
		}
	}
	if root.receivedHead != len(signals)%receivedRingLen {
		t.Errorf("head = %d, expected %d after wrap", root.receivedHead, len(signals)%receivedRingLen)
	}
	nonNil := 0
	for _, e := range root.received {
		if e != nil {
			nonNil++
		}
	}
	if nonNil != receivedRingLen {
		t.Errorf("expected full ring of %d entries after wrap, got %d", receivedRingLen, nonNil)
	}

	// Capture the root before any fork activity so we can prove fork writes
	// never reach the root.
	rootSnap := root.Snapshot()
	fork := NewState().(*state)
	if err := fork.Restore(rootSnap); err != nil {
		t.Fatalf("Restore after wrap failed: %v", err)
	}
	assertEqualStates(t, root, fork, "wrapped fork vs root")

	// On a pristine restored copy, signals still inside the wrapped window read
	// as duplicates. The two evicted oldest signals are checked last, because
	// replaying them re-inserts entries into the ring and would itself evict
	// other in-window entries.
	windowFork := NewState().(*state)
	if err := windowFork.Restore(rootSnap); err != nil {
		t.Fatalf("window fork Restore failed: %v", err)
	}
	for i := 2; i < len(descs); i++ {
		if _, err := windowFork.ProcessDescriptor(descs[i]); err != gots.ErrSCTE35DuplicateDescriptor {
			t.Errorf("signal %d still in window: expected duplicate, got %v", i, err)
		}
	}
	if _, err := windowFork.ProcessDescriptor(descs[0]); err != nil {
		t.Errorf("evicted oldest signal should not be a duplicate, got %v", err)
	}
	if _, err := windowFork.ProcessDescriptor(descs[1]); err != nil {
		t.Errorf("evicted second-oldest signal should not be a duplicate, got %v", err)
	}

	// The fork's re-insertions must not leak back into the root: restoring the
	// pre-activity snapshot must reproduce the root exactly, and a fresh branch
	// restored from it must still see the same wrapped window.
	rootCheck := NewState().(*state)
	if err := rootCheck.Restore(rootSnap); err != nil {
		t.Fatalf("root check Restore failed: %v", err)
	}
	assertEqualStates(t, root, rootCheck, "root unchanged by fork activity")
	if _, err := rootCheck.ProcessDescriptor(descs[2]); err != gots.ErrSCTE35DuplicateDescriptor {
		t.Errorf("root window: in-window signal lost its duplicate status, got %v", err)
	}
	if _, err := rootCheck.ProcessDescriptor(descs[0]); err != nil {
		t.Errorf("root window: evicted oldest signal should not be a duplicate, got %v", err)
	}
}

// Close on a restored branch removes the descriptor from that branch only.
func TestSnapshotCloseIsolation(t *testing.T) {
	root := NewState().(*state)
	out := mustParseBytes(t, poOpen1)
	if _, err := root.ProcessDescriptor(out); err != nil {
		t.Fatalf("open failed: %v", err)
	}

	fork := NewState().(*state)
	if err := fork.Restore(root.Snapshot()); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	closed, err := fork.Close(out)
	if err != nil {
		t.Fatalf("Close on fork failed: %v", err)
	}
	if len(closed) != 1 {
		t.Errorf("fork: expected 1 closed descriptor, got %d", len(closed))
	}
	assertOpenCount(t, fork, 0, "fork after Close")
	assertOpenCount(t, root, 1, "root unaffected by fork Close")

	// Closing an absent descriptor is deterministic on the fork and leaves it
	// unchanged.
	if _, err := fork.Close(out); err != gots.ErrSCTE35DescriptorNotFound {
		t.Errorf("expected ErrSCTE35DescriptorNotFound, got %v", err)
	}
}

// Every malformed snapshot is rejected deterministically with
// ErrSCTE35InvalidStateSnapshot, without mutating the receiver.
func TestRestoreInvalidSnapshots(t *testing.T) {
	out := mustParseBytes(t, poOpen1)

	// A known-good state whose contents we verify remain untouched.
	good := NewState().(*state)
	if _, err := good.ProcessDescriptor(out); err != nil {
		t.Fatalf("open failed: %v", err)
	}
	goodHead := good.receivedHead
	goodOpen := len(good.open)

	// Foreign implementation of the sealed interface.
	type foreignSnapshot struct{ StateSnapshot }
	cases := map[string]StateSnapshot{
		"nil interface":     nil,
		"foreign snapshot":  foreignSnapshot{},
		"wrong ring length": &stateSnapshot{received: make([]*receivedElem, 4), receivedHead: 0},
		"head negative": &stateSnapshot{
			received: make([]*receivedElem, receivedRingLen), receivedHead: -1,
		},
		"head out of range": &stateSnapshot{
			received: make([]*receivedElem, receivedRingLen), receivedHead: receivedRingLen,
		},
		"blackout index beyond open stack": &stateSnapshot{
			open:        []SegmentationDescriptor{out},
			received:    make([]*receivedElem, receivedRingLen),
			blackoutIdx: 2,
		},
		"nil descriptor in open stack": &stateSnapshot{
			open:     []SegmentationDescriptor{nil},
			received: make([]*receivedElem, receivedRingLen),
		},
		"ring element with no descriptors": &stateSnapshot{
			received: func() []*receivedElem {
				r := make([]*receivedElem, receivedRingLen)
				r[0] = &receivedElem{pts: 1}
				return r
			}(),
		},
		"ring element holding nil descriptor": &stateSnapshot{
			received: func() []*receivedElem {
				r := make([]*receivedElem, receivedRingLen)
				r[0] = &receivedElem{pts: 1, descs: []SegmentationDescriptor{nil}}
				return r
			}(),
		},
	}
	for name, snap := range cases {
		t.Run(name, func(t *testing.T) {
			target := NewState().(*state)
			if err := target.Restore(snap); err != gots.ErrSCTE35InvalidStateSnapshot {
				t.Errorf("expected ErrSCTE35InvalidStateSnapshot, got %v", err)
			}
			if len(target.open) != 0 || target.receivedHead != 0 || target.inBlackout {
				t.Errorf("invalid restore mutated the target state: %+v", target)
			}
		})
	}

	// Rejecting a bad snapshot on a populated state leaves it fully intact.
	bad := &stateSnapshot{
		received:     make([]*receivedElem, receivedRingLen),
		receivedHead: receivedRingLen,
	}
	if err := good.Restore(bad); err != gots.ErrSCTE35InvalidStateSnapshot {
		t.Errorf("populated state: expected invalid snapshot error, got %v", err)
	}
	if len(good.open) != goodOpen || good.receivedHead != goodHead {
		t.Error("populated state was mutated by a failed Restore")
	}
}

// Round trip: snapshot -> restore -> snapshot must produce equivalent state,
// and snapshots taken after further processing diverge from the original as
// expected.
func TestSnapshotRoundTrip(t *testing.T) {
	root := NewState().(*state)
	out := mustParseBytes(t, poOpen1)
	if _, err := root.ProcessDescriptor(out); err != nil {
		t.Fatalf("open failed: %v", err)
	}
	snap1 := root.Snapshot()

	fork := NewState().(*state)
	if err := fork.Restore(snap1); err != nil {
		t.Fatalf("first Restore failed: %v", err)
	}
	snap2 := fork.Snapshot()

	fork2 := NewState().(*state)
	if err := fork2.Restore(snap2); err != nil {
		t.Fatalf("second Restore failed: %v", err)
	}
	assertEqualStates(t, root, fork2, "round-trip state")

	// The two snapshot values are distinct allocations: mutating the first
	// fork's open stack cannot reach the second fork.
	closeSignal := mustParseBytes(t, poClose1)
	if _, err := fork.ProcessDescriptor(closeSignal); err != nil {
		t.Fatalf("close on fork failed: %v", err)
	}
	assertOpenCount(t, fork, 0, "fork after close")
	assertOpenCount(t, fork2, 1, "fork2 unaffected by fork close")
	assertOpenCount(t, root, 1, "root unaffected")
}
