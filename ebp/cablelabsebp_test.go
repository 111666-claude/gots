/*
MIT License

# Copyright 2016 Comcast Cable Communications Management, LLC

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
package ebp

import (
	"bytes"
	"testing"
	"time"

	"github.com/Comcast/gots/v3"
)

func TestParseCableLabsEBP(t *testing.T) {
	ebp, err := readCableLabsEbp(CableLabsEBPBytes)
	if err != nil {
		t.Errorf("readCableLabsEbp() returned not null error on valid EBP %v", err)
	}
	if ebp == nil {
		t.Errorf("readCableLabsEbp() returned null EBP on valid EBP")
	}
	if !ebp.FragmentFlag() {
		t.Errorf("readCableLabsEbp() has incorrect fragment flag")
	}
	if ebp.SegmentFlag() {
		t.Errorf("readCableLabsEbp() has incorrect segment flag")
	}
	if !ebp.SapFlag() {
		t.Errorf("readCableLabsEbp() has incorrect SAP flag")
	}
	if !ebp.GroupingFlag() {
		t.Errorf("readCableLabsEbp() has incorrect grouping flag")
	}
	if !ebp.TimeFlag() {
		t.Errorf("readCableLabsEbp() has incorrect time flag")
	}
	if !ebp.ConcealmentFlag() {
		t.Errorf("readCableLabsEbp() has incorrect concealment flag")
	}
	if !ebp.ExtensionFlag() {
		t.Errorf("readCableLabsEbp() has incorrect extension flag")
	}
	if !ebp.PartitionFlag() {
		t.Errorf("readCableLabsEbp() has incorrect partition flag")
	}
	if ebp.EBPTime() != time.Unix(0, 1396964696553818999).UTC() {
		t.Errorf("readCableLabsEbp() has incorrect time")
	}
	if ebp.Sap() != byte(0x02) {
		t.Errorf("readCableLabsEbp() has incorrect SAP")
	}
	if len(ebp.Grouping) != 2 {
		t.Errorf("readCableLabsEbp() has incorrect grouping, %v", ebp.Grouping)
	}
	if len(ebp.ReservedBytes) != 2 {
		t.Errorf("readCableLabsEbp() has incorrect reserved, %v", ebp.ReservedBytes)
	}
	if ebp.StreamSyncSignal() != StreamSynchronized {
		t.Errorf("readCableLabsEbp() has incorrect stream sync signal")
	}

	ebp, err = readCableLabsEbp([]byte{0xff, 0xf3})
	if err == nil {
		t.Errorf("readCableLabsEbp() returned null error %v on invalid EBP", err)
	}
	if ebp != nil {
		t.Errorf("readCableLabsEbp() returned not null EBP on invalid EBP")
	}
}

func TestCableLabsEBP(t *testing.T) {
	expected := CableLabsEBPBytes
	ebp := CreateCableLabsEbp()
	ebp.SetFragmentFlag(true)
	ebp.SetConcealmentFlag(true)
	ebp.SetExtensionFlag(true)
	ebp.SetPartitionFlag(true)
	ebp.SetSapFlag(true)
	ebp.SapType = 0x02
	ebp.SetGroupingFlag(true)
	ebp.Grouping = []byte{0x80, 0x1D}
	ebp.SetTimeFlag(true)
	ebp.SetEBPTime(time.Unix(0, 1396964696553818999).UTC())
	ebp.PartitionFlags = 0x03
	ebp.ReservedBytes = []byte{0x04, 0x05}

	generated := ebp.Data()
	if !bytes.Equal(generated, expected) {
		t.Errorf("Data() does not produce expected raw data\nExpected: %X\n     Got: %X",
			expected,
			generated,
		)
	}
}

func TestParseCableLabsEBPWithMultipleGroups(t *testing.T) {
	var ebpBytes = []byte{0xdf, 0x11, 0x45, 0x42, 0x50, 0x30, 0x98, 0x80, 0xa3, 0xfe, 0x1d, 0xe6, 0xa1, 0x45, 0x18, 0xb8, 0x51, 0x00, 0x00}
	ebp, err := readCableLabsEbp(ebpBytes)
	if err != nil {
		t.Logf("failed to parse CableLabs-style EBP: #{err}")
		t.FailNow()
	}
	if ebp.StreamSyncSignal() != StreamSynchronized {
		t.Errorf("Wrong stream sync signal (expected 0x1D, got #{ebp.StreamSyncSignal()})")
	}
	var expectedGroups = []uint8{0x00, 0x23, 0x7E, 0x1D}
	if len(ebp.Grouping) != len(expectedGroups) {
		t.Logf("Wrong number of group IDs (expected #{len(expectedGroups)}, got #{len(ebp.Grouping)}")
		t.FailNow()
	}
	for i, gid := range expectedGroups {
		other := ebp.Grouping[i]
		if gid != other {
			t.Errorf("Wrong group ID (expected #{gid}, got #{other})")
		}
	}
}

func TestParseCableLabsEBPWithSyncInMiddle(t *testing.T) {
	var ebpBytes = []byte{0xdf, 0x12, 0x45, 0x42, 0x50, 0x30, 0x98, 0x80, 0xa3, 0xfe, 0x9d, 0x05, 0xe6, 0xa1, 0x45, 0x18, 0xb8, 0x51, 0x00, 0x00}
	ebp, err := readCableLabsEbp(ebpBytes)
	if err != nil {
		t.Logf("failed to parse CableLabs-style EBP: #{err}")
		t.FailNow()
	}
	if ebp.StreamSyncSignal() != StreamSynchronized {
		t.Errorf("Wrong stream sync signal (expected 0x1D, got #{ebp.StreamSyncSignal()})")
	}
	var expectedGroups = []uint8{0x00, 0x23, 0x7E, 0x1D, 0x05}
	if len(ebp.Grouping) != len(expectedGroups) {
		t.Logf("Wrong number of group IDs (expected #{len(expectedGroups)}, got #{len(ebp.Grouping)}")
		t.FailNow()
	}
	for i, gid := range expectedGroups {
		other := ebp.Grouping[i]
		if gid != other {
			t.Errorf("Wrong group ID (expected #{gid}, got #{other})")
		}
	}
}

func TestParseCableLabsEBPTruncated(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		// Format identifier truncated (declared length 2).
		{"truncated format identifier", []byte{CableLabsEbpTag, 0x02, 0x45, 0x42}},
		// Format identifier present but flags byte missing.
		{"missing flags byte", []byte{CableLabsEbpTag, 0x04, 0x45, 0x42, 0x50, 0x30}},
		// Flags advertise time but no time bytes follow.
		{"time flag with no time bytes", []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x08}},
		// Time seconds present, fraction truncated.
		{"time flag with partial time", []byte{CableLabsEbpTag, 0x06, 0x45, 0x42, 0x50, 0x30, 0x08, 0x01}},
		// Extension flag with no extension byte.
		{"extension flag with no extension", []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x01}},
		// SAP flag with no SAP byte.
		{"sap flag with no sap", []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x20}},
		// Grouping flag with no grouping byte.
		{"grouping flag with no group", []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x10}},
		// Grouping chain with the extension bit set but no following group.
		{"truncated grouping chain", []byte{CableLabsEbpTag, 0x06, 0x45, 0x42, 0x50, 0x30, 0x10, 0x80}},
		// Grouping chain claims more groups than the declared length holds.
		{"grouping chain exceeds length", []byte{CableLabsEbpTag, 0x07, 0x45, 0x42, 0x50, 0x30, 0x18, 0x80, 0x81}},
		// Partition flag set (via extension) but no partition byte.
		{"partition flag with no partition", []byte{CableLabsEbpTag, 0x06, 0x45, 0x42, 0x50, 0x30, 0x01, 0x80}},
		// Declared length runs past the end of the provided data.
		{"length exceeds data", []byte{CableLabsEbpTag, 0x14, 0x45, 0x42, 0x50, 0x30}},
	}

	for _, tc := range cases {
		ebp, err := readCableLabsEbp(tc.data)
		if err == nil {
			t.Errorf("%s: readCableLabsEbp() returned nil error, got EBP %+v", tc.name, ebp)
		}
		if ebp != nil {
			t.Errorf("%s: readCableLabsEbp() returned non-nil EBP on invalid data", tc.name)
		}
	}
}

// TestParseCableLabsEBPIgnoresTrailingData verifies that fields are bounded by
// the declared data field length rather than the size of the provided slice.
func TestParseCableLabsEBPIgnoresTrailingData(t *testing.T) {
	// Declared length 0x05: format identifier plus segment flag flags byte.
	// The trailing bytes are outside the declared length and must not be read
	// as reserved bytes.
	data := []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x40, 0x04, 0x05}
	ebp, err := readCableLabsEbp(data)
	if err != nil {
		t.Fatalf("readCableLabsEbp() returned error: %v", err)
	}
	if !ebp.SegmentFlag() {
		t.Errorf("readCableLabsEbp() failed to read segment flag")
	}
	if len(ebp.ReservedBytes) != 0 {
		t.Errorf("readCableLabsEbp() consumed trailing data as reserved bytes: %X", ebp.ReservedBytes)
	}
}

// TestParseCableLabsEBPFlagsExceedLength verifies that optional flags set in
// the flags byte are rejected when the declared length has no room for them,
// even if the provided slice happens to contain additional bytes.
func TestParseCableLabsEBPFlagsExceedLength(t *testing.T) {
	data := []byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0xBD, 0x01, 0x02, 0x03}
	ebp, err := readCableLabsEbp(data)
	if err != gots.ErrInvalidEBPLength {
		t.Errorf("readCableLabsEbp() error = %v, want %v", err, gots.ErrInvalidEBPLength)
	}
	if ebp != nil {
		t.Errorf("readCableLabsEbp() returned non-nil EBP on invalid data")
	}
}

func TestParseCableLabsEBPAllFlags(t *testing.T) {
	data := []byte{
		CableLabsEbpTag,
		0x12,                   // Length
		0x45, 0x42, 0x50, 0x30, // Format Identifier
		0xB9,       // Flags: 0x80 fragment, 0x40 segment, 0x20 SAP, 0x10 grouping, 0x08 time, 0x01 extension
		0x80,       // Extension Flags: partition
		0x02,       // SAP
		0x80, 0x1D, // Grouping chain (0x00, 0x1D)
		0xD6, 0xEE, 0x7B, 0xD8, // Time Seconds
		0x8D, 0xC7, 0x14, 0xFC, // Time Fraction
		0x03, // Partition flags
	}
	ebp, err := readCableLabsEbp(data)
	if err != nil {
		t.Fatalf("readCableLabsEbp() returned error: %v", err)
	}
	if !ebp.FragmentFlag() || !ebp.SapFlag() || !ebp.GroupingFlag() || !ebp.TimeFlag() ||
		!ebp.ExtensionFlag() || !ebp.PartitionFlag() {
		t.Errorf("readCableLabsEbp() failed to read all flags")
	}
	if ebp.SapType != 0x02 || ebp.PartitionFlags != 0x03 {
		t.Errorf("readCableLabsEbp() read incorrect sap/partition: %X %X", ebp.SapType, ebp.PartitionFlags)
	}
	wantGroups := []byte{0x00, 0x1D}
	if len(ebp.Grouping) != len(wantGroups) {
		t.Fatalf("readCableLabsEbp() grouping = %X, want %X", ebp.Grouping, wantGroups)
	}
	for i := range wantGroups {
		if ebp.Grouping[i] != wantGroups[i] {
			t.Errorf("readCableLabsEbp() grouping[%d] = %X, want %X", i, ebp.Grouping[i], wantGroups[i])
		}
	}
	if ebp.EBPTime() != time.Unix(0, 1396964696553818999).UTC() {
		t.Errorf("readCableLabsEbp() read incorrect time")
	}
	if len(ebp.ReservedBytes) != 0 {
		t.Errorf("readCableLabsEbp() read unexpected reserved bytes: %X", ebp.ReservedBytes)
	}

	// The parsed EBP must re-encode to the exact same bytes.
	if generated := ebp.Data(); !bytes.Equal(generated, data) {
		t.Errorf("Data() does not round-trip\nExpected: %X\n     Got: %X", data, generated)
	}
}

func TestParseCableLabsEBPEmpty(t *testing.T) {
	ebp, err := readCableLabsEbp([]byte{CableLabsEbpTag, 0x00})
	if err != nil {
		t.Fatalf("readCableLabsEbp() returned error on empty EBP: %v", err)
	}
	if !ebp.IsEmpty() {
		t.Errorf("readCableLabsEbp() did not report empty EBP")
	}
	if ebp.ExtensionFlag() || ebp.SapFlag() || ebp.GroupingFlag() || ebp.TimeFlag() {
		t.Errorf("readCableLabsEbp() set flags on empty EBP")
	}
}

func TestReadEncoderBoundaryPointTruncatedCableLabs(t *testing.T) {
	// Top level API must surface the error too, not panic.
	ebp, err := ReadEncoderBoundaryPoint([]byte{CableLabsEbpTag, 0x05, 0x45, 0x42, 0x50, 0x30, 0x08})
	if err != gots.ErrInvalidEBPLength {
		t.Errorf("ReadEncoderBoundaryPoint() error = %v, want %v", err, gots.ErrInvalidEBPLength)
	}
	if ebp != nil {
		t.Errorf("ReadEncoderBoundaryPoint() returned non-nil EBP on invalid data")
	}
}
