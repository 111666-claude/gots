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

func TestParseComcastEBP(t *testing.T) {
	// Read a valid EBP
	ebp, err := readComcastEbp(ComcastEBPBytes)
	if err != nil {
		t.Errorf("readComcastEbp() returned not null error on valid EBP %v", err)
	}
	if ebp == nil {
		t.Errorf("readComcastEbp() returned null EBP on valid EBP")
	}
	if !ebp.FragmentFlag() {
		t.Errorf("readComcastEbp() has incorrect fragment flag")
	}
	if ebp.SegmentFlag() {
		t.Errorf("readComcastEbp() has incorrect segment flag")
	}
	if !ebp.SapFlag() {
		t.Errorf("readComcastEbp() has incorrect SAP flag")
	}
	if !ebp.GroupingFlag() {
		t.Errorf("readComcastEbp() has incorrect grouping flag")
	}
	if !ebp.TimeFlag() {
		t.Errorf("readComcastEbp() has incorrect time flag")
	}
	if !ebp.DiscontinuityFlag() {
		t.Errorf("readComcastEbp() has incorrect disc flag")
	}
	if !ebp.ExtensionFlag() {
		t.Errorf("readComcastEbp() has incorrect extension flag")
	}
	if ebp.EBPTime() != time.Unix(0, 1396964696553818999).UTC() {
		t.Errorf("readComcastEbp() has incorrect time")
	}
	if ebp.ExtensionFlags != byte(0x01) {
		t.Errorf("readComcastEbp() has incorrect extension")
	}
	if ebp.Sap() != byte(0x02) {
		t.Errorf("readComcastEbp() has incorrect SAP")
	}
	if ebp.Grouping[0] != byte(0x03) {
		t.Errorf("readComcastEbp() has incorrect grouping")
	}
	if ebp.StreamSyncSignal() != InvalidStreamSyncSignal {
		t.Errorf("readComcastEbp() has incorrect stream sync signal")
	}

	// Read an EBP with 0 length
	ebp, err = readComcastEbp([]byte{ComcastEbpTag, 0x00})
	if err != nil {
		t.Errorf("readComcastEbp() returned error %v on valid EBP", err)
	}
	if ebp == nil {
		t.Errorf("readComcastEbp() returned not null EBP on valid EBP")
	}

	// Read an EBP with an invalid length
	ebp, err = readComcastEbp([]byte{ComcastEbpTag, 0xff})
	if err == nil {
		t.Errorf("readComcastEbp() returned null error %v on invalid EBP", err)
	}
	if ebp != nil {
		t.Errorf("readComcastEbp() returned not null EBP on invalid EBP")
	}
}

func TestCreateComcastEBP(t *testing.T) {
	expected := ComcastEBPBytes
	ebp := CreateComcastEBP()
	ebp.SetFragmentFlag(true)
	ebp.SetDiscontinuityFlag(true)
	ebp.SetExtensionFlag(true)
	ebp.ExtensionFlags = 0x01
	ebp.SetSapFlag(true)
	ebp.SapType = 0x02
	ebp.SetGroupingFlag(true)
	ebp.Grouping = []byte{0x03}
	ebp.SetTimeFlag(true)
	ebp.SetEBPTime(time.Unix(0, 1396964696553818999).UTC())
	ebp.ReservedBytes = []byte{0x04, 0x05}

	generated := ebp.Data()
	if !bytes.Equal(generated, expected) {
		t.Errorf("Data() does not produce expected raw data\nExpected: %X\n     Got: %X",
			expected,
			generated,
		)
	}
}

func TestParseComcastEBPTruncated(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		// Flags advertise time but the declared length stops after the flags byte.
		{"time flag with no time bytes", []byte{ComcastEbpTag, 0x01, 0x08}},
		// Time seconds present, time fraction truncated.
		{"time flag with partial time", []byte{ComcastEbpTag, 0x02, 0x08, 0x01}},
		// Extension flag with no extension byte.
		{"extension flag with no extension", []byte{ComcastEbpTag, 0x01, 0x01}},
		// SAP flag with no SAP byte.
		{"sap flag with no sap", []byte{ComcastEbpTag, 0x01, 0x20}},
		// Grouping flag with no grouping byte.
		{"grouping flag with no group", []byte{ComcastEbpTag, 0x01, 0x10}},
		// Declared length runs past the end of the provided data.
		{"length exceeds data", []byte{ComcastEbpTag, 0x05, 0xBD}},
		// All flags set but no optional bytes following.
		{"all flags with no optionals", []byte{ComcastEbpTag, 0x01, 0xB9}},
	}

	for _, tc := range cases {
		ebp, err := readComcastEbp(tc.data)
		if err == nil {
			t.Errorf("%s: readComcastEbp() returned nil error, got EBP %+v", tc.name, ebp)
		}
		if ebp != nil {
			t.Errorf("%s: readComcastEbp() returned non-nil EBP on invalid data", tc.name)
		}
	}
}

// TestParseComcastEBPIgnoresTrailingData verifies that fields are bounded by
// the declared data field length rather than the size of the provided slice.
func TestParseComcastEBPIgnoresTrailingData(t *testing.T) {
	// Declared length 0x01 containing only the flags byte (segment flag).
	// The trailing bytes are outside the declared length and must not be
	// interpreted as reserved bytes or optional fields.
	data := []byte{ComcastEbpTag, 0x01, 0x40, 0x04, 0x05}
	ebp, err := readComcastEbp(data)
	if err != nil {
		t.Fatalf("readComcastEbp() returned error: %v", err)
	}
	if !ebp.SegmentFlag() {
		t.Errorf("readComcastEbp() failed to read segment flag")
	}
	if len(ebp.ReservedBytes) != 0 {
		t.Errorf("readComcastEbp() consumed trailing data as reserved bytes: %X", ebp.ReservedBytes)
	}
}

// TestParseComcastEBPFlagsExceedLength verifies that optional flags set in the
// flags byte are rejected when the declared length has no room for them, even
// if the provided slice happens to contain additional bytes.
func TestParseComcastEBPFlagsExceedLength(t *testing.T) {
	data := []byte{ComcastEbpTag, 0x01, 0xBD, 0x01, 0x02, 0x03, 0x04, 0x05}
	ebp, err := readComcastEbp(data)
	if err != gots.ErrInvalidEBPLength {
		t.Errorf("readComcastEbp() error = %v, want %v", err, gots.ErrInvalidEBPLength)
	}
	if ebp != nil {
		t.Errorf("readComcastEbp() returned non-nil EBP on invalid data")
	}
}

func TestParseComcastEBPAllFlags(t *testing.T) {
	data := []byte{
		ComcastEbpTag,
		0x0C,                   // Length
		0xBD,                   // Flags: 0x80 fragment, 0x40 segment, 0x20 SAP, 0x10 grouping, 0x08 time, 0x04 discontinuity, 0x01 extension
		0x01,                   // Extension
		0x02,                   // SAP
		0x03,                   // Grouping
		0xD6, 0xEE, 0x7B, 0xD8, // Time Seconds
		0x8D, 0xC7, 0x14, 0xFC, // Time Fraction
	}
	ebp, err := readComcastEbp(data)
	if err != nil {
		t.Fatalf("readComcastEbp() returned error: %v", err)
	}
	if !ebp.FragmentFlag() || !ebp.SapFlag() || !ebp.GroupingFlag() || !ebp.TimeFlag() || !ebp.ExtensionFlag() {
		t.Errorf("readComcastEBP() failed to read all flags")
	}
	if ebp.ExtensionFlags != 0x01 || ebp.SapType != 0x02 {
		t.Errorf("readComcastEBP() read incorrect extension/sap: %X %X", ebp.ExtensionFlags, ebp.SapType)
	}
	if len(ebp.Grouping) != 1 || ebp.Grouping[0] != 0x03 {
		t.Errorf("readComcastEBP() read incorrect grouping: %X", ebp.Grouping)
	}
	if ebp.EBPTime() != time.Unix(0, 1396964696553818999).UTC() {
		t.Errorf("readComcastEBP() read incorrect time")
	}
	if len(ebp.ReservedBytes) != 0 {
		t.Errorf("readComcastEBP() read unexpected reserved bytes: %X", ebp.ReservedBytes)
	}

	// The parsed EBP must re-encode to the exact same bytes.
	if generated := ebp.Data(); !bytes.Equal(generated, data) {
		t.Errorf("Data() does not round-trip\nExpected: %X\n     Got: %X", data, generated)
	}
}

func TestParseComcastEBPEmpty(t *testing.T) {
	ebp, err := readComcastEbp([]byte{ComcastEbpTag, 0x00})
	if err != nil {
		t.Fatalf("readComcastEbp() returned error on empty EBP: %v", err)
	}
	if !ebp.IsEmpty() {
		t.Errorf("readComcastEbp() did not report empty EBP")
	}
	if ebp.ExtensionFlag() || ebp.SapFlag() || ebp.GroupingFlag() || ebp.TimeFlag() {
		t.Errorf("readComcastEbp() set flags on empty EBP")
	}
}

func TestReadEncoderBoundaryPointTruncatedComcast(t *testing.T) {
	// Top level API must surface the error too, not panic.
	ebp, err := ReadEncoderBoundaryPoint([]byte{ComcastEbpTag, 0x01, 0x08})
	if err != gots.ErrInvalidEBPLength {
		t.Errorf("ReadEncoderBoundaryPoint() error = %v, want %v", err, gots.ErrInvalidEBPLength)
	}
	if ebp != nil {
		t.Errorf("ReadEncoderBoundaryPoint() returned non-nil EBP on invalid data")
	}
}
