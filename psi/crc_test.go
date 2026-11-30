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

package psi

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Comcast/gots/v3/packet"
)

// All byte fixtures below are fixed, self-contained PSI samples whose CRC_32
// fields were produced by the MPEG-2 CRC rule (gots.ComputeCRC). They cover
// pointer fields, section_length boundaries, sections spanning TS packets and
// 0xFF trailing stuffing.

// Single-program PAT payload (pointer_field=0), CRC dee0f320.
const strictPATSinglePayload = "0000b00d0000c100000001e064dee0f320"

// Multi-program PAT payload with three programs, CRC e8f16345.
const strictPATMultiProgramPayload = "0000b0150000c100000001e0640002e0c80003e12ce8f16345"

// 50-program PAT section (section_length=209) concatenated over two 184-byte
// payloads with 0xFF trailing stuffing. CRC 3b81de9e.
const strictPATCrossPacketPayload = "0000b0d10007c100000001e1010002e1020003e1030004e1040005e1050006e1060007e1070008e1080009e109000ae10a000be10b000ce10c000de10d000ee10e000fe10f0010e1100011e1110012e1120013e1130014e1140015e1150016e1160017e1170018e1180019e119001ae11a001be11b001ce11c001de11d001ee11e001fe11f0020e1200021e1210022e1220023e1230024e1240025e1250026e1260027e1270028e1280029e129002ae12a002be12b002ce12c002de12d002ee12e002fe12f0030e1300031e1310032e1323b81de9e" +
	"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

// Two PAT sections (0/1 and 1/1, transport_stream_id=9) in one payload with
// trailing stuffing. CRCs 85a0779e and 17d16e61.
const strictPATMultiSectionPayload = "0000b0110009c700010001e2010002e20285a0779e00b0110009c701010003e2030004e20417d16e61" +
	"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

// A table_id 0x00 section with section_syntax_indicator clear: no CRC_32 is
// present, so strict PAT validation must report a missing CRC.
const strictPATNoCRCPayload = "0000700500010000ffffffffffffffff"

// Single-program PAT with a non-zero pointer field: five 0xFF pointer-field
// stuffing bytes precede the section (CRC dee0f320), followed by trailing
// stuffing. Exercises the pointer_field handling of the strict validator.
const strictPATPointerFieldPayload = "05ffffffffff00b00d0000c100000001e064dee0f320ffffffffffffffffffff"

// Single-packet PMT payload (pointer_field=0), PIDs 101/102/110, CRC 7fc9ad32.
const strictPMTSinglePayload = "0002b02d0001cb0000e065f0060504435545491b" +
	"e065f0050e030004b00fe066f0060a04656e670086e06ef0" +
	"007fc9ad32ffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffff"

// SCTE-35 private section (table_id 0xc0, SSI=0, no MPEG-2 CRC) followed by a
// valid PMT section (table_id 0x02). Strict PMT validation must skip the
// private section and validate only the PMT CRC.
const strictPMTWithPrivateSectionPayload = "00c00015000297000b0000000000000100000000006ed1581a" +
	"02b02d0001cb0000e065f0060504435545491b" +
	"e065f0050e030004b00fe066f0060a04656e670086e06ef0" +
	"007fc9ad32ffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffffffffffffffffffff"

// PMT section spanning two TS packets (section_length=186), CRC 2b59bc22.
const strictPMTCrossPacketFirstTS = "474064100002b0ba0001c10000e065f00b0504435545490e03c03dd01be065f016970028046400283fe907108302808502800e03c0392087e066f0219700050445414333cc03c0c2100a04656e6700e907108302808502800e03c000f087e067f0219700050445414333cc03c0c4100a0473706100e907108302808502800e03c001e00fe068f01697000a04656e6700e907108302808502800e03c000f00fe069f01697000a0473706100e907108302808502800e03c000f086e0dc"
const strictPMTCrossPacketSecondTS = "47006411f0002b59bc22ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

func mustHex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatalf("bad test fixture hex: %v", err)
	}
	return b
}

func mustPackets(t *testing.T, h string) []*packet.Packet {
	t.Helper()
	b := mustHex(t, h)
	if len(b)%packet.PacketSize != 0 {
		t.Fatalf("fixture is not a whole number of 188-byte packets: %d bytes", len(b))
	}
	var pkts []*packet.Packet
	for i := 0; i < len(b)/packet.PacketSize; i++ {
		pkt := new(packet.Packet)
		copy(pkt[:], b[i*packet.PacketSize:(i+1)*packet.PacketSize])
		pkts = append(pkts, pkt)
	}
	return pkts
}

// packetize wraps a fixed, already CRC-validated PSI payload into 188-byte TS
// packets on the given PID. The payload must be a multiple of 184 bytes; the
// first packet sets the payload unit start indicator. This keeps the PSI byte
// fixture single-sourced while still exercising the cross-packet accumulation
// path used by ReadPAT/ReadPMT.
func packetize(t *testing.T, payload []byte, pid int) []*packet.Packet {
	t.Helper()
	if len(payload)%(packet.PacketSize-4) != 0 {
		t.Fatalf("payload length %d is not a multiple of the 184-byte packet payload", len(payload))
	}
	var pkts []*packet.Packet
	for i := 0; i < len(payload)/184; i++ {
		pkt := new(packet.Packet)
		pkt[0] = 0x47
		if i == 0 {
			pkt[1] = 0x40 // payload unit start indicator
		}
		pkt[1] |= byte(pid>>8) & 0x1F
		pkt[2] = byte(pid)
		pkt[3] = 0x10 | byte(i&0x0F) // payload only, continuity counter
		copy(pkt[4:], payload[i*184:(i+1)*184])
		pkts = append(pkts, pkt)
	}
	return pkts
}

func assertErrIs(t *testing.T, err error, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("expected error wrapping %v, got %v", target, err)
	}
}

// corrupt flips one bit at the given payload offset, keeping the fixture
// length unchanged. The offset always points inside section data (never the
// 0xFF stuffing), so the section length stays valid and only the CRC fails.
func corrupt(t *testing.T, b []byte, offset int) []byte {
	t.Helper()
	if offset >= len(b) {
		t.Fatalf("corrupt offset %d out of range (len %d)", offset, len(b))
	}
	out := make([]byte, len(b))
	copy(out, b)
	out[offset] ^= 0x01
	return out
}

// ---------------------------------------------------------------------------
// PAT
// ---------------------------------------------------------------------------

func TestNewPAT_StrictCRCValid(t *testing.T) {
	for _, tc := range []struct {
		name     string
		payload  string
		programs int
	}{
		{"single program", strictPATSinglePayload, 1},
		{"multiple programs", strictPATMultiProgramPayload, 3},
		{"cross packet", strictPATCrossPacketPayload, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pat, err := NewPAT(mustHex(t, tc.payload), WithCRCValidation())
			if err != nil {
				t.Fatalf("unexpected strict CRC error: %v", err)
			}
			if pat.NumPrograms() != tc.programs {
				t.Fatalf("NumPrograms = %d, want %d", pat.NumPrograms(), tc.programs)
			}
		})
	}
}

func TestNewPAT_StrictCRCMultiSection(t *testing.T) {
	pat, err := NewPAT(mustHex(t, strictPATMultiSectionPayload), WithCRCValidation())
	if err != nil {
		t.Fatalf("both sections carry valid CRCs, expected no error, got %v", err)
	}
	// The legacy parser reads the first section; its two programs are mapped.
	if got := len(pat.ProgramMap()); got != 2 {
		t.Fatalf("first section should expose 2 programs, got %d", got)
	}
}

func TestNewPAT_StrictCRCSingleByteCorruption(t *testing.T) {
	// Offset 9 is inside the program loop, well before the CRC and stuffing.
	damaged := corrupt(t, mustHex(t, strictPATSinglePayload), 9)
	_, err := NewPAT(damaged, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestNewPAT_StrictCRCCorruptionAcrossPackets(t *testing.T) {
	// Damage a byte in the second 184-byte payload, after the packet split.
	base := mustHex(t, strictPATCrossPacketPayload)
	damaged := corrupt(t, base, 200)
	_, err := NewPAT(damaged, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestNewPAT_StrictCRCSecondSectionCorruption(t *testing.T) {
	base := mustHex(t, strictPATMultiSectionPayload)
	// Second section starts at payload offset 18 (pointer 1 + 17-byte section).
	damaged := corrupt(t, base, 20)
	_, err := NewPAT(damaged, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestNewPAT_StrictCRCTruncated(t *testing.T) {
	base := mustHex(t, strictPATSinglePayload)
	// Drop the final CRC byte: section_length still promises a full section.
	truncated := base[:len(base)-1]
	_, err := NewPAT(truncated, WithCRCValidation())
	assertErrIs(t, err, ErrPSISectionTruncated)
}

func TestNewPAT_StrictCRCMissing(t *testing.T) {
	_, err := NewPAT(mustHex(t, strictPATNoCRCPayload), WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCMissing)
}

func TestNewPAT_StrictCRCInvalidStuffing(t *testing.T) {
	base := mustHex(t, strictPATSinglePayload)
	withStuff := make([]byte, 32)
	copy(withStuff, base)
	for i := len(base); i < len(withStuff); i++ {
		withStuff[i] = 0xFF
	}
	// Replace one stuffing byte with a non-0xFF value.
	withStuff[len(base)+2] = 0x00
	_, err := NewPAT(withStuff, WithCRCValidation())
	assertErrIs(t, err, ErrPSIInvalidStuffing)
}

func TestNewPAT_StrictCRCPointerFieldOutOfRange(t *testing.T) {
	// pointer_field claims 200 bytes but the payload is much shorter.
	b := mustHex(t, strictPATSinglePayload)
	b[0] = 200
	_, err := NewPAT(b, WithCRCValidation())
	assertErrIs(t, err, ErrPSISectionTruncated)
}

func TestNewPAT_StrictCRCNonZeroPointerField(t *testing.T) {
	pat, err := NewPAT(mustHex(t, strictPATPointerFieldPayload), WithCRCValidation())
	if err != nil {
		t.Fatalf("non-zero pointer field with valid CRC should pass: %v", err)
	}
	// NumPrograms derives its offset from the pointer field via SectionLength.
	if pat.NumPrograms() != 1 {
		t.Fatalf("NumPrograms = %d, want 1", pat.NumPrograms())
	}
	// And the section must still be located correctly by the table header.
	if TableID(mustHex(t, strictPATPointerFieldPayload)) != patTableID {
		t.Fatal("TableID did not resolve the pointer-field offset")
	}
}

func TestNewPAT_LenientAcceptsCorruption(t *testing.T) {
	// Default entry point keeps the historical behavior: no CRC check.
	damaged := corrupt(t, mustHex(t, strictPATSinglePayload), 9)
	pat, err := NewPAT(damaged)
	if err != nil {
		t.Fatalf("lenient NewPAT must not validate CRC, got %v", err)
	}
	if pat.NumPrograms() != 1 {
		t.Fatalf("lenient parse should still report 1 program, got %d", pat.NumPrograms())
	}
}

func TestReadPAT_StrictCRCCrossPacket(t *testing.T) {
	pkts := packetize(t, mustHex(t, strictPATCrossPacketPayload), PatPid)
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	pat, err := ReadPAT(&buf, WithCRCValidation())
	if err != nil {
		t.Fatalf("valid cross-packet PAT should pass strict CRC: %v", err)
	}
	if pat.NumPrograms() != 50 {
		t.Fatalf("NumPrograms = %d, want 50", pat.NumPrograms())
	}
}

func TestReadPAT_StrictCRCCorruption(t *testing.T) {
	pkts := packetize(t, mustHex(t, strictPATCrossPacketPayload), PatPid)
	// Corrupt a payload byte in the second packet, inside section data.
	pkts[1][15] ^= 0x01
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	_, err := ReadPAT(&buf, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestReadPAT_StrictCRCTruncatedStream(t *testing.T) {
	// Only the first packet of a two-packet section reaches EOF.
	pkts := packetize(t, mustHex(t, strictPATCrossPacketPayload), PatPid)
	var buf bytes.Buffer
	buf.Write(pkts[0][:])
	_, err := ReadPAT(&buf, WithCRCValidation())
	assertErrIs(t, err, ErrPSISectionTruncated)
}

func TestReadPAT_LenientUnchanged(t *testing.T) {
	pkts := packetize(t, mustHex(t, strictPATCrossPacketPayload), PatPid)
	var buf bytes.Buffer
	// Lenient mode reads the first PAT packet and does not accumulate.
	buf.Write(pkts[0][:])
	pat, err := ReadPAT(&buf)
	if err != nil {
		t.Fatalf("lenient ReadPAT returned unexpected error: %v", err)
	}
	if pat == nil {
		t.Fatal("lenient ReadPAT returned nil PAT")
	}
}

// ---------------------------------------------------------------------------
// PMT
// ---------------------------------------------------------------------------

func TestNewPMT_StrictCRCValid(t *testing.T) {
	pmt, err := NewPMT(mustHex(t, strictPMTSinglePayload), WithCRCValidation())
	if err != nil {
		t.Fatalf("unexpected strict CRC error: %v", err)
	}
	if got := len(pmt.Pids()); got != 3 {
		t.Fatalf("Pids = %d, want 3", got)
	}
}

func TestNewPMT_StrictCRCSingleByteCorruption(t *testing.T) {
	// Offset 12 is inside the PMT section header/descriptor area.
	damaged := corrupt(t, mustHex(t, strictPMTSinglePayload), 12)
	_, err := NewPMT(damaged, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestNewPMT_StrictCRCTruncated(t *testing.T) {
	base := mustHex(t, strictPMTSinglePayload)
	// Cut before the declared section end (pointer 1 + 3 + section_length 45
	// = 49): the section_length now promises bytes that are not available.
	truncated := base[:48]
	_, err := NewPMT(truncated, WithCRCValidation())
	assertErrIs(t, err, ErrPSISectionTruncated)
}

func TestNewPMT_StrictCRCSkipsPrivateSection(t *testing.T) {
	pmt, err := NewPMT(mustHex(t, strictPMTWithPrivateSectionPayload), WithCRCValidation())
	if err != nil {
		t.Fatalf("private SCTE section has no CRC and must be skipped, got %v", err)
	}
	if got := len(pmt.Pids()); got != 3 {
		t.Fatalf("Pids = %d, want 3", got)
	}
}

func TestNewPMT_LenientAcceptsCorruption(t *testing.T) {
	// Flip a CRC_32 byte: the table structure is untouched, so lenient
	// parsing succeeds while strict validation rejects the section.
	damaged := corrupt(t, mustHex(t, strictPMTSinglePayload), 48)
	pmt, err := NewPMT(damaged)
	if err != nil {
		t.Fatalf("lenient NewPMT must not validate CRC, got %v", err)
	}
	if got := len(pmt.Pids()); got != 3 {
		t.Fatalf("lenient parse should still report 3 PIDs, got %d", got)
	}
}

func TestReadPMT_StrictCRCCrossPacket(t *testing.T) {
	pkts := mustPackets(t, strictPMTCrossPacketFirstTS+strictPMTCrossPacketSecondTS)
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	pmt, err := ReadPMT(&buf, 100, WithCRCValidation())
	if err != nil {
		t.Fatalf("valid cross-packet PMT should pass strict CRC: %v", err)
	}
	wantPids := []int{101, 102, 103, 104, 105, 220}
	if len(pmt.Pids()) != len(wantPids) {
		t.Fatalf("Pids = %v, want %v", pmt.Pids(), wantPids)
	}
}

func TestReadPMT_StrictCRCCorruptionAcrossPackets(t *testing.T) {
	pkts := mustPackets(t, strictPMTCrossPacketFirstTS+strictPMTCrossPacketSecondTS)
	// Flip a payload byte in the continuation packet, inside section data.
	pkts[1][6] ^= 0x01
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	_, err := ReadPMT(&buf, 100, WithCRCValidation())
	assertErrIs(t, err, ErrPSICRCInvalid)
}

func TestReadPMT_LenientUnchanged(t *testing.T) {
	pkts := mustPackets(t, strictPMTCrossPacketFirstTS+strictPMTCrossPacketSecondTS)
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p[:])
	}
	pmt, err := ReadPMT(&buf, 100)
	if err != nil {
		t.Fatalf("lenient ReadPMT returned unexpected error: %v", err)
	}
	if len(pmt.Pids()) != 6 {
		t.Fatalf("Pids = %d, want 6", len(pmt.Pids()))
	}
}
