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
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/Comcast/gots/v3"
)

const (
	// patTableID is the table_id reserved for the Program Association Table
	// (ISO/IEC 13818-1 2.4.4.4).
	patTableID uint8 = 0x00
	// pmtTableID is the table_id reserved for the Program Map Table
	// (ISO/IEC 13818-1 2.4.4.8).
	pmtTableID uint8 = 0x02

	// crc32Length is the size in bytes of the CRC_32 field carried at the
	// end of a section with the section_syntax_indicator set.
	crc32Length = 4

	// minSyntaxSectionLength is the smallest legal section_length for a
	// long-syntax section: table_id_extension(2) + reserved/version/CNI(1) +
	// section_number(1) + last_section_number(1) + CRC_32(4).
	minSyntaxSectionLength uint16 = 9

	// stuffingByte is the value required for PSI padding (pointer-field
	// stuffing and trailing section stuffing).
	stuffingByte byte = 0xFF
)

var (
	// ErrPSICRCMissing is returned in strict CRC mode when a section that
	// must carry a CRC_32 (section_syntax_indicator set) is too short to
	// contain one, or its section_length is below the minimum long-section
	// size.
	ErrPSICRCMissing = errors.New("PSI section is missing a CRC_32 field")
	// ErrPSICRCInvalid is returned in strict CRC mode when a section's
	// computed CRC_32 does not match the CRC_32 stored in the section.
	ErrPSICRCInvalid = errors.New("PSI section CRC_32 mismatch")
	// ErrPSISectionTruncated is returned in strict CRC mode when the bytes
	// available are fewer than required by a section's section_length, so
	// the section cannot be fully validated.
	ErrPSISectionTruncated = errors.New("PSI section is truncated")
	// ErrPSIInvalidTableID is returned in strict CRC mode when a PAT payload
	// contains a section whose table_id is not the PAT table_id (0x00).
	ErrPSIInvalidTableID = errors.New("PSI section has an unexpected table_id")
	// ErrPSIInvalidStuffing is returned in strict CRC mode when bytes after
	// the end of the last section are padding but are not 0xFF.
	ErrPSIInvalidStuffing = errors.New("PSI trailing stuffing is invalid")
)

// Option configures the behavior of the PSI table constructors and readers.
// The zero value (no options) preserves the original, non-strict behavior.
type Option func(*psiConfig)

type psiConfig struct {
	// strictCRC, when true, enables MPEG-2 CRC_32 validation of every
	// complete section found in the supplied bytes.
	strictCRC bool
}

// WithCRCValidation returns an Option that enables strict MPEG-2 section
// CRC_32 validation. When enabled, NewPAT/NewPMT (and ReadPAT/ReadPMT) verify
// the CRC_32 of every PAT/PMT section and return a locatable error wrapping
// ErrPSICRCMissing, ErrPSISectionTruncated or ErrPSICRCInvalid when a section
// is missing, truncated or corrupt. Without this option the legacy, lenient
// behavior is retained.
func WithCRCValidation() Option {
	return func(c *psiConfig) {
		c.strictCRC = true
	}
}

func applyOptions(opts []Option) psiConfig {
	var cfg psiConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// validateCRC walks every section in a concatenated PSI payload and verifies
// the MPEG-2 CRC_32 of each long-syntax section.
//
// The payload layout handled is the concatenation of TS packet payloads: an
// optional pointer field (whose value gives the offset, in bytes, of the first
// section), zero or more sections, and optional 0xFF trailing stuffing. Each
// section is bounded by its section_length field, which counts every byte
// following the section_length field, including the CRC_32.
//
// expectedTableID selects the sections to validate: patTableID (0x00) for a
// PAT and pmtTableID (0x02) for a PMT. When skipForeign is true, sections with
// another table_id are skipped rather than rejected, because private tables
// such as SCTE-35 may share a PMT PID and do not carry an MPEG-2 CRC_32; it is
// always false for a PAT, where every section in a PID 0 payload must be a
// PAT section. Validated sections must use the long section syntax; a clear
// section_syntax_indicator on a PAT/PMT section is reported as a missing
// CRC_32.
func validateCRC(payload []byte, expectedTableID uint8, skipForeign bool) error {
	if len(payload) == 0 {
		return fmt.Errorf("%w: empty payload at section offset 0", ErrPSISectionTruncated)
	}

	// Skip the pointer field and any pointer-field stuffing. The pointer
	// field is a single byte stating how many bytes follow it before the
	// first section begins.
	pointer := int(payload[0])
	offset := 1 + pointer
	if offset > len(payload) {
		return fmt.Errorf("%w: pointer_field=%d but only %d payload bytes remain",
			ErrPSISectionTruncated, pointer, len(payload)-1)
	}

	sectionNum := 0
	for offset < len(payload) {
		// 0xFF marks the start of trailing stuffing.
		if payload[offset] == stuffingByte {
			for ; offset < len(payload); offset++ {
				if payload[offset] != stuffingByte {
					return fmt.Errorf("%w: non-0xFF byte 0x%02x at payload offset %d after section %d",
						ErrPSIInvalidStuffing, payload[offset], offset, sectionNum)
				}
			}
			break
		}

		// A section needs at least table_id(1) + section_syntax/length(2).
		if len(payload)-offset < 3 {
			return fmt.Errorf("%w: %d byte(s) remain at section offset %d, need a 3-byte section header",
				ErrPSISectionTruncated, len(payload)-offset, offset)
		}

		tableID := payload[offset]
		sectionLength := sectionLength(payload[offset:])
		sectionEnd := offset + 3 + int(sectionLength)
		if sectionEnd > len(payload) {
			return fmt.Errorf("%w: section %d at offset %d declares section_length=%d ending at %d but only %d bytes are available",
				ErrPSISectionTruncated, sectionNum, offset, sectionLength, sectionEnd, len(payload))
		}

		// Sections with another table_id can legitimately share a PMT PID
		// (e.g. SCTE-35 private sections, which have no CRC) and are skipped
		// when skipForeign is set. A PAT PID may only carry PAT sections.
		if tableID != expectedTableID {
			if skipForeign {
				offset = sectionEnd
				sectionNum++
				continue
			}
			return fmt.Errorf("%w: table_id=0x%02x at section offset %d, expected 0x%02x",
				ErrPSIInvalidTableID, tableID, offset, expectedTableID)
		}

		// A PAT/PMT section must use the long syntax, which is what makes
		// the CRC_32 mandatory. A clear section_syntax_indicator means the
		// required CRC_32 is absent.
		if !sectionSyntaxIndicator(payload[offset:]) {
			return fmt.Errorf("%w: section %d (table_id=0x%02x) at offset %d has section_syntax_indicator clear",
				ErrPSICRCMissing, sectionNum, tableID, offset)
		}

		if sectionLength < minSyntaxSectionLength {
			return fmt.Errorf("%w: section %d (table_id=0x%02x) at offset %d has section_length=%d, minimum is %d",
				ErrPSICRCMissing, sectionNum, tableID, offset, sectionLength, minSyntaxSectionLength)
		}

		crcStart := sectionEnd - crc32Length
		storedCRC := binary.BigEndian.Uint32(payload[crcStart:sectionEnd])
		computedCRC := binary.BigEndian.Uint32(gots.ComputeCRC(payload[offset:crcStart]))
		if storedCRC != computedCRC {
			return fmt.Errorf("%w: section %d (table_id=0x%02x) at offset %d: stored=0x%08x computed=0x%08x",
				ErrPSICRCInvalid, sectionNum, tableID, offset, storedCRC, computedCRC)
		}

		offset = sectionEnd
		sectionNum++
	}

	return nil
}
