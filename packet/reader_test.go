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
	"bytes"
	"encoding/hex"
	"io"
	"testing"

	"github.com/Comcast/gots/v2"
)

// testPATPacket returns a 188-byte PAT packet (PID 0).
func testPATPacket(t *testing.T) Packet {
	t.Helper()
	bs, err := hex.DecodeString("474000100000b00d0001c100000001e256f803e71b")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	var pkt Packet
	copy(pkt[:], bs)
	for i := len(bs); i < PacketSize; i++ {
		pkt[i] = 0xff
	}
	return pkt
}

// testM2TSPrefix returns a sample 4-byte M2TS prefix.
func testM2TSPrefix() [M2TSPrefixSize]byte {
	return [M2TSPrefixSize]byte{0x00, 0x01, 0x02, 0x03}
}

// framePacket wraps a TS packet in the given format's framing.
func framePacket(pkt *Packet, format PacketFormat) []byte {
	switch format {
	case FormatM2TS:
		prefix := testM2TSPrefix()
		frame := make([]byte, 0, M2TSPacketSize)
		frame = append(frame, prefix[:]...)
		frame = append(frame, pkt[:]...)
		return frame
	case FormatRS:
		frame := make([]byte, 0, RSPacketSize)
		frame = append(frame, pkt[:]...)
		// Trailer bytes deliberately include 0x47 to prove they are never
		// mistaken for a packet header nor leak into the payload.
		trailer := bytes.Repeat([]byte{SyncByte, 0xaa}, RSTrailerSize/2)
		frame = append(frame, trailer...)
		return frame
	default:
		frame := make([]byte, 0, PacketSize)
		frame = append(frame, pkt[:]...)
		return frame
	}
}

func TestReaderNormalizesAllFormats(t *testing.T) {
	pat := testPATPacket(t)
	for _, format := range []PacketFormat{FormatTS, FormatM2TS, FormatRS} {
		r, err := NewReader(bytes.NewReader(framePacket(&pat, format)), format)
		if err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		var pkt Packet
		if err := r.ReadPacket(&pkt); err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		if !Equal(&pkt, &pat) {
			t.Errorf("Format %v: packet not normalized to original 188-byte TS", format)
		}
		if !IsPat(&pkt) {
			t.Errorf("Format %v: expected PAT packet", format)
		}
		if format == FormatM2TS {
			if got, want := r.Prefix(), testM2TSPrefix(); got != want {
				t.Errorf("M2TS prefix = %v, want %v", got, want)
			}
		} else if got := r.Prefix(); got != [M2TSPrefixSize]byte{} {
			t.Errorf("Format %v: unexpected prefix %v", format, got)
		}
		// Stream must be exhausted exactly on the packet boundary.
		if err := r.ReadPacket(&pkt); err != io.EOF {
			t.Errorf("Format %v: expected io.EOF after last packet, got %v", format, err)
		}
	}
}

func TestReaderMultiplePackets(t *testing.T) {
	pat := testPATPacket(t)
	// Second packet carries 0x47 bytes in its payload; fixed framing must
	// not treat them as packet headers.
	var second Packet
	copy(second[:], pat[:])
	second[3] = (second[3] & 0xf0) | 0x01 // continuity counter 1
	second[10] = SyncByte
	second[100] = SyncByte

	for _, format := range []PacketFormat{FormatTS, FormatM2TS, FormatRS} {
		stream := append(framePacket(&pat, format), framePacket(&second, format)...)
		r, err := NewReader(bytes.NewReader(stream), format)
		if err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		for i, want := range []Packet{pat, second} {
			var got Packet
			if err := r.ReadPacket(&got); err != nil {
				t.Fatalf("Format %v packet %d: unexpected error: %v", format, i, err)
			}
			if !Equal(&got, &want) {
				t.Errorf("Format %v packet %d: packet boundary not honored", format, i)
			}
		}
		var pkt Packet
		if err := r.ReadPacket(&pkt); err != io.EOF {
			t.Errorf("Format %v: expected io.EOF after last packet, got %v", format, err)
		}
	}
}

// oneByteReader returns at most one byte per Read to force short reads.
type oneByteReader struct {
	r io.Reader
}

func (o oneByteReader) Read(p []byte) (int, error) {
	return o.r.Read(p[:1])
}

func TestReaderShortReads(t *testing.T) {
	pat := testPATPacket(t)
	for _, format := range []PacketFormat{FormatTS, FormatM2TS, FormatRS} {
		r, err := NewReader(oneByteReader{bytes.NewReader(framePacket(&pat, format))}, format)
		if err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		var pkt Packet
		if err := r.ReadPacket(&pkt); err != nil {
			t.Fatalf("Format %v: unexpected error on short reads: %v", format, err)
		}
		if !Equal(&pkt, &pat) {
			t.Errorf("Format %v: packet corrupted by short reads", format)
		}
	}
}

func TestReaderTruncatedStream(t *testing.T) {
	pat := testPATPacket(t)
	for _, format := range []PacketFormat{FormatTS, FormatM2TS, FormatRS} {
		frame := framePacket(&pat, format)
		r, err := NewReader(bytes.NewReader(frame[:len(frame)-1]), format)
		if err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		var pkt Packet
		if err := r.ReadPacket(&pkt); err != io.ErrUnexpectedEOF {
			t.Errorf("Format %v: expected io.ErrUnexpectedEOF for truncated packet, got %v", format, err)
		}
	}
}

func TestReaderBadSyncByte(t *testing.T) {
	pat := testPATPacket(t)
	for _, format := range []PacketFormat{FormatTS, FormatM2TS, FormatRS} {
		frame := framePacket(&pat, format)
		// Corrupt the sync byte at its position within the frame.
		syncOffset := 0
		if format == FormatM2TS {
			syncOffset = M2TSPrefixSize
		}
		frame[syncOffset] = 0x00
		r, err := NewReader(bytes.NewReader(frame), format)
		if err != nil {
			t.Fatalf("Unexpected error for format %v: %v", format, err)
		}
		var pkt Packet
		if err := r.ReadPacket(&pkt); err != gots.ErrBadSyncByte {
			t.Errorf("Format %v: expected ErrBadSyncByte, got %v", format, err)
		}
	}
}

func TestReaderTrailerNotInPayload(t *testing.T) {
	pat := testPATPacket(t)
	r, err := NewReader(bytes.NewReader(framePacket(&pat, FormatRS)), FormatRS)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	var pkt Packet
	if err := r.ReadPacket(&pkt); err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	payload, err := Payload(&pkt)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(payload) > PacketSize-4 {
		t.Errorf("Trailer bytes leaked into payload: payload length %d", len(payload))
	}
}

func TestReaderInvalidFormat(t *testing.T) {
	if _, err := NewReader(bytes.NewReader(nil), PacketFormat(42)); err != gots.ErrInvalidPacketFormat {
		t.Errorf("Expected ErrInvalidPacketFormat, got %v", err)
	}
}

// TestReaderTSMatchesRawRead verifies that FormatTS is compatible with the
// existing raw 188-byte io.ReadFull reading used elsewhere in the library.
func TestReaderTSMatchesRawRead(t *testing.T) {
	pat := testPATPacket(t)
	stream := append(append([]byte{}, pat[:]...), pat[:]...)

	r, err := NewReader(bytes.NewReader(stream), FormatTS)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	raw := bytes.NewReader(stream)
	for i := 0; i < 2; i++ {
		var got, want Packet
		if err := r.ReadPacket(&got); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if _, err := io.ReadFull(raw, want[:]); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if !Equal(&got, &want) {
			t.Errorf("Packet %d: FormatTS reader diverges from raw 188-byte read", i)
		}
	}
}
