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

package pes

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Comcast/gots/v2"
	"github.com/Comcast/gots/v2/packet"
)

func makePayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*31 + 7)
	}
	return p
}

// reassemble concatenates the payload bytes of the given packets, stopping
// before any adaptation field stuffing.
func reassemble(t *testing.T, pkts []*packet.Packet) []byte {
	t.Helper()
	var out []byte
	for _, pkt := range pkts {
		pay, err := packet.Payload(pkt)
		if err != nil {
			t.Fatalf("packet has no payload: %v", err)
		}
		out = append(out, pay...)
	}
	return out
}

func TestPacketizePESTwoPacketsWithDTS(t *testing.T) {
	pid := 0x123
	streamId := uint8(0xe0)
	pts := uint64(90000 * 42)
	dts := uint64(90000 * 40)
	payload := makePayload(200) // 19-byte header + 200 = 219 -> 184 + 35

	pkts, err := PacketizePES(pid, streamId, pts, &dts, payload, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}

	// First packet: PUSI set, full payload, no adaptation field.
	p0 := pkts[0]
	if p0[0] != packet.SyncByte {
		t.Errorf("bad sync byte: %x", p0[0])
	}
	if !p0.PayloadUnitStartIndicator() {
		t.Error("first packet must have PUSI set")
	}
	if p0.PID() != pid {
		t.Errorf("first packet PID = %d, want %d", p0.PID(), pid)
	}
	if p0.ContinuityCounter() != 5 {
		t.Errorf("first packet CC = %d, want 5", p0.ContinuityCounter())
	}
	if p0.HasAdaptationField() {
		t.Error("full first packet should not have an adaptation field")
	}

	// Raw PES header bytes at the start of the first packet's payload.
	pay := p0[4:]
	if !bytes.Equal(pay[:3], []byte{0x00, 0x00, 0x01}) {
		t.Errorf("bad start code prefix: % x", pay[:3])
	}
	if pay[3] != streamId {
		t.Errorf("stream id = %x, want %x", pay[3], streamId)
	}
	pesLen := int(pay[4])<<8 | int(pay[5])
	if pesLen != 219-6 {
		t.Errorf("PES_packet_length = %d, want %d", pesLen, 219-6)
	}
	if pay[6] != 0x80 {
		t.Errorf("flags byte 6 = %x, want 0x80", pay[6])
	}
	if pay[7] != 0xc0 {
		t.Errorf("PTS_DTS indicator byte = %x, want 0xc0", pay[7])
	}
	if pay[8] != 10 {
		t.Errorf("header data length = %d, want 10", pay[8])
	}
	if gots.ExtractTime(pay[9:14]) != pts {
		t.Errorf("encoded PTS = %d, want %d", gots.ExtractTime(pay[9:14]), pts)
	}
	if pay[14]&0xf0 != 0x10 {
		t.Errorf("DTS marker bits = %x, want 0x1?", pay[14])
	}
	if gots.ExtractTime(pay[14:19]) != dts {
		t.Errorf("encoded DTS = %d, want %d", gots.ExtractTime(pay[14:19]), dts)
	}

	// Second packet: no PUSI, next CC, stuffing in an adaptation field.
	p1 := pkts[1]
	if p1.PayloadUnitStartIndicator() {
		t.Error("second packet must not have PUSI set")
	}
	if p1.ContinuityCounter() != 6 {
		t.Errorf("second packet CC = %d, want 6", p1.ContinuityCounter())
	}
	if !p1.HasAdaptationField() {
		t.Fatal("short final packet must carry an adaptation field")
	}
	afLen := int(p1[4])
	if afLen != 183-35 {
		t.Errorf("adaptation field length = %d, want %d", afLen, 183-35)
	}
	if p1[5] != 0x00 {
		t.Errorf("adaptation field flags = %x, want 0x00", p1[5])
	}
	for i := 6; i < 5+afLen; i++ {
		if p1[i] != 0xff {
			t.Fatalf("adaptation field stuffing byte %d = %x, want 0xff", i, p1[i])
		}
	}

	// Reassembled PES parses with the existing API and yields the payload.
	full := reassemble(t, pkts)
	if len(full) != 219 {
		t.Fatalf("reassembled PES length = %d, want 219 (stuffing leaked into payload)", len(full))
	}
	hdr, err := NewPESHeader(full)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.StreamId() != streamId {
		t.Errorf("parsed stream id = %x, want %x", hdr.StreamId(), streamId)
	}
	if !hdr.HasPTS() || hdr.PTS() != pts {
		t.Errorf("parsed PTS = %d (has %v), want %d", hdr.PTS(), hdr.HasPTS(), pts)
	}
	if !hdr.HasDTS() || hdr.DTS() != dts {
		t.Errorf("parsed DTS = %d (has %v), want %d", hdr.DTS(), hdr.HasDTS(), dts)
	}
	if !bytes.Equal(hdr.Data(), payload) {
		t.Error("parsed PES data does not match original payload")
	}
}

func TestPacketizePESExactPacketBoundary(t *testing.T) {
	// PTS-only header is 14 bytes; 2*184 - 14 = 354 bytes of payload fill
	// exactly two packets with no stuffing.
	payload := makePayload(2*184 - 14)
	pkts, err := PacketizePES(0x100, 0xc0, 12345, nil, payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}
	for i, pkt := range pkts {
		if pkt.HasAdaptationField() {
			t.Errorf("packet %d should not need an adaptation field", i)
		}
		if pkt.AdaptationFieldControl() != packet.PayloadFlag {
			t.Errorf("packet %d AFC = %d, want payload only", i, pkt.AdaptationFieldControl())
		}
		if pkt.ContinuityCounter() != i {
			t.Errorf("packet %d CC = %d, want %d", i, pkt.ContinuityCounter(), i)
		}
	}
	full := reassemble(t, pkts)
	hdr, err := NewPESHeader(full)
	if err != nil {
		t.Fatal(err)
	}
	if !hdr.HasPTS() || hdr.PTS() != 12345 {
		t.Errorf("parsed PTS = %d, want 12345", hdr.PTS())
	}
	if hdr.HasDTS() {
		t.Error("PTS-only PES must not have a DTS")
	}
	if !bytes.Equal(hdr.Data(), payload) {
		t.Error("parsed PES data does not match original payload")
	}
}

func TestPacketizePESContinuityCounterWraps(t *testing.T) {
	// 14-byte header + 539-byte payload = 553 -> 4 packets (184*3 = 552 < 553).
	payload := makePayload(539)
	pkts, err := PacketizePES(0x101, 0xe0, 1, nil, payload, 14)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) != 4 {
		t.Fatalf("expected 4 packets, got %d", len(pkts))
	}
	want := []int{14, 15, 0, 1}
	for i, pkt := range pkts {
		if pkt.ContinuityCounter() != want[i] {
			t.Errorf("packet %d CC = %d, want %d", i, pkt.ContinuityCounter(), want[i])
		}
		if i == 0 && !pkt.PayloadUnitStartIndicator() {
			t.Error("only the first packet must have PUSI set")
		}
		if i != 0 && pkt.PayloadUnitStartIndicator() {
			t.Errorf("packet %d must not have PUSI set", i)
		}
	}
	full := reassemble(t, pkts)
	if len(full) != 553 {
		t.Fatalf("reassembled PES length = %d, want 553", len(full))
	}
	if !bytes.Equal(full[14:], payload) {
		t.Error("reassembled payload does not match original")
	}
}

func TestPacketizePESErrors(t *testing.T) {
	dts := uint64(gots.MaxPtsValue + 1)
	if _, err := PacketizePES(0x100, 0xe0, gots.MaxPtsValue+1, nil, []byte{1}, 0); !errors.Is(err, gots.ErrInvalidPTS) {
		t.Errorf("oversized PTS: got %v, want ErrInvalidPTS", err)
	}
	if _, err := PacketizePES(0x100, 0xe0, 0, &dts, []byte{1}, 0); !errors.Is(err, gots.ErrInvalidPTS) {
		t.Errorf("oversized DTS: got %v, want ErrInvalidPTS", err)
	}
	// Max encodable PES_packet_length is 0xffff; header is 14 bytes, so
	// 0xffff - 8 + 1 bytes of payload overflow the length field.
	if _, err := PacketizePES(0x100, 0xe0, 0, nil, make([]byte, 0xffff-8+1), 0); !errors.Is(err, gots.ErrInvalidPESLength) {
		t.Errorf("oversized payload: got %v, want ErrInvalidPESLength", err)
	}
}

func TestWritePES(t *testing.T) {
	payload := makePayload(400)
	var written [][]byte
	w := packet.PacketWriterFunc(func(p *packet.Packet) (int, error) {
		buf := make([]byte, packet.PacketSize)
		copy(buf, p[:])
		written = append(written, buf)
		return packet.PacketSize, nil
	})

	dts := uint64(1000)
	n, err := WritePES(w, 0x222, 0xe0, 2000, &dts, payload, 3)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3*packet.PacketSize {
		t.Errorf("wrote %d bytes, want %d", n, 3*packet.PacketSize)
	}
	if len(written) != 3 {
		t.Fatalf("wrote %d packets, want 3", len(written))
	}
	for i, buf := range written {
		pkt, err := packet.FromBytes(buf)
		if err != nil {
			t.Fatalf("packet %d fails validation: %v", i, err)
		}
		if pkt.PID() != 0x222 {
			t.Errorf("packet %d PID = %d, want 0x222", i, pkt.PID())
		}
		if pkt.ContinuityCounter() != 3+i {
			t.Errorf("packet %d CC = %d, want %d", i, pkt.ContinuityCounter(), 3+i)
		}
	}
}
