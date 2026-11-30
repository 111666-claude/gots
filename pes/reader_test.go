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
	"io"
	"testing"

	"github.com/Comcast/gots/v3"
	"github.com/Comcast/gots/v3/packet"
)

// buildPESBytes builds a PES packet. When pts or dts is nil the corresponding
// optional field is omitted. When lengthOverride is non-nil it replaces the
// computed PES_packet_length field.
func buildPESBytes(streamID uint8, pts, dts *uint64, data []byte, lengthOverride *uint16) []byte {
	hdr := []byte{0x00, 0x00, 0x01, streamID, 0x00, 0x00}

	if hasOptionalPESFields(streamID) {
		flags1 := byte(0x80) // '10' marker, not scrambled
		var flags2 byte
		var opt []byte
		switch {
		case pts != nil && dts != nil:
			flags2 |= 0xc0 // PTS_DTS_indicator '11'
			opt = make([]byte, 10)
			gots.InsertPTS(opt[0:5], *pts)
			gots.InsertPTS(opt[5:10], *dts)
			opt[5] = opt[5]&0x0f | 0x10 // DTS marker '0001'
		case pts != nil:
			flags2 |= 0x80 // PTS_DTS_indicator '10'
			opt = make([]byte, 5)
			gots.InsertPTS(opt, *pts)
		}
		hdr = append(hdr, flags1, flags2, byte(len(opt)))
		hdr = append(hdr, opt...)
	}

	plen := len(hdr) - 6 + len(data)
	if lengthOverride != nil {
		plen = int(*lengthOverride)
	}
	hdr[4] = byte(plen >> 8)
	hdr[5] = byte(plen)
	return append(hdr, data...)
}

func byteRange(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// tsPacket builds a transport packet carrying exactly payload bytes, using an
// adaptation field to pad short payloads so no stuffing leaks into the
// payload.
func tsPacket(pid, cc int, pusi bool, payload []byte) *packet.Packet {
	if len(payload) > packet.PacketSize-4 {
		panic("test payload too large")
	}
	pkt := packet.New()
	pkt.SetPID(pid)
	pkt.SetContinuityCounter(cc)
	pkt.SetPayloadUnitStartIndicator(pusi)

	if len(payload) == packet.PacketSize-4 {
		copy(pkt[4:], payload)
		return pkt
	}

	if err := pkt.SetAdaptationFieldControl(packet.PayloadAndAdaptationFieldFlag); err != nil {
		panic(err)
	}
	afLen := packet.PacketSize - 5 - len(payload)
	pkt[4] = byte(afLen)
	if afLen > 0 {
		pkt[5] = 0x00 // no adaptation field flags
		for i := 6; i < 5+afLen; i++ {
			pkt[i] = 0xff
		}
	}
	copy(pkt[packet.PacketSize-len(payload):], payload)
	return pkt
}

// chunkPackets splits a PES packet into transport packets of the given chunk
// sizes, which must sum to len(pes). The first packet has PUSI set.
func chunkPackets(pes []byte, pid int, startCC int, chunks ...int) []*packet.Packet {
	total := 0
	for _, c := range chunks {
		total += c
	}
	if total != len(pes) {
		panic("chunk sizes do not match PES length")
	}

	pkts := make([]*packet.Packet, 0, len(chunks))
	off := 0
	for i, c := range chunks {
		pkts = append(pkts, tsPacket(pid, (startCC+i)&0x0f, i == 0, pes[off:off+c]))
		off += c
	}
	return pkts
}

// defaultChunks splits a PES packet into full transport payloads with the
// remainder in the last packet.
func defaultChunks(pes []byte) []int {
	const cap = packet.PacketSize - 4
	var chunks []int
	for off := 0; off < len(pes); off += cap {
		end := off + cap
		if end > len(pes) {
			end = len(pes)
		}
		chunks = append(chunks, end-off)
	}
	return chunks
}

func packetStream(pkts ...*packet.Packet) io.Reader {
	var buf bytes.Buffer
	for _, pkt := range pkts {
		buf.Write(pkt[:])
	}
	return &buf
}

func newTestReader(pkts []*packet.Packet, pid int) *Reader {
	return NewReader(packetStream(pkts...), pid)
}

func TestReadPESAcrossTwoPacketsWithInterleavedPID(t *testing.T) {
	const pid = 0x100
	pts := uint64(90000)
	dts := uint64(81000)
	data := []byte("HELLO")

	pes := buildPESBytes(0xe0, &pts, &dts, data, nil)
	if len(pes) != 24 {
		t.Fatalf("unexpected PES size %d", len(pes))
	}

	// The HELLO PES is split as 9 + 15 bytes so that even the data crosses
	// the transport packet boundary.
	pkts := chunkPackets(pes, pid, 0, 9, 15)

	// Another PID's packets, including a complete PES of its own, are
	// interleaved between the two halves.
	otherPTS := uint64(12345)
	otherPES := buildPESBytes(0xc0, &otherPTS, nil, []byte("OTHER"), nil)
	other := chunkPackets(otherPES, pid+1, 7, defaultChunks(otherPES)...)

	stream := []*packet.Packet{pkts[0]}
	stream = append(stream, other...)
	stream = append(stream, pkts[1])

	r := newTestReader(stream, pid)
	if r.PID() != pid {
		t.Errorf("PID() = %d, want %d", r.PID(), pid)
	}

	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "HELLO" {
		t.Errorf("Data = %q, want %q", p.Data, "HELLO")
	}
	if p.PID != pid {
		t.Errorf("PID = %d, want %d", p.PID, pid)
	}
	if p.StreamID != 0xe0 {
		t.Errorf("StreamID = %#x, want 0xe0", p.StreamID)
	}
	if p.PacketStartCodePrefix != 0x000001 {
		t.Errorf("start code = %#x, want 0x000001", p.PacketStartCodePrefix)
	}
	if int(p.PacketLength) != len(pes)-6 {
		t.Errorf("PacketLength = %d, want %d", p.PacketLength, len(pes)-6)
	}
	if !p.HasPTS || p.PTS != pts {
		t.Errorf("PTS = %d (has %v), want %d", p.PTS, p.HasPTS, pts)
	}
	if !p.HasDTS || p.DTS != dts {
		t.Errorf("DTS = %d (has %v), want %d", p.DTS, p.HasDTS, dts)
	}

	if _, err := r.ReadPES(); err != io.EOF {
		t.Errorf("second ReadPES = %v, want io.EOF", err)
	}
}

func TestReadPESZeroLengthVideoEndsAtNextUnit(t *testing.T) {
	const pid = 0x101
	pts1 := uint64(90000)
	pts2 := uint64(99000)

	// A zero length is only legal for video; the packet is delimited by the
	// next payload unit start rather than by a declared length.
	first := buildPESBytes(0xe0, &pts1, nil, bytes.Repeat([]byte{'A'}, 250), uint16Ptr(0))
	second := buildPESBytes(0xe0, &pts2, nil, []byte("NEXT"), uint16Ptr(0))

	pkts := chunkPackets(first, pid, 3, defaultChunks(first)...)
	pkts = append(pkts, chunkPackets(second, pid, 5, defaultChunks(second)...)...)

	r := newTestReader(pkts, pid)

	p1, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES first: %v", err)
	}
	if len(p1.Data) != 250 || !bytes.Equal(p1.Data, bytes.Repeat([]byte{'A'}, 250)) {
		t.Errorf("first Data length %d, want 250 A bytes", len(p1.Data))
	}
	if p1.PacketLength != 0 {
		t.Errorf("PacketLength = %d, want 0", p1.PacketLength)
	}
	if !p1.HasPTS || p1.PTS != pts1 {
		t.Errorf("first PTS = %d, want %d", p1.PTS, pts1)
	}

	p2, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES second: %v", err)
	}
	if string(p2.Data) != "NEXT" {
		t.Errorf("second Data = %q, want NEXT", p2.Data)
	}
	if p2.PTS != pts2 {
		t.Errorf("second PTS = %d, want %d", p2.PTS, pts2)
	}

	if _, err := r.ReadPES(); err != io.EOF {
		t.Errorf("final ReadPES = %v, want io.EOF", err)
	}
}

func TestReadPESZeroLengthVideoEndsAtEOF(t *testing.T) {
	const pid = 0x102
	pts := uint64(90000)
	pes := buildPESBytes(0xe0, &pts, nil, []byte("TAIL"), uint16Ptr(0))

	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)

	p, err := newTestReader(pkts, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "TAIL" {
		t.Errorf("Data = %q, want TAIL", p.Data)
	}
}

func TestReadPESDuplicatePacket(t *testing.T) {
	const pid = 0x103
	pts := uint64(90000)
	data := byteRange(400, 1)
	pes := buildPESBytes(0xe0, &pts, nil, data, nil)

	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)
	if len(pkts) != 3 {
		t.Fatalf("expected 3 packets, got %d", len(pkts))
	}

	// A repeated transport packet carries the same continuity counter and
	// must not be appended twice.
	stream := []*packet.Packet{pkts[0], pkts[1], pkts[1], pkts[2]}

	p, err := newTestReader(stream, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if !bytes.Equal(p.Data, data) {
		t.Errorf("Data length %d, want %d (duplicate was not dropped)", len(p.Data), len(data))
	}
}

func TestReadPESContinuityDiscontinuity(t *testing.T) {
	const pid = 0x104
	pts := uint64(90000)
	data := byteRange(400, 1)
	pes := buildPESBytes(0xe0, &pts, nil, data, nil)

	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)
	if len(pkts) != 3 {
		t.Fatalf("expected 3 packets, got %d", len(pkts))
	}
	// Corrupt the continuity counter of the last packet: it skips a value.
	pkts[2].SetContinuityCounter(5)

	nextPTS := uint64(180000)
	next := buildPESBytes(0xe0, &nextPTS, nil, []byte("AFTER"), nil)
	nextPkts := chunkPackets(next, pid, 6, defaultChunks(next)...)

	stream := append(pkts, nextPkts...)
	r := newTestReader(stream, pid)

	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESContinuity) {
		t.Fatalf("ReadPES = %v, want ErrPESContinuity", err)
	}
	if len(r.buf) != 0 {
		t.Errorf("partial PES not discarded: %d bytes buffered", len(r.buf))
	}

	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES after discontinuity: %v", err)
	}
	if string(p.Data) != "AFTER" {
		t.Errorf("Data = %q, want AFTER", p.Data)
	}
}

func TestReadPESContinuityErrorOnStartOfNextUnitIsReplayed(t *testing.T) {
	const pid = 0x105
	pts := uint64(90000)
	data := byteRange(300, 1)
	pes := buildPESBytes(0xe0, &pts, nil, data, nil)
	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}

	// Drop a packet in the middle so the next PES packet starts with a
	// continuity jump, but its payload unit start is still usable.
	nextPTS := uint64(180000)
	next := buildPESBytes(0xe0, &nextPTS, nil, []byte("SECOND"), nil)
	nextPkts := chunkPackets(next, pid, 5, defaultChunks(next)...)
	pkts[1].SetContinuityCounter(4)

	stream := append(pkts, nextPkts...)
	r := newTestReader(stream, pid)

	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESContinuity) {
		t.Fatalf("ReadPES = %v, want ErrPESContinuity", err)
	}

	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES after discontinuity: %v", err)
	}
	if string(p.Data) != "SECOND" {
		t.Errorf("Data = %q, want SECOND", p.Data)
	}
}

func TestReadPESAdaptationFieldOnlyAndDiscontinuityFlag(t *testing.T) {
	const pid = 0x106
	pts := uint64(90000)
	data := byteRange(300, 1)
	pes := buildPESBytes(0xe0, &pts, nil, data, nil)
	pkts := chunkPackets(pes, pid, 1, defaultChunks(pes)...)
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}

	// An adaptation-field-only packet carries no payload and does not
	// advance the continuity counter.
	afOnly := packet.New()
	afOnly.SetPID(pid)
	afOnly.SetContinuityCounter(1)
	if err := afOnly.SetAdaptationFieldControl(packet.AdaptationFieldFlag); err != nil {
		t.Fatal(err)
	}

	// The second payload packet advertises a discontinuity, so its continuity
	// counter may jump without error.
	discont := tsPacket(pid, 9, false, pes[184:])
	discont[5] |= 0x80

	stream := []*packet.Packet{pkts[0], afOnly, discont}
	p, err := newTestReader(stream, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if !bytes.Equal(p.Data, data) {
		t.Errorf("Data length %d, want %d", len(p.Data), len(data))
	}
}

func TestReadPESDeclaredLengthTruncatedAtEOF(t *testing.T) {
	const pid = 0x107
	pts := uint64(90000)
	data := byteRange(200, 1)
	pes := buildPESBytes(0xe0, &pts, nil, data, nil)
	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}

	t.Run("ends on packet boundary", func(t *testing.T) {
		r := newTestReader(pkts[:1], pid)
		if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTruncated) {
			t.Fatalf("ReadPES = %v, want ErrPESTruncated", err)
		}
		if _, err := r.ReadPES(); err != io.EOF {
			t.Errorf("after truncation ReadPES = %v, want io.EOF", err)
		}
	})

	t.Run("ends mid packet", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(pkts[0][:])
		buf.Write(pkts[1][:100])

		r := NewReader(&buf, pid)
		if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTruncated) {
			t.Fatalf("ReadPES = %v, want ErrPESTruncated", err)
		}
	})
}

func TestReadPESTooLarge(t *testing.T) {
	const pid = 0x108

	t.Run("unbounded", func(t *testing.T) {
		pts := uint64(90000)
		pes := buildPESBytes(0xe0, &pts, nil, byteRange(400, 1), uint16Ptr(0))
		pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)

		r := newTestReader(pkts, pid)
		r.SetMaxPESSize(100)
		if r.MaxPESSize() != 100 {
			t.Fatalf("MaxPESSize() = %d, want 100", r.MaxPESSize())
		}
		if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTooLarge) {
			t.Fatalf("ReadPES = %v, want ErrPESTooLarge", err)
		}
		if len(r.buf) != 0 {
			t.Errorf("buffer not released after oversize: %d bytes", len(r.buf))
		}
	})

	t.Run("declared", func(t *testing.T) {
		pts := uint64(90000)
		pes := buildPESBytes(0xe0, &pts, nil, byteRange(200, 1), nil)
		pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)

		r := newTestReader(pkts, pid)
		r.SetMaxPESSize(100)
		if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTooLarge) {
			t.Fatalf("ReadPES = %v, want ErrPESTooLarge", err)
		}
	})

	t.Run("zero restores default", func(t *testing.T) {
		r := NewReader(bytes.NewReader(nil), pid)
		r.SetMaxPESSize(10)
		r.SetMaxPESSize(0)
		if r.MaxPESSize() != DefaultMaxPESSize {
			t.Errorf("MaxPESSize() = %d, want %d", r.MaxPESSize(), DefaultMaxPESSize)
		}
	})
}

func TestReadPESRecoversAfterOversize(t *testing.T) {
	const pid = 0x109
	pts := uint64(90000)

	// First unit is an oversized unbounded video PES; a small PES follows.
	big := buildPESBytes(0xe0, &pts, nil, byteRange(400, 1), uint16Ptr(0))
	smallPTS := uint64(180000)
	small := buildPESBytes(0xe0, &smallPTS, nil, []byte("OK"), uint16Ptr(0))

	bigPkts := chunkPackets(big, pid, 0, defaultChunks(big)...)
	smallPkts := chunkPackets(small, pid, 3, defaultChunks(small)...)

	r := newTestReader(append(bigPkts, smallPkts...), pid)
	r.SetMaxPESSize(100)

	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTooLarge) {
		t.Fatalf("ReadPES = %v, want ErrPESTooLarge", err)
	}
	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES after oversize: %v", err)
	}
	if string(p.Data) != "OK" {
		t.Errorf("Data = %q, want OK", p.Data)
	}
}

func TestReadPESBadStartCode(t *testing.T) {
	const pid = 0x10a
	pkts := []*packet.Packet{tsPacket(pid, 0, true, []byte("LOL"))}

	nextPTS := uint64(90000)
	next := buildPESBytes(0xe0, &nextPTS, nil, []byte("GOOD"), nil)
	pkts = append(pkts, chunkPackets(next, pid, 1, defaultChunks(next)...)...)

	r := newTestReader(pkts, pid)
	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESStartCode) {
		t.Fatalf("ReadPES = %v, want ErrPESStartCode", err)
	}
	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES after bad start code: %v", err)
	}
	if string(p.Data) != "GOOD" {
		t.Errorf("Data = %q, want GOOD", p.Data)
	}
}

func TestReadPESInvalidHeaderLength(t *testing.T) {
	const pid = 0x10b
	// The declared packet length is too small to hold the optional header.
	badLength := uint16(3)
	pes := buildPESBytes(0xe0, uint64Ptr(90000), nil, nil, &badLength)

	r := newTestReader(chunkPackets(pes, pid, 0, defaultChunks(pes)...), pid)
	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESInvalidLength) {
		t.Fatalf("ReadPES = %v, want ErrPESInvalidLength", err)
	}
}

func TestReadPESPaddingAndPrivateStreamIDs(t *testing.T) {
	const pid = 0x10c
	// Stream ids without an optional PES header: the payload starts directly
	// after the 6 byte prefix.
	pes := buildPESBytes(STREAM_ID_PADDNG_STREAM, nil, nil, []byte("PAD!"), nil)

	p, err := newTestReader(chunkPackets(pes, pid, 0, defaultChunks(pes)...), pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "PAD!" {
		t.Errorf("Data = %q, want PAD!", p.Data)
	}
	if p.HasPTS || p.HasDTS {
		t.Error("padding stream must not have timestamps")
	}
	if p.StreamID != STREAM_ID_PADDNG_STREAM {
		t.Errorf("StreamID = %#x, want %#x", p.StreamID, STREAM_ID_PADDNG_STREAM)
	}
}

func TestReadPESFunction(t *testing.T) {
	const pid = 0x10d
	pts := uint64(90000)
	pes := buildPESBytes(0xe0, &pts, nil, []byte("FUNC"), nil)

	p, err := ReadPES(packetStream(chunkPackets(pes, pid, 0, defaultChunks(pes)...)...), pid)
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "FUNC" {
		t.Errorf("Data = %q, want FUNC", p.Data)
	}
}

func TestReadPESIgnoresOtherPIDsEntirely(t *testing.T) {
	const pid = 0x10e
	// Packets for another PID with a broken continuity counter and a short
	// payload must not disturb the target stream.
	pes := buildPESBytes(0xe0, uint64Ptr(90000), nil, []byte("KEEP"), nil)
	target := chunkPackets(pes, pid, 0, defaultChunks(pes)...)

	otherBad := tsPacket(pid+1, 0, true, []byte{0x00, 0x00})
	otherBad2 := tsPacket(pid+1, 9, false, []byte{0x00})

	stream := append([]*packet.Packet{otherBad, otherBad2}, target...)
	p, err := newTestReader(stream, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "KEEP" {
		t.Errorf("Data = %q, want KEEP", p.Data)
	}
}

func TestReadPESContinuationBeforeStartIsIgnored(t *testing.T) {
	const pid = 0x10f
	// The first packet has no PUSI, so it is a continuation of a PES packet
	// that started before this reader.
	continuation := tsPacket(pid, 0, false, []byte("ORPHAN"))
	pes := buildPESBytes(0xe0, uint64Ptr(90000), nil, []byte("REAL"), nil)
	pkts := append([]*packet.Packet{continuation}, chunkPackets(pes, pid, 1, defaultChunks(pes)...)...)

	p, err := newTestReader(pkts, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if string(p.Data) != "REAL" {
		t.Errorf("Data = %q, want REAL", p.Data)
	}
}

func TestReadPESZeroLengthEndsOnPacketWithContinuityJump(t *testing.T) {
	const pid = 0x110
	pts := uint64(90000)
	first := buildPESBytes(0xe0, &pts, nil, byteRange(300, 1), uint16Ptr(0))
	firstPkts := chunkPackets(first, pid, 0, defaultChunks(first)...)
	if len(firstPkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(firstPkts))
	}

	// The packet that starts the next unit also ends the previous unbounded
	// one. Its continuity counter jumps: the boundary is still trustworthy, so
	// the completed unit must be returned rather than discarded.
	nextPTS := uint64(180000)
	next := buildPESBytes(0xe0, &nextPTS, nil, []byte("NEXT"), uint16Ptr(0))
	nextPkts := chunkPackets(next, pid, 9, defaultChunks(next)...)

	stream := append(firstPkts, nextPkts...)
	r := newTestReader(stream, pid)

	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if len(p.Data) != 300 || !bytes.Equal(p.Data, byteRange(300, 1)) {
		t.Errorf("Data length %d, want 300", len(p.Data))
	}
}

func TestReadPESDiscontinuityOnAdaptationOnlyPacket(t *testing.T) {
	const pid = 0x111
	pts := uint64(90000)
	pes := buildPESBytes(0xe0, &pts, nil, byteRange(300, 1), nil)
	pkts := chunkPackets(pes, pid, 0, defaultChunks(pes)...)
	if len(pkts) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(pkts))
	}

	// A discontinuity signalled on a payload-less packet still resets the
	// continuity baseline for the payload packets that follow.
	afOnly := packet.New()
	afOnly.SetPID(pid)
	afOnly.SetContinuityCounter(5)
	if err := afOnly.SetAdaptationFieldControl(packet.AdaptationFieldFlag); err != nil {
		t.Fatal(err)
	}
	afOnly[4] = 1 // one flag byte
	afOnly[5] = 0x80

	second := tsPacket(pid, 9, false, pes[184:])
	stream := []*packet.Packet{pkts[0], afOnly, second}

	p, err := newTestReader(stream, pid).ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if len(p.Data) != 300 {
		t.Errorf("Data length %d, want 300", len(p.Data))
	}
}

func TestReadPESRealSampleSplitAcrossPackets(t *testing.T) {
	// A real audio PES packet whose 1791 byte declared length spans many
	// transport packets. The first packet is taken verbatim from the existing
	// PES header test.
	hdr := parseHexString(
		"4740661a000001c006ff80800521dee9ca57fff94c801d2000210995341d9d43" +
			"61089848180b0884626048901425ddc09249220129d2fce728111c987e67ecb7" +
			"4284af5099181d8cd095b841b0c7539ad6c06260536e137615560052369fc984" +
			"0b3af532418b3924a6b28d6208a6a9e3d22d533ec89646246c734a696407a95e" +
			"3bf230404a4ad0000201038cf0c6a2e32abda45b7effe9f79280a137ed120fd3" +
			"bd8252e07cddadbe6d2b60084208500e06f6ceb6acf2c43011c5938b")

	pay, err := packet.Payload(hdr)
	if err != nil {
		t.Fatal(err)
	}
	declared := int(pay[4])<<8 | int(pay[5])
	total := declared + 6
	const cap = packet.PacketSize - 4

	// Finish the declared PES packet with deterministic filler.
	full := append([]byte(nil), pay...)
	for len(full) < total {
		full = append(full, byte(len(full)))
	}
	full = full[:total]

	var stream []*packet.Packet
	cc := 0
	for off := 0; off < total; off += cap {
		end := off + cap
		if end > total {
			end = total
		}
		pkt := tsPacket(hdr.PID(), cc, off == 0, full[off:end])
		stream = append(stream, pkt)
		cc++
	}

	r := newTestReader(stream, hdr.PID())
	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES: %v", err)
	}
	if p.StreamID != 0xc0 {
		t.Errorf("StreamID = %#x, want 0xc0", p.StreamID)
	}
	if !p.HasPTS {
		t.Fatal("expected PTS")
	}
	if want := uint64(934962475); p.PTS != want {
		t.Errorf("PTS = %d, want %d", p.PTS, want)
	}
	if p.HasDTS {
		t.Error("sample has no DTS")
	}
	// The header is 9 bytes plus a 5 byte PTS field in the first packet.
	if want := total - 14; len(p.Data) != want {
		t.Errorf("Data length = %d, want %d", len(p.Data), want)
	}
	if !bytes.Equal(p.Data, full[14:]) {
		t.Error("Data does not match the bytes that followed the PES header")
	}
}

func TestReadPESTruncatedAtNextUnitStart(t *testing.T) {
	const pid = 0x112
	pts := uint64(90000)
	first := buildPESBytes(0xe0, &pts, nil, byteRange(400, 1), nil)
	firstPkts := chunkPackets(first, pid, 0, defaultChunks(first)...)
	if len(firstPkts) != 3 {
		t.Fatalf("expected 3 packets, got %d", len(firstPkts))
	}

	// Drop the last packet of the first unit and start the next unit.
	nextPTS := uint64(180000)
	next := buildPESBytes(0xe0, &nextPTS, nil, []byte("RECOVER"), nil)
	nextPkts := chunkPackets(next, pid, 2, defaultChunks(next)...)

	stream := append(firstPkts[:2], nextPkts...)
	r := newTestReader(stream, pid)

	if _, err := r.ReadPES(); !errors.Is(err, gots.ErrPESTruncated) {
		t.Fatalf("ReadPES = %v, want ErrPESTruncated", err)
	}
	p, err := r.ReadPES()
	if err != nil {
		t.Fatalf("ReadPES after truncation: %v", err)
	}
	if string(p.Data) != "RECOVER" {
		t.Errorf("Data = %q, want RECOVER", p.Data)
	}
}

func uint16Ptr(v uint16) *uint16 { return &v }
func uint64Ptr(v uint64) *uint64 { return &v }
