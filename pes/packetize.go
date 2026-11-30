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
	"github.com/Comcast/gots/v2"
	"github.com/Comcast/gots/v2/packet"
)

// pesHeaderLength returns the length in bytes of a PES header carrying the
// given timestamps: 6 bytes of prefix/stream id/length, 3 bytes of flags and
// header data length, plus the encoded timestamps.
func pesHeaderLength(hasDTS bool) int {
	if hasDTS {
		return 6 + 3 + 10
	}
	return 6 + 3 + 5
}

// buildPESHeader builds the PES header bytes (packet_start_code_prefix through
// the optional PTS/DTS fields) for the given stream id, timestamps and payload
// length.
func buildPESHeader(streamId uint8, pts uint64, dts *uint64, payloadLength int) ([]byte, error) {
	if pts > gots.MaxPtsValue {
		return nil, gots.ErrInvalidPTS
	}
	if dts != nil && *dts > gots.MaxPtsValue {
		return nil, gots.ErrInvalidPTS
	}

	header := make([]byte, pesHeaderLength(dts != nil))

	// packet_start_code_prefix
	header[0] = 0x00
	header[1] = 0x00
	header[2] = 0x01
	header[3] = streamId

	// PES_packet_length covers everything after this field: the three flag
	// bytes, the optional fields they describe, and the payload.
	pesPacketLength := len(header) - 6 + payloadLength
	if pesPacketLength > 0xffff {
		return nil, gots.ErrInvalidPESLength
	}
	header[4] = byte(pesPacketLength >> 8)
	header[5] = byte(pesPacketLength)

	// '10' marker, not scrambled, no priority/alignment/copyright flags
	header[6] = 0x80
	if dts != nil {
		// PTS_DTS_indicator '11', header data length 10
		header[7] = 0xc0
		header[8] = 10
		gots.InsertPTS(header[9:14], pts)
		gots.InsertPTS(header[14:19], *dts)
		// DTS is prefixed with marker bits '0001' instead of '0010'
		header[14] = header[14]&0x0f | 0x10
	} else {
		// PTS_DTS_indicator '10', header data length 5
		header[7] = 0x80
		header[8] = 5
		gots.InsertPTS(header[9:14], pts)
	}

	return header, nil
}

// PacketizePES splits a single PES, built from the given stream id, PTS,
// optional DTS (pass nil for PTS-only) and payload, into TS packets on the
// given PID. The first packet has the payload unit start indicator set and
// carries the PES header; the continuity counter starts at cc (only its low
// 4 bits are used) and increments per packet, wrapping at 16. If the PES does
// not end on a packet boundary the final packet is filled out with adaptation
// field stuffing, which is not part of the payload.
func PacketizePES(pid int, streamId uint8, pts uint64, dts *uint64, payload []byte, cc uint8) ([]*packet.Packet, error) {
	header, err := buildPESHeader(streamId, pts, dts, len(payload))
	if err != nil {
		return nil, err
	}

	pes := make([]byte, 0, len(header)+len(payload))
	pes = append(pes, header...)
	pes = append(pes, payload...)

	const payloadCapacity = packet.PacketSize - 4
	numPackets := (len(pes) + payloadCapacity - 1) / payloadCapacity
	packets := make([]*packet.Packet, 0, numPackets)

	for offset := 0; offset < len(pes); offset += payloadCapacity {
		end := offset + payloadCapacity
		if end > len(pes) {
			end = len(pes)
		}
		chunk := pes[offset:end]

		pkt := packet.New()
		pkt.SetPID(pid)
		pkt.SetContinuityCounter(int(cc))
		if len(packets) == 0 {
			pkt.SetPayloadUnitStartIndicator(true)
		}

		if len(chunk) == payloadCapacity {
			copy(pkt[4:], chunk)
		} else {
			// Final, short packet: stuff the remaining space with an
			// adaptation field so the stuffing is not part of the payload.
			pkt.SetAdaptationFieldControl(packet.PayloadAndAdaptationFieldFlag)
			afLength := payloadCapacity - len(chunk) - 1 // bytes after the length byte
			pkt[4] = byte(afLength)
			if afLength > 0 {
				pkt[5] = 0x00 // no adaptation field flags
				for i := 6; i < 5+afLength; i++ {
					pkt[i] = 0xff // stuffing
				}
			}
			copy(pkt[packet.PacketSize-len(chunk):], chunk)
		}

		packets = append(packets, pkt)
		cc = (cc + 1) & 0x0f
	}

	return packets, nil
}

// WritePES packetizes a single PES with PacketizePES and writes the resulting
// TS packets to w in order. It returns the total number of bytes written.
func WritePES(w packet.PacketWriter, pid int, streamId uint8, pts uint64, dts *uint64, payload []byte, cc uint8) (int, error) {
	packets, err := PacketizePES(pid, streamId, pts, dts, payload, cc)
	if err != nil {
		return 0, err
	}

	n := 0
	for _, pkt := range packets {
		m, err := w.WritePacket(pkt)
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
