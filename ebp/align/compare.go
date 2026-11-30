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

package align

import (
	"io"
	"time"

	"github.com/Comcast/gots/v3/packet"
)

// CompareReaders consumes the two transport streams from rA and rB, aligning
// segment EBPs found on pidA and pidB with the given time tolerance. Packets
// are read in lockstep until both streams reach io.EOF; a shorter stream is
// exhausted first while the remaining stream is consumed alone.
//
// Reports are returned in the order they are produced, followed by the Flush
// resolution of any buffered boundaries. A read error other than io.EOF or
// io.ErrUnexpectedEOF closes only the failing stream: the other stream is
// still drained and its boundaries flushed, and the first read error is
// returned alongside the accumulated reports.
func CompareReaders(rA, rB io.Reader, pidA, pidB int, tolerance time.Duration, opts ...Option) ([]Report, error) {
	checker := NewChecker(pidA, pidB, tolerance, opts...)
	var reports []Report
	var firstErr error

	var pktA, pktB packet.Packet
	openA, openB := true, true

	for openA || openB {
		if openA {
			_, err := io.ReadFull(rA, pktA[:])
			switch {
			case err == nil:
				if r, ok := checker.AddPacket(SideA, &pktA); ok {
					reports = append(reports, r)
				}
			case err == io.EOF || err == io.ErrUnexpectedEOF:
				openA = false
			default:
				openA = false
				if firstErr == nil {
					firstErr = err
				}
			}
		}

		if openB {
			_, err := io.ReadFull(rB, pktB[:])
			switch {
			case err == nil:
				if r, ok := checker.AddPacket(SideB, &pktB); ok {
					reports = append(reports, r)
				}
			case err == io.EOF || err == io.ErrUnexpectedEOF:
				openB = false
			default:
				openB = false
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}

	reports = append(reports, checker.Flush()...)
	return reports, firstErr
}
