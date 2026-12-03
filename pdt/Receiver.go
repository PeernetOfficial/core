/*
File Name:  Receiver.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The receiver of a transfer: the side of the client. It receives the data packets, places their data by its offset, hands the data to the reader in order
and sends the acknowledgment packets, as the whitepaper defines it (§ Data Packet, § Acknowledgment Packet).

Data that is ahead of the reader is held in a buffer of 1 MB. A data packet whose data does not fit is dropped and its packet number is not acknowledged,
so the server sends the data again.
*/

package pdt

import (
	"errors"
	"io"
	"slices"
	"sort"
	"sync"
	"time"
)

// bufferSize bounds the bytes a transfer holds at each side. At the receiver they are the data that arrived ahead of the reader.
const bufferSize = 1 << 20

// segmentsMax is the highest count of separate segments of data the receiver holds ahead of the reader. A data packet that would add one more is dropped like one whose data does not fit the buffer.
const segmentsMax = 1024

// ackPacketCount is the count of data packets received since the last acknowledgment packet at which the receiver sends the next one.
const ackPacketCount = 10

// maxAckDelay is the maximum acknowledgment delay: the receiver sends an acknowledgment packet at the latest this time after it received a data packet that it has not acknowledged.
const maxAckDelay = 25 * time.Millisecond

// Errors of a data packet that end the transfer.
var (
	errDataBeyondEnd = errors.New("data packet: data beyond the end of the data of the transfer")
	errLastSize      = errors.New("data packet: LAST flag with another size of the data of the transfer")
)

// ReceiverStats are the statistics of a receiver.
type ReceiverStats struct {
	PacketsReceived uint64 // Count of data packets received.
	AcksSent        uint64 // Count of acknowledgment packets sent.
	BytesReceived   uint64 // Count of bytes of data received. A byte that is received more than once counts once.
}

// segment is data held ahead of the reader, from the offset start to before the offset end.
type segment struct {
	start uint64
	end   uint64
}

// Receiver is the receiver of a transfer. Read returns the data of the transfer in order and io.EOF after its last byte.
type Receiver struct {
	mutex    sync.Mutex
	readable sync.Cond        // Wakes Read: data arrived, the data is complete or the transfer ended.
	send     func(raw []byte) // Sends an acknowledgment packet to the server.

	buffer     []byte    // Data held ahead of the reader. The byte with the offset n is at n modulo the size of the buffer.
	segments   []segment // Which data the buffer holds: in ascending order, with at least one byte not held between two of them.
	readOffset uint64    // Offset of the next byte that Read returns.
	sizeKnown  bool      // Whether a data packet with the LAST flag was received.
	size       uint64    // Size of the data of the transfer, if known.
	complete   bool      // Whether the data is complete.
	err        error     // Set when the transfer ended with an error or the reader closed it. Read returns it.

	ranges      []Range     // Packet numbers received, as an acknowledgment packet lists them: the highest range first, at most 16.
	highestTime time.Time   // When the data packet with the highest packet number was received.
	unacked     int         // Count of data packets received since the last acknowledgment packet.
	timer       *time.Timer // Runs out maxAckDelay after the first data packet that is not acknowledged.

	packetsReceived uint64
	acksSent        uint64
	bytesReceived   uint64
}

// NewReceiver returns the receiver of a transfer. send sends an acknowledgment packet to the server; it is called while the receiver is locked and must not call the receiver.
func NewReceiver(send func(raw []byte)) (r *Receiver) {
	r = &Receiver{send: send}
	r.readable.L = &r.mutex
	return r
}

// ReceiveData handles a data packet of the transfer. It does not block. A packet that does not decode is ignored.
// It returns an error if the data packet ends the transfer: its data lies beyond the end of the data, or its LAST flag states another size than one before it.
func (r *Receiver) ReceiveData(raw []byte) (err error) {
	packet, err := DecodeData(raw)
	if err != nil {
		return nil
	}

	r.mutex.Lock()
	defer r.mutex.Unlock()

	r.packetsReceived++

	if r.complete {
		// Every data packet that arrives after the data is complete is acknowledged.
		r.record(packet.PacketNumber)
		r.sendAck()
		return nil
	} else if r.err != nil {
		return nil
	}

	start, end := packet.Offset, packet.Offset+uint64(len(packet.Data))

	if end < start || r.sizeKnown && end > r.size || packet.Last && !r.sizeKnown && end < r.receivedEnd() {
		return r.fail(errDataBeyondEnd)
	} else if packet.Last && r.sizeKnown && end != r.size {
		return r.fail(errLastSize)
	}

	// Data that the reader has not read yet is placed in the buffer. A data packet whose data does not fit is dropped.
	if len(packet.Data) > 0 && end > r.readOffset {
		if end-r.readOffset > bufferSize {
			return nil
		}

		skip := uint64(0)
		if start < r.readOffset {
			skip = r.readOffset - start
		}

		if !r.place(start+skip, end, packet.Data[skip:]) {
			return nil
		}
	}

	if packet.Last {
		r.sizeKnown, r.size = true, end
	}
	r.complete = r.sizeKnown && r.inOrderEnd() == r.size

	// An acknowledgment packet is sent at once for a packet number that is not the next one and when the data is complete, otherwise after 10 data packets or 25 ms.
	inOrder := r.record(packet.PacketNumber)
	r.unacked++

	if !inOrder || r.complete || r.unacked >= ackPacketCount {
		r.sendAck()
	} else if r.unacked == 1 {
		if r.timer == nil {
			r.timer = time.AfterFunc(maxAckDelay, r.ackTimeout)
		} else {
			r.timer.Reset(maxAckDelay)
		}
	}

	r.readable.Broadcast()

	return nil
}

// place stores data at its offset in the buffer and adds it to the segments. It returns false if it would be one segment more than segmentsMax.
func (r *Receiver) place(start, end uint64, data []byte) (placed bool) {
	// The segments from first to before next overlap the data or touch it.
	first := sort.Search(len(r.segments), func(n int) bool { return r.segments[n].end >= start })
	next := sort.Search(len(r.segments), func(n int) bool { return r.segments[n].start > end })

	if first == next {
		if len(r.segments) >= segmentsMax {
			return false
		}
		r.segments = slices.Insert(r.segments, first, segment{start: start, end: end})
		r.bytesReceived += end - start
	} else {
		// The bytes that the segments did not hold are new.
		merged := segment{start: min(start, r.segments[first].start), end: max(end, r.segments[next-1].end)}
		r.bytesReceived += merged.end - merged.start
		for _, held := range r.segments[first:next] {
			r.bytesReceived -= held.end - held.start
		}
		r.segments = slices.Replace(r.segments, first, next, merged)
	}

	if r.buffer == nil {
		r.buffer = make([]byte, bufferSize)
	}

	index := start % bufferSize
	n := copy(r.buffer[index:], data)
	copy(r.buffer, data[n:])

	return true
}

// inOrderEnd returns the offset up to which every byte was received.
func (r *Receiver) inOrderEnd() (offset uint64) {
	if len(r.segments) > 0 && r.segments[0].start == r.readOffset {
		return r.segments[0].end
	}
	return r.readOffset
}

// receivedEnd returns the offset after the highest byte received.
func (r *Receiver) receivedEnd() (offset uint64) {
	if len(r.segments) > 0 {
		return r.segments[len(r.segments)-1].end
	}
	return r.readOffset
}

// record adds a packet number to the ranges of packet numbers received and keeps the 16 newest ranges.
// It returns whether the packet number is the highest one received plus 1, or 0 for the first.
func (r *Receiver) record(number uint64) (inOrder bool) {
	if len(r.ranges) == 0 {
		inOrder = number == 0
	} else {
		inOrder = number != 0 && number-1 == r.ranges[0].Last
	}

	if len(r.ranges) == 0 || number > r.ranges[0].Last {
		r.highestTime = time.Now()
	}

	// The ranges before index lie above the packet number.
	index := 0
	for index < len(r.ranges) && r.ranges[index].First > number {
		index++
	}

	if index < len(r.ranges) && r.ranges[index].Last >= number {
		// Received before.
		return inOrder
	}

	above := index > 0 && r.ranges[index-1].First-1 == number
	below := index < len(r.ranges) && r.ranges[index].Last+1 == number

	if above && below {
		r.ranges[index-1].First = r.ranges[index].First
		r.ranges = slices.Delete(r.ranges, index, index+1)
	} else if above {
		r.ranges[index-1].First = number
	} else if below {
		r.ranges[index].Last = number
	} else {
		r.ranges = slices.Insert(r.ranges, index, Range{First: number, Last: number})
		if len(r.ranges) > ackRangesMax {
			r.ranges = r.ranges[:ackRangesMax]
		}
	}

	return inOrder
}

// sendAck sends an acknowledgment packet with the ranges of packet numbers received.
func (r *Receiver) sendAck() {
	raw, err := EncodeAck(time.Since(r.highestTime), r.ranges)
	if err != nil {
		r.fail(err)
		return
	}

	r.unacked = 0
	r.acksSent++
	r.send(raw)
}

// ackTimeout is called when the timer runs out. It sends an acknowledgment packet if a data packet is not acknowledged.
func (r *Receiver) ackTimeout() {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if r.unacked > 0 {
		r.sendAck()
	}
}

// fail ends the transfer with an error.
func (r *Receiver) fail(err error) error {
	r.err = err
	r.buffer, r.segments = nil, nil
	r.unacked = 0
	r.readable.Broadcast()

	return err
}

// Read returns the data of the transfer in order. It blocks until data is available, the data is complete or the transfer ended.
// It returns io.EOF after the last byte of the data, and the error of the transfer if it ended before the data was complete.
func (r *Receiver) Read(p []byte) (n int, err error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	for r.err == nil && r.inOrderEnd() == r.readOffset {
		if r.complete {
			r.buffer = nil
			return 0, io.EOF
		} else if len(p) == 0 {
			return 0, nil
		}

		r.readable.Wait()
	}

	if r.err != nil {
		return 0, r.err
	}

	n = int(min(uint64(len(p)), r.segments[0].end-r.readOffset))

	index := r.readOffset % bufferSize
	copied := copy(p[:n], r.buffer[index:])
	copy(p[copied:n], r.buffer)

	r.readOffset += uint64(n)
	r.segments[0].start = r.readOffset
	if r.segments[0].start == r.segments[0].end {
		r.segments = slices.Delete(r.segments, 0, 1)
	}

	return n, nil
}

// Complete returns whether the data is complete: a data packet with the LAST flag and every byte before the end were received.
func (r *Receiver) Complete() (complete bool) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	return r.complete
}

// Stats returns the statistics of the receiver.
func (r *Receiver) Stats() (stats ReceiverStats) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	return ReceiverStats{PacketsReceived: r.packetsReceived, AcksSent: r.acksSent, BytesReceived: r.bytesReceived}
}

// End ends the transfer with an error, which Read returns. It has no effect if the data is complete.
func (r *Receiver) End(err error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if !r.complete && r.err == nil {
		r.fail(err)
	}
}

// Close is called by the reader when it reads no further. Read returns io.ErrClosedPipe after it.
func (r *Receiver) Close() (err error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if r.err == nil {
		r.fail(io.ErrClosedPipe)
	}

	return nil
}
