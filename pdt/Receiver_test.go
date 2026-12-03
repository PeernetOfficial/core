/*
File Name:  Receiver_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package pdt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// testReceiver is a receiver together with the acknowledgment packets it sent.
type testReceiver struct {
	*Receiver
	t    *testing.T
	acks []testAck // Acknowledgment packets sent and not yet taken by takeAcks.
}

// testAck is an acknowledgment packet the receiver sent.
type testAck struct {
	AckPacket
	sent time.Time
}

// newTestReceiver returns a receiver that records the acknowledgment packets it sends. Every one of them must decode.
func newTestReceiver(t *testing.T) (receiver *testReceiver) {
	receiver = &testReceiver{t: t}
	receiver.Receiver = NewReceiver(func(raw []byte) {
		packet, err := DecodeAck(raw)
		if err != nil {
			t.Errorf("acknowledgment packet %x: %v", raw, err)
		}
		receiver.acks = append(receiver.acks, testAck{AckPacket: packet, sent: time.Now()})
	})

	t.Cleanup(func() { receiver.Close() })

	return receiver
}

// testBytes returns size random bytes.
func testBytes(random *rand.Rand, size int) (data []byte) {
	data = make([]byte, size)
	random.Read(data)
	return data
}

// receive hands a data packet to the receiver, which must accept or drop it without an error.
func (receiver *testReceiver) receive(number, offset uint64, data []byte, last bool) {
	receiver.t.Helper()

	if err := receiver.ReceiveData(EncodeData(last, number, offset, data)); err != nil {
		receiver.t.Fatalf("data packet %d with %d bytes at offset %d, LAST %t: %v", number, len(data), offset, last, err)
	}
}

// takeAcks returns the acknowledgment packets sent since the last call, after every timer that is due has run.
func (receiver *testReceiver) takeAcks() (acks []testAck) {
	synctest.Wait()
	acks, receiver.acks = receiver.acks, nil
	return acks
}

// expectAck fails unless the receiver sent exactly one acknowledgment packet since the last call, at this moment, with the delay and the ranges.
func (receiver *testReceiver) expectAck(what string, delay time.Duration, ranges ...Range) {
	receiver.t.Helper()

	acks := receiver.takeAcks()
	if len(acks) != 1 {
		receiver.t.Fatalf("%s: %d acknowledgment packets were sent, expected 1", what, len(acks))
	} else if !acks[0].sent.Equal(time.Now()) {
		receiver.t.Fatalf("%s: the acknowledgment packet was sent %s ago, expected now", what, time.Since(acks[0].sent))
	} else if acks[0].Delay != delay || !slices.Equal(acks[0].Ranges, ranges) {
		receiver.t.Fatalf("%s: acknowledgment packet with delay %s and ranges %v, expected delay %s and ranges %v", what, acks[0].Delay, acks[0].Ranges, delay, ranges)
	}
}

// expectNoAck fails if the receiver sent an acknowledgment packet since the last call.
func (receiver *testReceiver) expectNoAck(what string) {
	receiver.t.Helper()

	if acks := receiver.takeAcks(); len(acks) != 0 {
		receiver.t.Fatalf("%s: %d acknowledgment packets were sent, expected none. The first has the ranges %v.", what, len(acks), acks[0].Ranges)
	}
}

// read reads once with a buffer of the size. Read must return without waiting; a Read that waits fails the test.
func (receiver *testReceiver) read(size int) (data []byte, err error) {
	receiver.t.Helper()

	data = make([]byte, size)
	done := make(chan struct{})

	go func() {
		var n int
		n, err = receiver.Read(data)
		data = data[:n]
		close(done)
	}()

	synctest.Wait()

	select {
	case <-done:
	default:
		receiver.Close()
		<-done
		receiver.t.Fatalf("Read with a buffer of %d bytes waits", size)
	}

	return data, err
}

// expectRead fails unless one Read with a buffer of the size of the data returns the data.
func (receiver *testReceiver) expectRead(what string, expected []byte) {
	receiver.t.Helper()

	if data, err := receiver.read(len(expected)); err != nil {
		receiver.t.Fatalf("%s: Read returned %d bytes and the error %v, expected %d bytes", what, len(data), err, len(expected))
	} else if !bytes.Equal(data, expected) {
		receiver.t.Fatalf("%s: Read returned %d bytes that are not the %d bytes expected", what, len(data), len(expected))
	}
}

// expectReadError fails unless Read returns no data and the error.
func (receiver *testReceiver) expectReadError(what string, expected error) {
	receiver.t.Helper()

	if data, err := receiver.read(100); len(data) != 0 || err != expected {
		receiver.t.Fatalf("%s: Read returned %d bytes and the error %v, expected the error %v", what, len(data), err, expected)
	}
}

// testRead is a Read that was started and waits.
type testRead struct {
	receiver *testReceiver
	what     string
	done     chan struct{}
	data     []byte
	err      error
}

// startRead starts a Read with a buffer of the size. It fails if the Read does not wait.
func (receiver *testReceiver) startRead(what string, size int) (read *testRead) {
	receiver.t.Helper()

	read = &testRead{receiver: receiver, what: what, done: make(chan struct{}), data: make([]byte, size)}

	go func() {
		var n int
		n, read.err = receiver.Read(read.data)
		read.data = read.data[:n]
		close(read.done)
	}()

	read.expectWaiting(what)

	return read
}

// expectWaiting fails if the Read has returned.
func (read *testRead) expectWaiting(what string) {
	read.receiver.t.Helper()
	synctest.Wait()

	select {
	case <-read.done:
		read.receiver.t.Fatalf("%s: Read returned %d bytes and the error %v, expected it to wait", what, len(read.data), read.err)
	default:
	}
}

// result returns what the Read returned. It fails if the Read still waits.
func (read *testRead) result() (data []byte, err error) {
	read.receiver.t.Helper()
	synctest.Wait()

	select {
	case <-read.done:
	default:
		read.receiver.Close()
		<-read.done
		read.receiver.t.Fatalf("%s: Read still waits", read.what)
	}

	return read.data, read.err
}

// held returns the count of bytes the receiver holds ahead of the reader, how many of them are next in order, and the count of segments.
func (receiver *testReceiver) held() (total, inOrder uint64, segments int) {
	receiver.mutex.Lock()
	defer receiver.mutex.Unlock()

	for _, held := range receiver.segments {
		total += held.end - held.start
	}

	return total, receiver.inOrderEnd() - receiver.readOffset, len(receiver.segments)
}

// expectReceived fails unless the statistics of the receiver have the count of bytes received.
func (receiver *testReceiver) expectReceived(what string, expected uint64) {
	receiver.t.Helper()

	if stats := receiver.Stats(); stats.BytesReceived != expected {
		receiver.t.Fatalf("%s: %d bytes received, expected %d", what, stats.BytesReceived, expected)
	}
}

func TestReceiverAckCount(t *testing.T) { synctest.Test(t, testReceiverAckCount) }

// testReceiverAckCount checks that the receiver sends an acknowledgment packet when it has received 10 data packets since the last one it sent.
func testReceiverAckCount(t *testing.T) {
	random := testRandom(t, 10)
	receiver := newTestReceiver(t)
	offset := uint64(0)

	// 50 data packets in order, 1 ms apart: 10 of them arrive before the 25 ms after the first of the 10.
	for number := uint64(0); number < 50; number++ {
		data := testBytes(random, 1+random.Intn(1179))
		receiver.receive(number, offset, data, false)
		offset += uint64(len(data))

		if number%10 == 9 {
			receiver.expectAck(fmt.Sprintf("data packet %d", number), 0, Range{0, number})
		} else {
			receiver.expectNoAck(fmt.Sprintf("data packet %d", number))
		}

		time.Sleep(time.Millisecond)
	}

	time.Sleep(time.Second)
	receiver.expectNoAck("after the last acknowledgment packet")
}

func TestReceiverAckDelay(t *testing.T) { synctest.Test(t, testReceiverAckDelay) }

// testReceiverAckDelay checks that the receiver sends an acknowledgment packet 25 ms after it received a data packet that it has not acknowledged,
// and that the acknowledgment delay is the time since the receipt of the data packet with the highest packet number.
func testReceiverAckDelay(t *testing.T) {
	random := testRandom(t, 11)
	receiver := newTestReceiver(t)
	data := testBytes(random, 400)

	receiver.receive(0, 0, data[0:100], false)
	receiver.expectNoAck("at the first data packet")

	time.Sleep(25*time.Millisecond - time.Nanosecond)
	receiver.expectNoAck("before 25 ms after the first data packet")

	time.Sleep(time.Nanosecond)
	receiver.expectAck("25 ms after the first data packet", 25*time.Millisecond, Range{0, 0})

	time.Sleep(time.Second)
	receiver.expectNoAck("no data packet since the acknowledgment packet")

	// Three data packets 10 ms apart. The 25 ms start at the first of them, and the delay at the third.
	receiver.receive(1, 100, data[100:200], false)
	time.Sleep(10 * time.Millisecond)
	receiver.receive(2, 200, data[200:300], false)
	time.Sleep(10 * time.Millisecond)
	receiver.receive(3, 300, data[300:400], false)
	receiver.expectNoAck("three data packets within 20 ms")

	time.Sleep(5*time.Millisecond - time.Nanosecond)
	receiver.expectNoAck("before 25 ms after the first of three data packets")

	time.Sleep(time.Nanosecond)
	receiver.expectAck("25 ms after the first of three data packets", 5*time.Millisecond, Range{0, 3})

	time.Sleep(time.Second)
	receiver.expectNoAck("no data packet since the second acknowledgment packet")

	receiver.expectRead("data of the four data packets", data)
}

func TestReceiverAckOutOfOrder(t *testing.T) { synctest.Test(t, testReceiverAckOutOfOrder) }

// testReceiverAckOutOfOrder checks that the receiver sends an acknowledgment packet at once when a data packet arrives whose packet number is not the highest one received plus 1, or not 0 for the first.
func testReceiverAckOutOfOrder(t *testing.T) {
	random := testRandom(t, 12)
	receiver := newTestReceiver(t)
	data := testBytes(random, 1000)

	// Each data packet carries 100 bytes at the offset of 100 times its packet number.
	receive := func(receiver *testReceiver, number uint64) {
		receiver.receive(number, number*100, data[number*100:number*100+100], false)
	}

	receive(receiver, 0)
	receiver.expectNoAck("packet number 0 as the first")

	time.Sleep(3 * time.Millisecond)
	receive(receiver, 2)
	receiver.expectAck("packet number 2 after 0", 0, Range{2, 2}, Range{0, 0})

	time.Sleep(7 * time.Millisecond)
	receive(receiver, 1)
	receiver.expectAck("packet number 1 after 2", 7*time.Millisecond, Range{0, 2})

	time.Sleep(2 * time.Millisecond)
	receive(receiver, 2)
	receiver.expectAck("packet number 2 a second time", 9*time.Millisecond, Range{0, 2})

	receive(receiver, 3)
	receive(receiver, 4)
	receiver.expectNoAck("packet numbers 3 and 4 after 2")

	time.Sleep(4 * time.Millisecond)
	receive(receiver, 6)
	receiver.expectAck("packet number 6 after 4", 0, Range{6, 6}, Range{0, 4})

	time.Sleep(time.Second)
	receiver.expectNoAck("no data packet since the acknowledgment packet")

	receiver.expectRead("data of the packet numbers 0 to 4", data[:500])

	// The first data packet that arrives has another packet number than 0.
	receiver = newTestReceiver(t)
	receive(receiver, 5)
	receiver.expectAck("packet number 5 as the first", 0, Range{5, 5})

	// The highest packet number there is, followed by 0 and by the one below the highest.
	receiver = newTestReceiver(t)
	receiver.receive(math.MaxUint64, 0, data[0:100], false)
	receiver.expectAck("the highest packet number as the first", 0, Range{math.MaxUint64, math.MaxUint64})

	time.Sleep(time.Millisecond)
	receiver.receive(0, 100, data[100:200], false)
	receiver.expectAck("packet number 0 after the highest", time.Millisecond, Range{math.MaxUint64, math.MaxUint64}, Range{0, 0})

	receiver.receive(math.MaxUint64-1, 200, data[200:300], false)
	receiver.expectAck("the packet number below the highest", time.Millisecond, Range{math.MaxUint64 - 1, math.MaxUint64}, Range{0, 0})
}

func TestReceiverAckComplete(t *testing.T) { synctest.Test(t, testReceiverAckComplete) }

// testReceiverAckComplete checks that the receiver sends an acknowledgment packet at once when the data is complete, and for every data packet that arrives after the data is complete.
func testReceiverAckComplete(t *testing.T) {
	random := testRandom(t, 13)
	data := testBytes(random, 300)

	// Three data packets in order, the third with the LAST flag.
	receiver := newTestReceiver(t)
	receiver.receive(0, 0, data[0:100], false)
	receiver.receive(1, 100, data[100:200], false)
	receiver.expectNoAck("two data packets, data not complete")
	if receiver.Complete() {
		t.Fatalf("the data is complete without a data packet with the LAST flag")
	}

	time.Sleep(4 * time.Millisecond)
	receiver.receive(2, 200, data[200:300], true)
	receiver.expectAck("data complete with the third data packet", 0, Range{0, 2})
	if !receiver.Complete() {
		t.Fatalf("the data is not complete after the data packet with the LAST flag and every byte before the end")
	}

	// Data packets after the data is complete: the next packet number, one received before, data beyond the end, a LAST flag with another size.
	// Each is acknowledged at once, and none changes the data.
	time.Sleep(6 * time.Millisecond)
	receiver.receive(3, 200, data[200:300], true)
	receiver.expectAck("the next packet number after the data is complete", 0, Range{0, 3})

	time.Sleep(6 * time.Millisecond)
	receiver.receive(1, 100, data[100:200], false)
	receiver.expectAck("a packet number received before, after the data is complete", 6*time.Millisecond, Range{0, 3})

	receiver.receive(4, 250, testBytes(random, 100), false)
	receiver.expectAck("data beyond the end after the data is complete", 0, Range{0, 4})

	receiver.receive(5, 0, testBytes(random, 50), true)
	receiver.expectAck("a LAST flag with another size after the data is complete", 0, Range{0, 5})

	time.Sleep(time.Second)
	receiver.expectNoAck("no data packet since the acknowledgment packet")

	receiver.expectRead("data", data)
	receiver.expectReadError("after the last byte", io.EOF)

	// The data packet with the LAST flag arrives before the data in front of it. The data is complete with the data packet that brings the missing bytes; it has the next packet number.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data[0:100], false)
	receiver.receive(2, 200, data[200:300], true)
	receiver.expectAck("LAST flag with a packet number missing", 0, Range{2, 2}, Range{0, 0})
	if receiver.Complete() {
		t.Fatalf("the data is complete with 100 bytes missing")
	}

	time.Sleep(8 * time.Millisecond)
	receiver.receive(3, 100, data[100:200], false)
	receiver.expectAck("data complete with the missing bytes", 0, Range{2, 3}, Range{0, 0})
	if !receiver.Complete() {
		t.Fatalf("the data is not complete after the missing bytes arrived")
	}

	receiver.expectRead("data", data)
	receiver.expectReadError("after the last byte", io.EOF)

	if receiver.buffer != nil {
		t.Fatalf("the receiver holds its buffer after the last byte was read")
	}
}

func TestReceiverRanges(t *testing.T) { synctest.Test(t, testReceiverRanges) }

// testReceiverRanges checks the ranges of packet numbers in the acknowledgment packets: the first range contains the highest packet number received, the ranges that follow are the next lower ones,
// packet numbers next to each other are one range, and the receiver keeps the 16 newest ranges.
func testReceiverRanges(t *testing.T) {
	random := testRandom(t, 14)
	receiver := newTestReceiver(t)
	data := testBytes(random, 1000)

	// Each data packet carries 10 bytes at the offset of 10 times its packet number.
	receive := func(number uint64) {
		receiver.receive(number, number*10, data[number*10:number*10+10], false)
	}

	// Every second packet number from 0 to 40: 21 ranges of one packet number each, of which the 16 newest are kept.
	var ranges []Range
	for number := uint64(0); number <= 40; number += 2 {
		receive(number)

		ranges = slices.Insert(ranges, 0, Range{number, number})
		ranges = ranges[:min(len(ranges), 16)]

		if number == 0 {
			receiver.expectNoAck("packet number 0")
		} else {
			receiver.expectAck(fmt.Sprintf("packet number %d", number), 0, ranges...)
		}
	}

	if lowest := ranges[len(ranges)-1]; len(ranges) != 16 || lowest != (Range{10, 10}) {
		t.Fatalf("%d ranges expected with the lowest %v", len(ranges), lowest)
	}

	// A packet number below the 16 ranges is not kept.
	time.Sleep(time.Millisecond)
	receive(1)
	receiver.expectAck("packet number 1, below the 16 newest ranges", time.Millisecond, ranges...)

	// A packet number between two ranges makes them one: 38 to 40. 15 ranges are left; the ranges that were dropped do not return.
	receive(39)
	ranges = append([]Range{{38, 40}}, ranges[2:]...)
	receiver.expectAck("packet number 39, between two ranges", time.Millisecond, ranges...)

	// A packet number right below a range extends it: 9 to 10.
	receive(9)
	ranges[len(ranges)-1] = Range{9, 10}
	receiver.expectAck("packet number 9, right below a range", time.Millisecond, ranges...)

	// A packet number below all ranges is the 16th range. One below that would be the 17th and is not kept.
	receive(7)
	ranges = append(ranges, Range{7, 7})
	receiver.expectAck("packet number 7, the 16th range", time.Millisecond, ranges...)

	receive(5)
	receiver.expectAck("packet number 5, a 17th range", time.Millisecond, ranges...)

	// The next packet number extends the first range. It arrives in order, so the acknowledgment packet follows after 25 ms.
	receive(41)
	receiver.expectNoAck("packet number 41 after 40")
	ranges[0] = Range{38, 41}

	time.Sleep(25 * time.Millisecond)
	receiver.expectAck("25 ms after packet number 41", 25*time.Millisecond, ranges...)

	// A packet number with two left out in front of it is a new first range. The lowest of the 16 ranges is dropped.
	receive(44)
	ranges = append([]Range{{44, 44}}, ranges[:15]...)
	receiver.expectAck("packet number 44 after 41", 0, ranges...)

	// A packet number right above a range extends it: 38 to 42.
	time.Sleep(2 * time.Millisecond)
	receive(42)
	ranges[1] = Range{38, 42}
	receiver.expectAck("packet number 42, right above a range", 2*time.Millisecond, ranges...)

	if lowest := ranges[len(ranges)-1]; len(ranges) != 16 || lowest != (Range{9, 10}) {
		t.Fatalf("%d ranges expected with the lowest %v", len(ranges), lowest)
	}
}

func TestReceiverDataTwice(t *testing.T) { synctest.Test(t, testReceiverDataTwice) }

// testReceiverDataTwice checks that data which arrives more than once, in data packets that divide it differently and overlap, is returned once and in order,
// and that each byte counts once as received.
func testReceiverDataTwice(t *testing.T) {
	random := testRandom(t, 15)
	receiver := newTestReceiver(t)
	data := testBytes(random, 1000)

	number := uint64(0)
	receive := func(start, end int, last bool) {
		receiver.receive(number, uint64(start), data[start:end], last)
		number++
	}

	receiver.expectReceived("no data packet received", 0)

	receive(100, 200, false) // ahead of the reader
	receive(100, 200, false) // the same data again
	receiver.expectReceived("the same data twice", 100)
	receive(150, 300, false) // overlaps the end of the data held
	receive(50, 120, false)  // overlaps its start
	receive(120, 180, false) // within it
	receiver.expectReceived("data that overlaps the data held", 250)
	receive(400, 500, false) // a second piece
	receive(600, 700, false) // a third piece
	receiver.expectReceived("three pieces", 450)
	receive(250, 650, false) // covers the second piece and joins all three
	receiver.expectReceived("three pieces joined", 650)

	if total, inOrder, segments := receiver.held(); total != 650 || inOrder != 0 || segments != 1 {
		t.Fatalf("the receiver holds %d bytes in %d segments, %d of them next in order. Expected 650 bytes in 1 segment, none next in order.", total, segments, inOrder)
	}

	receive(0, 50, false) // the bytes in front
	receiver.expectRead("the first 300 bytes", data[:300])

	time.Sleep(25 * time.Millisecond)
	receiver.takeAcks()

	// Data that was read is acknowledged like any other.
	receive(0, 250, false)   // data that was read
	receive(0, 300, false)   // data that was read, up to the reader
	receive(200, 400, false) // data that was read, followed by data held

	time.Sleep(25 * time.Millisecond)
	receiver.expectAck("data that was read", 25*time.Millisecond, Range{0, 11})
	receiver.expectReceived("data that was read", 700)

	receive(700, 1000, true) // the end
	receive(0, 1000, true)   // all data in one data packet, after the data is complete

	if total, inOrder, segments := receiver.held(); total != 700 || inOrder != 700 || segments != 1 {
		t.Fatalf("the receiver holds %d bytes in %d segments, %d of them next in order. Expected 700 bytes in 1 segment, all next in order.", total, segments, inOrder)
	}

	receiver.expectRead("the bytes 300 to 1000", data[300:])
	receiver.expectReadError("after the last byte", io.EOF)
	receiver.expectReceived("after the last byte", 1000)
}

func TestReceiverLast(t *testing.T) { synctest.Test(t, testReceiverLast) }

// testReceiverLast checks the end of the data: the data packet with the LAST flag gives the size of the data, and Read returns io.EOF when every byte before the end was read.
// Data of 0 bytes is one data packet with the LAST flag and no data. A data packet with the LAST flag may be lost and arrive again, with its data or without.
func testReceiverLast(t *testing.T) {
	random := testRandom(t, 16)
	data := testBytes(random, 300)

	// Data of 0 bytes.
	receiver := newTestReceiver(t)
	receiver.receive(0, 0, nil, true)
	receiver.expectAck("data of 0 bytes", 0, Range{0, 0})
	receiver.expectReadError("data of 0 bytes", io.EOF)
	receiver.expectReadError("data of 0 bytes, second Read", io.EOF)

	// The data packet with the LAST flag is lost. The reader gets every byte in front of it and then waits. The data packet arrives again with a new packet number.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data[0:100], false)
	receiver.receive(1, 100, data[100:200], false)
	receiver.expectRead("data in front of the lost data packet", data[:200])

	waiting := receiver.startRead("LAST flag not received", 100)
	receiver.receive(3, 200, data[200:300], true)

	if read, err := waiting.result(); err != nil || !bytes.Equal(read, data[200:]) {
		t.Fatalf("Read returned %d bytes and the error %v, expected the last 100 bytes", len(read), err)
	}
	receiver.expectReadError("after the last byte", io.EOF)

	// All bytes arrive without the LAST flag. The end follows in a data packet with the LAST flag and no data, which arrives twice.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data, false)
	receiver.expectRead("all bytes, LAST flag not received", data)

	waiting = receiver.startRead("all bytes read, LAST flag not received", 100)
	receiver.receive(1, 300, nil, true)

	if read, err := waiting.result(); len(read) != 0 || err != io.EOF {
		t.Fatalf("Read returned %d bytes and the error %v, expected io.EOF", len(read), err)
	}

	receiver.receive(2, 300, nil, true)
	receiver.expectReadError("LAST flag a second time", io.EOF)

	// The LAST flag arrives first and twice with the same size, then the data in front of it, with a data packet that ends at the end of the data without the LAST flag.
	receiver = newTestReceiver(t)
	receiver.receive(0, 200, data[200:300], true)
	receiver.receive(1, 250, data[250:300], true)
	receiver.receive(2, 300, nil, true)
	receiver.receive(3, 300, nil, false)
	receiver.receive(4, 100, data[100:300], false)
	if receiver.Complete() {
		t.Fatalf("the data is complete with the first 100 bytes missing")
	}

	receiver.receive(5, 0, data[0:100], false)
	if !receiver.Complete() {
		t.Fatalf("the data is not complete")
	}

	receiver.expectRead("data", data)
	receiver.expectReadError("after the last byte", io.EOF)
}

func TestReceiverDataError(t *testing.T) { synctest.Test(t, testReceiverDataError) }

// testReceiverDataError checks that a data packet with the LAST flag and another size than one before it, and data beyond the end, end the transfer with an error:
// ReceiveData and Read return it, and the receiver sends no acknowledgment packet after it.
func testReceiverDataError(t *testing.T) {
	random := testRandom(t, 17)
	data := testBytes(random, 1000)

	for _, test := range []struct {
		name string

		// The data packets that arrive first, each without error. A data packet is the start and the end of its data and the LAST flag.
		before [][3]int

		// The data packet that ends the transfer.
		start, end int
		last       bool
		offset     uint64 // Used in place of start if not 0.

		expected error
	}{
		{"LAST flag with a lower size", [][3]int{{200, 300, 1}}, 100, 200, true, 0, errLastSize},
		{"LAST flag with a lower size and no data", [][3]int{{200, 300, 1}}, 299, 299, true, 0, errLastSize},
		{"LAST flag with a higher size", [][3]int{{200, 300, 1}}, 250, 301, true, 0, errDataBeyondEnd},
		{"LAST flag with a higher size and no data", [][3]int{{200, 300, 1}}, 301, 301, true, 0, errDataBeyondEnd},
		{"data beyond the end", [][3]int{{200, 300, 1}}, 300, 301, false, 0, errDataBeyondEnd},
		{"data across the end", [][3]int{{200, 300, 1}}, 0, 301, false, 0, errDataBeyondEnd},
		{"no data, beyond the end", [][3]int{{200, 300, 1}}, 301, 301, false, 0, errDataBeyondEnd},
		{"LAST flag in front of data received", [][3]int{{200, 300, 0}}, 100, 299, true, 0, errDataBeyondEnd},
		{"LAST flag in front of data received, no data", [][3]int{{0, 100, 0}, {200, 300, 0}}, 250, 250, true, 0, errDataBeyondEnd},
		{"LAST flag in front of data that was read", [][3]int{{0, 300, 0}, {-1, 300, 0}}, 100, 200, true, 0, errDataBeyondEnd},
		{"data that ends beyond the highest offset", nil, 0, 2, false, math.MaxUint64 - 1, errDataBeyondEnd},
		{"data that ends beyond the highest offset, LAST flag", nil, 0, 1000, true, math.MaxUint64 - 500, errDataBeyondEnd},
	} {
		receiver := newTestReceiver(t)
		number := uint64(0)

		for _, packet := range test.before {
			if packet[0] == -1 {
				// Read up to the end stated.
				receiver.expectRead(test.name, data[:packet[1]])
				continue
			}

			receiver.receive(number, uint64(packet[0]), data[packet[0]:packet[1]], packet[2] == 1)
			number++
		}

		time.Sleep(time.Millisecond)
		receiver.takeAcks()

		offset := uint64(test.start)
		if test.offset != 0 {
			offset = test.offset
		}

		if err := receiver.ReceiveData(EncodeData(test.last, number, offset, data[test.start:test.end])); err != test.expected {
			t.Fatalf("%s: ReceiveData returned the error %v, expected %v", test.name, err, test.expected)
		}

		receiver.expectReadError(test.name, test.expected)

		// A data packet after the error is ignored.
		receiver.receive(number+5, 0, data[0:10], false)

		time.Sleep(time.Second)
		receiver.expectNoAck(test.name)

		if receiver.Complete() {
			t.Fatalf("%s: the data is complete", test.name)
		} else if receiver.buffer != nil {
			t.Fatalf("%s: the receiver holds its buffer after the transfer ended", test.name)
		}
	}

	// The highest offset there is: data that ends at it is accepted.
	receiver := newTestReceiver(t)
	receiver.receive(0, math.MaxUint64, nil, true)
	receiver.receive(1, math.MaxUint64-1, nil, false)
	time.Sleep(25 * time.Millisecond)
	receiver.expectAck("data packets without data at the highest offsets", 25*time.Millisecond, Range{0, 1})
}

func TestReceiverRead(t *testing.T) { synctest.Test(t, testReceiverRead) }

// testReceiverRead checks Read: it waits until data is available, returns the data in order and at most what its buffer takes,
// and returns the error after End or Close. End has no effect once the data is complete. Data packets that arrive after the transfer ended are ignored.
func testReceiverRead(t *testing.T) {
	random := testRandom(t, 18)
	data := testBytes(random, 300)
	errEnd := errors.New("transfer ended")

	receiver := newTestReceiver(t)

	if read, err := receiver.read(0); len(read) != 0 || err != nil {
		t.Fatalf("Read with a buffer of 0 bytes returned %d bytes and the error %v", len(read), err)
	}

	// Read waits for data and returns what is there.
	waiting := receiver.startRead("no data packet received", 100)
	receiver.receive(0, 0, data[0:40], false)

	if read, err := waiting.result(); err != nil || !bytes.Equal(read, data[:40]) {
		t.Fatalf("Read returned %d bytes and the error %v, expected the first 40 bytes", len(read), err)
	}

	// Data ahead of the reader is not returned before the bytes in front of it. Read returns at most what its buffer takes.
	waiting = receiver.startRead("40 bytes missing", 100)
	receiver.receive(1, 80, data[80:300], false)
	waiting.expectWaiting("40 bytes missing, data ahead of them received")
	receiver.receive(2, 40, data[40:80], false)

	if read, err := waiting.result(); err != nil || !bytes.Equal(read, data[40:140]) {
		t.Fatalf("Read returned %d bytes and the error %v, expected the bytes 40 to 140", len(read), err)
	}
	receiver.expectRead("a buffer of 1 byte", data[140:141])

	// End: a Read that waits and every Read after it return the error. The data held is dropped.
	receiver.expectRead("up to the data received", data[141:300])
	waiting = receiver.startRead("all data read, not complete", 100)
	receiver.End(errEnd)

	if read, err := waiting.result(); len(read) != 0 || err != errEnd {
		t.Fatalf("Read returned %d bytes and the error %v, expected the error of End", len(read), err)
	}
	receiver.expectReadError("after End", errEnd)

	receiver.End(errors.New("second error"))
	receiver.Close()
	receiver.expectReadError("after a second End and Close", errEnd)

	time.Sleep(time.Second)
	receiver.takeAcks()
	receiver.receive(3, 300, nil, true)
	receiver.receive(7, 0, data, true)
	time.Sleep(time.Second)
	receiver.expectNoAck("data packets after End")
	receiver.expectReceived("data packets after End", 300)

	// End with data that was not read.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data[0:100], false)
	receiver.End(errEnd)
	receiver.expectReadError("End with 100 bytes not read", errEnd)
	receiver.expectReceived("End with 100 bytes not read", 100)

	// Close: a Read that waits and every Read after it return io.ErrClosedPipe. Data packets are ignored.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data[0:100], false)
	receiver.expectRead("first 100 bytes", data[:100])
	waiting = receiver.startRead("all data read, not complete", 100)

	if err := receiver.Close(); err != nil {
		t.Fatalf("Close returned the error %v", err)
	}
	if read, err := waiting.result(); len(read) != 0 || err != io.ErrClosedPipe {
		t.Fatalf("Read returned %d bytes and the error %v, expected io.ErrClosedPipe", len(read), err)
	}

	receiver.End(errEnd)
	receiver.expectReadError("after Close and End", io.ErrClosedPipe)

	time.Sleep(time.Second)
	receiver.takeAcks()
	receiver.receive(1, 100, data[100:300], true)
	receiver.receive(5, 0, data, true)
	time.Sleep(time.Second)
	receiver.expectNoAck("data packets after Close")

	// End after the data is complete has no effect: the reader gets the data.
	receiver = newTestReceiver(t)
	receiver.receive(0, 0, data, true)
	receiver.End(errEnd)
	receiver.expectRead("End after the data is complete", data)
	receiver.expectReadError("End after the data is complete, after the last byte", io.EOF)

	// Close after the data is complete: data packets that arrive are acknowledged.
	receiver.takeAcks()
	receiver.Close()
	receiver.expectReadError("Close after the data is complete", io.ErrClosedPipe)
	receiver.receive(1, 0, data, true)
	receiver.expectAck("data packet after the data is complete and Close", 0, Range{0, 1})
}

func TestReceiverInvalidPacket(t *testing.T) { synctest.Test(t, testReceiverInvalidPacket) }

// testReceiverInvalidPacket checks that a packet that does not decode as a data packet is ignored: it is not counted and not acknowledged.
func testReceiverInvalidPacket(t *testing.T) {
	random := testRandom(t, 19)
	receiver := newTestReceiver(t)
	data := testBytes(random, 1000)

	// 9 data packets, each followed by every size of packet below a data packet. The 10th data packet brings the acknowledgment packet.
	for number := uint64(0); number < 10; number++ {
		if number == 9 {
			receiver.expectNoAck("9 data packets and packets that do not decode")
		}

		receiver.receive(number, number*100, data[number*100:number*100+100], false)

		raw := EncodeData(true, number+1, 0, nil)
		for size := 0; size < len(raw); size++ {
			if err := receiver.ReceiveData(raw[:size:size]); err != nil {
				t.Fatalf("a packet of %d bytes: ReceiveData returned the error %v", size, err)
			}
		}
	}

	receiver.expectAck("the 10th data packet", 0, Range{0, 9})

	time.Sleep(time.Second)
	receiver.expectNoAck("packets that do not decode")
	receiver.expectRead("data", data)
}

func TestReceiverBufferFull(t *testing.T) { synctest.Test(t, testReceiverBufferFull) }

// testReceiverBufferFull checks the buffer of 1 MB for data ahead of the reader: a data packet whose data does not fit is dropped and its packet number is not acknowledged.
// It fits again when the reader has read on.
func testReceiverBufferFull(t *testing.T) {
	const megabyte = 1048576

	random := testRandom(t, 20)
	receiver := newTestReceiver(t)
	data := testBytes(random, 3*megabyte+random.Intn(5000))

	// In order, 1000 bytes per data packet, without reading: the packet numbers 0 to 1047 fill 1,048,000 bytes.
	for number := uint64(0); number < 1048; number++ {
		receiver.receive(number, number*1000, data[number*1000:number*1000+1000], false)
	}

	time.Sleep(25 * time.Millisecond)
	if acks := receiver.takeAcks(); len(acks) == 0 || !slices.Equal(acks[len(acks)-1].Ranges, []Range{{0, 1047}}) {
		t.Fatalf("the packet numbers 0 to 1047 are not acknowledged")
	}

	// 576 bytes are free. 577 bytes do not fit: no acknowledgment packet, not at once and not later.
	receiver.receive(1048, 1048000, data[1048000:1048577], false)
	time.Sleep(time.Second)
	receiver.expectNoAck("a data packet that ends 1 byte beyond the buffer")

	// 576 bytes fit. The packet number 1049 follows 1047 for the receiver, so it is acknowledged at once.
	receiver.receive(1049, 1048000, data[1048000:megabyte], false)
	receiver.expectAck("a data packet that ends at the end of the buffer", 0, Range{1049, 1049}, Range{0, 1047})

	if total, inOrder, _ := receiver.held(); total != megabyte || inOrder != megabyte {
		t.Fatalf("the receiver holds %d bytes, %d next in order. Expected 1048576.", total, inOrder)
	}

	// The buffer is full: 1 byte does not fit, also not together with data that the receiver holds.
	receiver.receive(1050, megabyte, data[megabyte:megabyte+1], false)
	receiver.receive(1051, megabyte-100, data[megabyte-100:megabyte+1], false)
	receiver.receive(1052, 2*megabyte, data[2*megabyte:2*megabyte+1000], false)
	time.Sleep(time.Second)
	receiver.expectNoAck("data packets for a full buffer")
	receiver.expectReceived("data packets for a full buffer", megabyte)

	// A data packet without data holds nothing and is acknowledged.
	receiver.receive(1053, 2*megabyte, nil, false)
	receiver.expectAck("a data packet without data beyond the buffer", 0, Range{1053, 1053}, Range{1049, 1049}, Range{0, 1047})

	// The reader reads 1 byte: 1 byte fits, 2 bytes do not.
	receiver.expectRead("the first byte", data[:1])
	receiver.receive(1054, megabyte, data[megabyte:megabyte+2], false)
	time.Sleep(time.Second)
	receiver.expectNoAck("2 bytes for 1 free byte")

	receiver.receive(1055, megabyte, data[megabyte:megabyte+1], false)
	receiver.expectAck("1 byte for 1 free byte", 0, Range{1055, 1055}, Range{1053, 1053}, Range{1049, 1049}, Range{0, 1047})

	// The rest of the data, 1000 bytes per data packet. The reader reads when a data packet does not fit.
	received := make([]byte, 0, len(data))
	read, err := receiver.read(megabyte)
	received = append(append(received, data[:1]...), read...)

	number := uint64(1056)
	for offset := megabyte + 1; offset < len(data); offset += 1000 {
		end := min(offset+1000, len(data))

		for total, _, _ := receiver.held(); total+uint64(end-offset) > megabyte; total, _, _ = receiver.held() {
			read, err = receiver.read(1 + random.Intn(megabyte))
			if err != nil {
				t.Fatalf("Read returned the error %v", err)
			}
			received = append(received, read...)
		}

		receiver.receive(number, uint64(offset), data[offset:end], end == len(data))
		number++
	}

	for err == nil {
		read, err = receiver.read(1 + random.Intn(megabyte))
		received = append(received, read...)
	}

	if err != io.EOF {
		t.Fatalf("Read returned the error %v, expected io.EOF", err)
	} else if !bytes.Equal(received, data) {
		t.Fatalf("the %d bytes read are not the %d bytes of the data", len(received), len(data))
	}

	time.Sleep(25 * time.Millisecond)
	acks := receiver.takeAcks()
	if expected := []Range{{1055, number - 1}, {1053, 1053}, {1049, 1049}, {0, 1047}}; len(acks) == 0 || !slices.Equal(acks[len(acks)-1].Ranges, expected) {
		t.Fatalf("the last acknowledgment packet does not have the ranges %v", expected)
	}
}

func TestReceiverSegments(t *testing.T) { synctest.Test(t, testReceiverSegments) }

// testReceiverSegments checks that the receiver holds at most 1024 separate segments of data ahead of the reader: a data packet that would add one more is dropped and its packet number is not acknowledged.
func testReceiverSegments(t *testing.T) {
	random := testRandom(t, 21)
	receiver := newTestReceiver(t)
	data := testBytes(random, 4000)

	// The first byte is read: its segment is free again.
	receiver.receive(0, 0, data[0:1], false)
	receiver.expectRead("the first byte", data[:1])

	// 1 byte at every second offset from 2 on: 1024 segments.
	for n := uint64(0); n < 1024; n++ {
		receiver.receive(1+n, 2+n*2, data[2+n*2:3+n*2], false)
	}

	time.Sleep(25 * time.Millisecond)
	if acks := receiver.takeAcks(); len(acks) == 0 || !slices.Equal(acks[len(acks)-1].Ranges, []Range{{0, 1024}}) {
		t.Fatalf("the packet numbers 0 to 1024 are not acknowledged")
	}
	if total, _, segments := receiver.held(); total != 1024 || segments != 1024 {
		t.Fatalf("the receiver holds %d bytes in %d segments, expected 1024 bytes in 1024 segments", total, segments)
	}

	// A 1025th segment: 1 byte with 1 byte left out behind the highest segment, and data further on.
	receiver.receive(1025, 2050, data[2050:2051], false)
	receiver.receive(1026, 3000, data[3000:3500], false)
	receiver.receive(1027, 2052, data[2052:2053], false)
	time.Sleep(time.Second)
	receiver.expectNoAck("a 1025th segment")
	receiver.expectReceived("a 1025th segment", 1025)

	// Data that touches a segment adds none: right behind one, right in front of one, between two.
	receiver.receive(1028, 2049, data[2049:2050], false)
	receiver.expectAck("data right behind a segment", 0, Range{1028, 1028}, Range{0, 1024})

	receiver.receive(1029, 1, data[1:2], false)
	receiver.receive(1030, 3, data[3:4], false)
	time.Sleep(25 * time.Millisecond)
	receiver.expectAck("data right in front of a segment and between two", 25*time.Millisecond, Range{1028, 1030}, Range{0, 1024})

	if total, inOrder, segments := receiver.held(); total != 1027 || inOrder != 4 || segments != 1023 {
		t.Fatalf("the receiver holds %d bytes in %d segments, %d next in order. Expected 1027 bytes in 1023 segments, 4 next in order.", total, segments, inOrder)
	}

	// One segment is free again.
	receiver.receive(1031, 3000, data[3000:3500], false)
	receiver.receive(1032, 3600, data[3600:3700], false)
	time.Sleep(25 * time.Millisecond)
	receiver.expectAck("a 1024th and a 1025th segment", 25*time.Millisecond, Range{1028, 1031}, Range{0, 1024})

	// All data in one data packet makes it one segment.
	receiver.receive(1033, 0, data, true)
	receiver.expectAck("all data", 0, Range{1033, 1033}, Range{1028, 1031}, Range{0, 1024})
	receiver.expectRead("data", data[1:])
	receiver.expectReadError("after the last byte", io.EOF)
}

func TestReceiverRandom(t *testing.T) { synctest.Test(t, testReceiverRandom) }

// testReceiverRandom sends data of a random size up to 3 MB to the receiver in data packets of random sizes, in rounds. Each round sends the data of the data packets that are not acknowledged, divided anew,
// in a random order, with data that was acknowledged before in between, with random values in bits 1 to 7 of the flags and at random times. A share of the data packets of a round is lost.
// The reader reads at a pace that changes with each round, so the buffer runs full in some.
// The data read must be the data sent, every packet number acknowledged must have been sent, and the receiver must never hold more than 1 MB.
func testReceiverRandom(t *testing.T) {
	random := testRandom(t, 22)
	receiver := newTestReceiver(t)
	data := testBytes(random, random.Intn(3<<20))

	type packet struct {
		start, end int
		last       bool
	}

	var sent []packet                       // The data packets sent. The index is the packet number.
	acknowledged := make([]bool, len(data)) // Which bytes are in a data packet that was acknowledged.
	lastAcknowledged := false               // Whether a data packet with the LAST flag was acknowledged.
	countAcks := 0                          // Count of acknowledgment packets.
	countAcknowledged := 0                  // Count of data packets acknowledged.
	numberAcknowledged := map[uint64]bool{} // The packet numbers acknowledged.
	var received []byte                     // The data read.
	var errRead error                       // The error of the last Read.

	// processAcks marks the data of the data packets that the acknowledgment packets list.
	processAcks := func() {
		for _, ack := range receiver.takeAcks() {
			countAcks++

			for _, ackRange := range ack.Ranges {
				if ackRange.Last >= uint64(len(sent)) {
					t.Fatalf("an acknowledgment packet lists the range %v, the highest packet number sent is %d", ackRange, len(sent)-1)
				}

				for number := ackRange.First; number <= ackRange.Last; number++ {
					if numberAcknowledged[number] {
						continue
					}
					numberAcknowledged[number] = true
					countAcknowledged++

					for n := sent[number].start; n < sent[number].end; n++ {
						acknowledged[n] = true
					}
					lastAcknowledged = lastAcknowledged || sent[number].last
				}
			}
		}
	}

	// read reads once with a buffer of a random size up to the limit, if the receiver has data in order or the data is complete.
	read := func(limit int) {
		if _, inOrder, _ := receiver.held(); inOrder == 0 && !receiver.Complete() || errRead != nil {
			return
		}

		var read []byte
		read, errRead = receiver.read(1 + random.Intn(limit))
		received = append(received, read...)
	}

	rounds := 0

	for ; errRead == nil; rounds++ {
		if rounds == 10000 {
			t.Fatalf("the data is not complete after %d rounds: %d data packets sent, %d acknowledged, %d of %d bytes read", rounds, len(sent), countAcknowledged, len(received), len(data))
		}

		// The data that is not acknowledged, in data packets of random sizes. The data packet that ends the data has the LAST flag; if only the flag is missing it has no data.
		var packets []packet

		for start := 0; start < len(data); {
			if acknowledged[start] {
				start++
				continue
			}

			end := start + 1
			for limit := start + 1 + random.Intn(1179); end < limit && end < len(data) && !acknowledged[end]; {
				end++
			}

			packets = append(packets, packet{start: start, end: end, last: end == len(data)})
			start = end
		}

		if !lastAcknowledged && (len(packets) == 0 || !packets[len(packets)-1].last) {
			packets = append(packets, packet{start: len(data), end: len(data), last: true})
		}

		// Data at random offsets on top, most of which the receiver has.
		for n := random.Intn(1 + len(packets)/10); n > 0 && len(data) > 0; n-- {
			start := random.Intn(len(data))
			end := min(start+random.Intn(1180), len(data))
			packets = append(packets, packet{start: start, end: end, last: end == len(data) && random.Intn(2) == 0})
		}

		// The order: each data packet changes its place with one up to distance places behind it. A distance of 1 keeps the order.
		distance := []int{1, 3, 50, len(packets)}[random.Intn(4)]
		for n := range packets {
			other := min(n+random.Intn(distance), len(packets)-1)
			packets[n], packets[other] = packets[other], packets[n]
		}

		// The share of data packets that is lost, and after how many data packets the reader reads: often, seldom, or at the end of the round.
		lossPercent := []int{0, 0, 1, 5, 20}[random.Intn(5)]
		readEvery := []int{3, 30, 300, len(packets) + 1}[random.Intn(4)]

		for _, next := range packets {
			raw := EncodeData(next.last, uint64(len(sent)), uint64(next.start), data[next.start:next.end])
			raw[0] |= uint8(random.Intn(128) << 1)
			sent = append(sent, next)

			if random.Intn(100) < lossPercent {
				continue
			}

			if err := receiver.ReceiveData(raw); err != nil {
				t.Fatalf("data packet %d with the bytes %d to %d, LAST %t: %v", len(sent)-1, next.start, next.end, next.last, err)
			}

			if total, _, segments := receiver.held(); total > 1048576 || segments > 1024 {
				t.Fatalf("the receiver holds %d bytes in %d segments", total, segments)
			}

			if random.Intn(20) == 0 {
				time.Sleep(time.Duration(random.Intn(3000)) * time.Microsecond)
			}
			if random.Intn(readEvery) == 0 {
				read(64 << 10)
			}
		}

		// The end of the round: the acknowledgment packet that is due follows, and the reader reads what is there.
		time.Sleep(25 * time.Millisecond)
		processAcks()

		for inOrder := uint64(1); inOrder > 0 && errRead == nil; _, inOrder, _ = receiver.held() {
			read(2 << 20)
		}
		read(2 << 20)
	}

	t.Logf("%d bytes, %d rounds, %d data packets sent, %d acknowledged, %d acknowledgment packets", len(data), rounds, len(sent), countAcknowledged, countAcks)

	if errRead != io.EOF {
		t.Fatalf("Read returned the error %v, expected io.EOF", errRead)
	} else if !bytes.Equal(received, data) {
		t.Fatalf("the %d bytes read are not the %d bytes of the data", len(received), len(data))
	}

	receiver.expectReadError("after the last byte", io.EOF)
}

func TestReceiverRandomBytes(t *testing.T) { synctest.Test(t, testReceiverRandomBytes) }

// testReceiverRandomBytes checks that random bytes as data packets deliver no data to the reader: they are ignored, dropped, or end the transfer with an error.
func testReceiverRandomBytes(t *testing.T) {
	random := testRandom(t, 23)
	receiver := newTestReceiver(t)
	read := receiver.startRead("random bytes", 100)
	ended := 0

	for n := 0; n < 20000; n++ {
		// Half of them have about the size of a data packet without data.
		size := random.Intn(1300)
		if random.Intn(2) == 0 {
			size = random.Intn(40)
		}

		// A new receiver follows each one that ended.
		if err := receiver.ReceiveData(testBytes(random, size)); err != nil {
			if data, errRead := read.result(); len(data) != 0 || errRead != err {
				t.Fatalf("ReceiveData returned the error %v: Read returned %d bytes and the error %v", err, len(data), errRead)
			}

			ended++
			receiver = newTestReceiver(t)
			read = receiver.startRead("random bytes", 100)
		}
	}

	read.expectWaiting("random bytes")

	if total, _, segments := receiver.held(); total != 0 || segments != 0 {
		t.Fatalf("the receiver holds %d bytes in %d segments", total, segments)
	} else if ended == 0 {
		t.Fatalf("none of the random data packets ended a transfer")
	}
}
