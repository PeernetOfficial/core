/*
File Name:  Sender_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package pdt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// testSender is a sender together with the data written to it and the data packets it sent.
type testSender struct {
	*Sender
	t          *testing.T
	packetSize int
	data       []byte     // The data written
	sent       []testData // Data packets sent and not yet taken by takeSent.
}

// testData is a data packet the sender sent.
type testData struct {
	DataPacket
	sent time.Time
}

// errTest is the error the tests end a transfer with.
var errTest = errors.New("test")

// newTestSender returns a sender that records the data packets it sends. Every one of them must decode, must not exceed the packet size and must carry the data that was written at its offset.
func newTestSender(t *testing.T, packetSize int) (sender *testSender) {
	sender = &testSender{t: t, packetSize: packetSize}

	var err error
	sender.Sender, err = NewSender(packetSize, func(raw []byte) {
		packet, err := DecodeData(raw)
		if err != nil {
			t.Errorf("data packet %x: %v", raw, err)
			return
		} else if len(raw) > packetSize {
			t.Errorf("data packet %d has %d bytes, above the packet size %d", packet.PacketNumber, len(raw), packetSize)
		}

		if end := packet.Offset + uint64(len(packet.Data)); end > uint64(len(sender.data)) || !bytes.Equal(packet.Data, sender.data[packet.Offset:end]) {
			t.Errorf("data packet %d with %d bytes at offset %d does not carry the data written there", packet.PacketNumber, len(packet.Data), packet.Offset)
		}

		sender.sent = append(sender.sent, testData{DataPacket: packet, sent: time.Now()})
	})
	if err != nil {
		t.Fatalf("NewSender with the packet size %d: %v", packetSize, err)
	}

	t.Cleanup(func() { sender.End(errTest) })

	return sender
}

// takeSent returns the data packets sent since the last call, after every timer that is due has run.
func (sender *testSender) takeSent() (sent []testData) {
	synctest.Wait()
	sent, sender.sent = sender.sent, nil
	return sent
}

// testExpected is a data packet the sender is expected to send.
type testExpected struct {
	number uint64
	offset uint64
	size   int
	last   bool
}

// expectSent fails unless the sender sent exactly the expected data packets since the last call, in this order and at this moment.
func (sender *testSender) expectSent(what string, expected ...testExpected) {
	sender.t.Helper()

	sent := sender.takeSent()
	if len(sent) != len(expected) {
		sender.t.Fatalf("%s: %d data packets were sent, expected %d", what, len(sent), len(expected))
	}

	for n, packet := range sent {
		if !packet.sent.Equal(time.Now()) {
			sender.t.Fatalf("%s: data packet %d was sent %s ago, expected now", what, packet.PacketNumber, time.Since(packet.sent))
		} else if packet.PacketNumber != expected[n].number || packet.Offset != expected[n].offset || len(packet.Data) != expected[n].size || packet.Last != expected[n].last {
			sender.t.Fatalf("%s: data packet %d with %d bytes at offset %d, LAST %t. Expected data packet %d with %d bytes at offset %d, LAST %t.", what,
				packet.PacketNumber, len(packet.Data), packet.Offset, packet.Last, expected[n].number, expected[n].size, expected[n].offset, expected[n].last)
		}
	}
}

// expectFull fails unless the sender sent exactly the data packets with the packet numbers from first to last since the last call, at this moment:
// full ones without the LAST flag, the first with the data at the offset and each one after it with the data that follows.
func (sender *testSender) expectFull(what string, first, last, offset uint64) {
	sender.t.Helper()

	var expected []testExpected
	for number := first; number <= last; number++ {
		expected = append(expected, testExpected{number: number, offset: offset + (number-first)*uint64(sender.packetSize-17), size: sender.packetSize - 17})
	}

	sender.expectSent(what, expected...)
}

// ack hands an acknowledgment packet to the sender, which must not end the transfer with an error.
func (sender *testSender) ack(delay time.Duration, ranges ...Range) {
	sender.t.Helper()

	raw, err := EncodeAck(delay, ranges)
	if err != nil {
		sender.t.Fatalf("acknowledgment packet with the ranges %v: %v", ranges, err)
	} else if err = sender.ReceiveAck(raw); err != nil {
		sender.t.Fatalf("acknowledgment packet with the ranges %v: ReceiveAck returned the error %v", ranges, err)
	}
}

// expectStats fails unless the statistics of the sender are the expected ones.
func (sender *testSender) expectStats(what string, expected SenderStats) {
	sender.t.Helper()

	if stats := sender.Stats(); stats != expected {
		sender.t.Fatalf("%s: statistics %+v, expected %+v", what, stats, expected)
	}
}

// testCall is a Write or a Close that was started.
type testCall struct {
	sender *testSender
	what   string
	done   chan struct{}
	n      int
	err    error
}

// startWrite starts a Write with the data.
func (sender *testSender) startWrite(what string, data []byte) (call *testCall) {
	call = &testCall{sender: sender, what: what, done: make(chan struct{})}
	sender.data = append(sender.data, data...)

	go func() {
		call.n, call.err = sender.Write(data)
		close(call.done)
	}()

	return call
}

// write writes the data. Write must take all of it without waiting.
func (sender *testSender) write(what string, data []byte) {
	sender.t.Helper()

	if n, err := sender.startWrite(what, data).result(); n != len(data) || err != nil {
		sender.t.Fatalf("%s: Write returned %d and the error %v, expected %d", what, n, err, len(data))
	}
}

// startClose starts a Close.
func (sender *testSender) startClose(what string) (call *testCall) {
	call = &testCall{sender: sender, what: what, done: make(chan struct{})}

	go func() {
		call.err = sender.Close()
		close(call.done)
	}()

	return call
}

// expectWaiting fails if the call has returned.
func (call *testCall) expectWaiting(what string) {
	call.sender.t.Helper()
	synctest.Wait()

	select {
	case <-call.done:
		call.sender.t.Fatalf("%s: %s returned %d and the error %v, expected it to wait", what, call.what, call.n, call.err)
	default:
	}
}

// result returns what the call returned. It fails if the call still waits.
func (call *testCall) result() (n int, err error) {
	call.sender.t.Helper()
	synctest.Wait()

	select {
	case <-call.done:
	default:
		call.sender.End(errTest)
		<-call.done
		call.sender.t.Fatalf("%s still waits", call.what)
	}

	return call.n, call.err
}

// expectClosed fails unless the Close has returned without an error.
func (call *testCall) expectClosed(what string) {
	call.sender.t.Helper()

	if _, err := call.result(); err != nil {
		call.sender.t.Fatalf("%s: Close returned the error %v", what, err)
	}
}

// TestSenderPacketSize checks the packet sizes a sender takes: one byte of data at least, and at most the maximum datagram size of 1232 bytes.
func TestSenderPacketSize(t *testing.T) {
	for _, test := range []struct {
		packetSize int
		valid      bool
	}{{-1, false}, {0, false}, {17, false}, {18, true}, {1095, true}, {1196, true}, {1232, true}, {1233, false}} {
		if sender, err := NewSender(test.packetSize, func(raw []byte) {}); (err == nil) != test.valid || (sender != nil) != test.valid {
			t.Fatalf("NewSender with the packet size %d returned the error %v, expected valid %t", test.packetSize, err, test.valid)
		}
	}
}

func TestSenderPackets(t *testing.T) { synctest.Test(t, testSenderPackets) }

// testSenderPackets checks how the sender cuts the data into data packets and when it sends them: a data packet when data for a full one was written, what is left when the data is closed, with the LAST flag.
// It sends 10 data packets at the start, the initial window. The acknowledgment of them doubles the congestion window, and the pacing spreads the data packets that follow the first 10 over time.
func testSenderPackets(t *testing.T) {
	random := testRandom(t, 40)

	for _, packetSize := range []int{1196, 1095, 19 + random.Intn(1214)} {
		sender := newTestSender(t, packetSize)
		full := uint64(packetSize - 17)
		rest := 1 + random.Intn(int(full)-1)
		what := fmt.Sprintf("packet size %d", packetSize)

		// Data of 25 full data packets and a rest, written in two parts. The first part ends within a data packet.
		data := testBytes(random, 25*int(full)+rest)
		part := 1 + random.Intn(int(full)-1)
		sender.write(what, data[:part])
		sender.expectSent(what + ": less than a full data packet written")

		sender.write(what, data[part:])
		sender.expectFull(what+": at the start", 0, 9, 0)
		sender.expectStats(what+": at the start", SenderStats{PacketsSent: 10, CongestionWindow: 12320})

		// The congestion window grows by the 12,320 bytes acknowledged. The pacing rate is 5/4 of 24,640 bytes per 20 ms, which is a data packet per 0.8 ms; 10 may be sent at once.
		time.Sleep(20 * time.Millisecond)
		sender.ack(0, Range{0, 9})
		sender.expectFull(what+": first acknowledgment packet", 10, 19, 10*full)
		sender.expectStats(what+": first acknowledgment packet", SenderStats{PacketsSent: 20, BytesAcknowledged: 10 * full, SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 24640})

		for number := uint64(20); number < 25; number++ {
			time.Sleep(800*time.Microsecond - time.Nanosecond)
			sender.expectSent(fmt.Sprintf("%s: before the pacing allows data packet %d", what, number))

			time.Sleep(time.Nanosecond)
			sender.expectFull(what+": pacing", number, number, number*full)
		}

		// The rest is not sent before the data is closed.
		time.Sleep(5 * time.Millisecond)
		sender.expectSent(what + ": rest of the data, not closed")

		closing := sender.startClose(what)
		sender.expectSent(what+": closed", testExpected{number: 25, offset: 25 * full, size: rest, last: true})
		closing.expectWaiting(what + ": data not acknowledged")

		// Nothing waited for the congestion window when this acknowledgment packet arrived, so it does not grow.
		time.Sleep(20 * time.Millisecond)
		sender.ack(0, Range{10, 25})
		closing.expectClosed(what)
		sender.expectSent(what + ": after the end")
		sender.expectStats(what+": at the end", SenderStats{PacketsSent: 26, BytesAcknowledged: uint64(len(data)), SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 24640})

		time.Sleep(time.Minute)
		sender.expectSent(what + ": a minute after the end")
	}
}

func TestSenderWrite(t *testing.T) { synctest.Test(t, testSenderWrite) }

// testSenderWrite checks that Write waits while the sender holds 1 MB of data that is not acknowledged, and continues when data is acknowledged.
func testSenderWrite(t *testing.T) {
	random := testRandom(t, 41)
	sender := newTestSender(t, 1196)
	held := func() uint64 { return sender.writeOffset - sender.base }

	// 1 MB, one data packet and 500 bytes.
	data := testBytes(random, 1048576+1179+500)

	writing := sender.startWrite("Write", data)
	writing.expectWaiting("1 MB written")
	sender.expectFull("1 MB written", 0, 9, 0)

	if held() != 1048576 || sender.writeOffset != 1048576 {
		t.Fatalf("the sender holds %d bytes of %d written, expected 1048576 of 1048576", held(), sender.writeOffset)
	}

	// The data of the second data packet is acknowledged. It is not the lowest data held, so nothing is released.
	time.Sleep(10 * time.Millisecond)
	sender.ack(0, Range{1, 1})
	writing.expectWaiting("second data packet acknowledged")

	if held() != 1048576 || sender.writeOffset != 1048576 {
		t.Fatalf("second data packet acknowledged: the sender holds %d bytes of %d written, expected 1048576 of 1048576", held(), sender.writeOffset)
	}

	// The first one releases the data of both: Write takes the 1679 bytes left.
	sender.ack(0, Range{0, 1})

	if n, err := writing.result(); n != len(data) || err != nil {
		t.Fatalf("Write returned %d and the error %v, expected %d", n, err, len(data))
	} else if held() != 1048576-2*1179+1179+500 || sender.writeOffset != uint64(len(data)) {
		t.Fatalf("two data packets acknowledged: the sender holds %d bytes of %d written, expected %d of %d", held(), sender.writeOffset, 1048576-2*1179+1179+500, len(data))
	}

	// A Write that waits returns when the transfer ends, with the count of bytes it took.
	more := testBytes(random, 5000)
	writing = sender.startWrite("second Write", more)
	writing.expectWaiting("1 MB held")

	sender.End(errTest)

	if n, err := writing.result(); n != 2*1179-1179-500 || err != errTest {
		t.Fatalf("Write returned %d and the error %v when the transfer ended, expected %d and the error %v", n, err, 2*1179-1179-500, errTest)
	}
}

func TestSenderClose(t *testing.T) { synctest.Test(t, testSenderClose) }

// testSenderClose checks the end of the data: the data packet that carries the last byte has the LAST flag if the data is closed when it is sent.
// Otherwise a data packet without data carries the flag. Close returns when all data and a data packet with the LAST flag are acknowledged.
func testSenderClose(t *testing.T) {
	random := testRandom(t, 42)

	// No data: one data packet without data.
	sender := newTestSender(t, 1196)
	closing := sender.startClose("no data")
	sender.expectSent("no data", testExpected{number: 0, last: true})
	closing.expectWaiting("no data, not acknowledged")

	sender.ack(0, Range{0, 0})
	closing.expectClosed("no data")
	sender.expectStats("no data", SenderStats{PacketsSent: 1, CongestionWindow: 12320})

	// After the end, Write returns an error, Close returns at once and an acknowledgment packet has no effect.
	if n, err := sender.Write([]byte{1}); n != 0 || err != io.ErrClosedPipe {
		t.Fatalf("Write after Close returned %d and the error %v, expected 0 and the error %v", n, err, io.ErrClosedPipe)
	}
	sender.startClose("second Close").expectClosed("second Close")
	sender.ack(0, Range{0, 0})
	sender.ack(0, Range{5, 5})
	sender.End(errTest)
	sender.startClose("Close after End").expectClosed("Close after End that follows the end")
	sender.expectSent("no data, after the end")

	// Data of 2 full data packets that are sent before the data is closed: a data packet without data follows. The data is acknowledged before the LAST flag, and the other way round.
	for _, lastFirst := range []bool{false, true} {
		sender = newTestSender(t, 1196)
		sender.write("2 data packets", testBytes(random, 2*1179))
		sender.expectFull("2 data packets", 0, 1, 0)

		closing = sender.startClose("2 data packets")
		sender.expectSent("2 data packets, closed", testExpected{number: 2, offset: 2 * 1179, last: true})

		// Write returns an error once the data is closed.
		if n, err := sender.Write([]byte{1}); n != 0 || err != io.ErrClosedPipe {
			t.Fatalf("Write after Close returned %d and the error %v, expected 0 and the error %v", n, err, io.ErrClosedPipe)
		}

		time.Sleep(20 * time.Millisecond)

		if lastFirst {
			sender.ack(0, Range{2, 2})
			closing.expectWaiting("LAST acknowledged, data not")
		} else {
			sender.ack(0, Range{0, 1})
			closing.expectWaiting("data acknowledged, LAST not")
		}

		sender.ack(0, Range{0, 2})
		closing.expectClosed("2 data packets")
		sender.expectSent("2 data packets, after the end")
		sender.expectStats("2 data packets", SenderStats{PacketsSent: 3, BytesAcknowledged: 2 * 1179, SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 12320})
	}

	// Data of 15 full data packets that is closed while 5 of them wait for the congestion window: the last of them has the LAST flag.
	sender = newTestSender(t, 1196)
	sender.write("15 data packets", testBytes(random, 15*1179))
	sender.expectFull("15 data packets", 0, 9, 0)

	closing = sender.startClose("15 data packets")
	sender.expectSent("15 data packets, closed")

	time.Sleep(20 * time.Millisecond)
	sender.ack(0, Range{0, 9})
	sender.expectSent("15 data packets, 10 acknowledged", testExpected{number: 10, offset: 10 * 1179, size: 1179}, testExpected{number: 11, offset: 11 * 1179, size: 1179},
		testExpected{number: 12, offset: 12 * 1179, size: 1179}, testExpected{number: 13, offset: 13 * 1179, size: 1179}, testExpected{number: 14, offset: 14 * 1179, size: 1179, last: true})
	closing.expectWaiting("15 data packets, 10 acknowledged")

	sender.ack(0, Range{10, 14})
	closing.expectClosed("15 data packets")
	sender.expectSent("15 data packets, after the end")
}

func TestSenderEnd(t *testing.T) { synctest.Test(t, testSenderEnd) }

// testSenderEnd checks that End ends the transfer: Write and Close return its error, a Close that waits returns, and nothing is sent after it.
func testSenderEnd(t *testing.T) {
	random := testRandom(t, 43)
	sender := newTestSender(t, 1196)
	sender.write("data", testBytes(random, 30*1179))
	sender.expectFull("at the start", 0, 9, 0)

	// 10 more follow the acknowledgment packet, and the pacing holds the next one back.
	time.Sleep(20 * time.Millisecond)
	sender.ack(0, Range{0, 9})
	sender.expectFull("acknowledged", 10, 19, 10*1179)

	closing := sender.startClose("Close")
	closing.expectWaiting("data not acknowledged")

	sender.End(errTest)
	if _, err := closing.result(); err != errTest {
		t.Fatalf("Close returned the error %v when the transfer ended, expected %v", err, errTest)
	}

	// The first error stays.
	sender.End(errors.New("second"))

	if n, err := sender.Write([]byte{1}); n != 0 || err != errTest {
		t.Fatalf("Write after End returned %d and the error %v, expected 0 and the error %v", n, err, errTest)
	} else if err = sender.Close(); err != errTest {
		t.Fatalf("Close after End returned the error %v, expected %v", err, errTest)
	}

	// Neither an acknowledgment packet nor a timer sends a data packet. The timers are stopped, and one that runs out all the same does nothing.
	sender.ack(0, Range{10, 19})

	if sender.lossTimer.Stop() || sender.pacingTimer.Stop() {
		t.Fatalf("a timer is set after End")
	}

	time.Sleep(time.Minute)
	sender.lossTimeout()
	sender.pacingTimeout()
	sender.expectSent("after End")
	sender.expectStats("after End", SenderStats{PacketsSent: 20, BytesAcknowledged: 10 * 1179, SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 24640})

	// Without Close, and with all data sent.
	sender = newTestSender(t, 1196)
	sender.write("5 data packets", testBytes(random, 5*1179))
	sender.expectFull("5 data packets", 0, 4, 0)
	sender.End(errTest)

	if n, err := sender.Write([]byte{1}); n != 0 || err != errTest {
		t.Fatalf("Write after End returned %d and the error %v, expected 0 and the error %v", n, err, errTest)
	}

	time.Sleep(time.Minute)
	sender.lossTimeout()
	sender.pacingTimeout()
	sender.expectSent("after End, all data sent")
}

func TestSenderAckNotSent(t *testing.T) { synctest.Test(t, testSenderAckNotSent) }

// testSenderAckNotSent checks that an acknowledgment packet which lists a packet number that was not sent ends the transfer with an error, and that it acknowledges nothing.
func testSenderAckNotSent(t *testing.T) {
	random := testRandom(t, 44)

	for _, test := range []struct {
		what         string
		ranges       []Range
		valid        bool
		acknowledged uint64
	}{
		{"all data packets sent", []Range{{0, 4}}, true, 5 * 1179},
		{"the last data packet sent", []Range{{4, 4}}, true, 1179},
		{"the packet number after the last one sent", []Range{{5, 5}}, false, 0},
		{"all data packets sent and the packet number after them", []Range{{0, 5}}, false, 0},
		{"a packet number sent and one not sent", []Range{{7, 7}, {2, 2}}, false, 0},
		{"a packet number far above", []Range{{1 << 63, 1 << 63}}, false, 0},
	} {
		sender := newTestSender(t, 1196)
		sender.write(test.what, testBytes(random, 5*1179))
		sender.expectFull(test.what, 0, 4, 0)

		raw, _ := EncodeAck(0, test.ranges)
		err := sender.ReceiveAck(raw)

		if test.valid {
			if err != nil || sender.Stats().BytesAcknowledged != test.acknowledged {
				t.Fatalf("%s: ReceiveAck returned the error %v and %d bytes are acknowledged, expected %d", test.what, err, sender.Stats().BytesAcknowledged, test.acknowledged)
			}
			continue
		}

		if err != errAckNotSent {
			t.Fatalf("%s: ReceiveAck returned the error %v, expected %v", test.what, err, errAckNotSent)
		} else if n, err := sender.Write([]byte{1}); n != 0 || err != errAckNotSent {
			t.Fatalf("%s: Write returned %d and the error %v, expected 0 and %v", test.what, n, err, errAckNotSent)
		} else if err = sender.Close(); err != errAckNotSent {
			t.Fatalf("%s: Close returned the error %v, expected %v", test.what, err, errAckNotSent)
		}

		time.Sleep(time.Minute)
		sender.expectSent(test.what + ": after the end")
		sender.expectStats(test.what, SenderStats{PacketsSent: 5, CongestionWindow: 12320})
	}

	// A sender that has sent nothing.
	sender := newTestSender(t, 1196)
	raw, _ := EncodeAck(0, []Range{{0, 0}})

	if err := sender.ReceiveAck(raw); err != errAckNotSent {
		t.Fatalf("nothing sent: ReceiveAck returned the error %v, expected %v", err, errAckNotSent)
	}
}

// testSenderLossStart returns a sender 45 ms after it sent the first 10 data packets of 30. Data packet 3 was acknowledged after 40 ms: data packet 0 is lost, sent 3 packets before it.
// Its data was sent again at once as data packet 10, beyond the congestion window of now 6160 bytes. Data packets 1 and 2 are lost since 45 ms after they were sent, 9/8 of the round-trip time.
// Their data waits for the congestion window: 7 data packets are in flight.
func testSenderLossStart(t *testing.T, stream int64) (sender *testSender) {
	random := testRandom(t, stream)
	sender = newTestSender(t, 1196)
	sender.write("data", testBytes(random, 30*1179))
	sender.expectFull("at the start", 0, 9, 0)

	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{3, 3})
	sender.expectSent("data packet 3 acknowledged", testExpected{number: 10, offset: 0, size: 1179})
	sender.expectStats("data packet 3 acknowledged", SenderStats{PacketsSent: 11, PacketsLost: 1, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})

	time.Sleep(5*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the time threshold")
	sender.expectStats("before the time threshold", SenderStats{PacketsSent: 11, PacketsLost: 1, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})

	time.Sleep(time.Nanosecond)
	sender.expectSent("at the time threshold")
	sender.expectStats("at the time threshold", SenderStats{PacketsSent: 11, PacketsLost: 3, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})

	return sender
}

func TestSenderLoss(t *testing.T) { synctest.Test(t, testSenderLoss) }

// testSenderLoss checks the two ways a data packet is declared lost, and what follows. A data packet is lost when one sent 3 packets after it is acknowledged,
// or when a later one is acknowledged and it was sent longer ago than 9/8 of the round-trip time. Its data is sent again first, in a data packet with a new packet number.
// The first loss starts a recovery period: the congestion window is halved, one data packet is sent beyond it, and it does not grow for data packets sent before the period.
func testSenderLoss(t *testing.T) {
	sender := testSenderLossStart(t, 45)

	// Data packets 4 to 9 are acknowledged: 1 data packet is in flight, the congestion window takes 4 more. The data of the two lost ones is sent first.
	// They were sent before the recovery period, so the congestion window does not grow.
	time.Sleep(5 * time.Millisecond)
	sender.ack(0, Range{3, 9})
	sender.expectSent("data packets 4 to 9 acknowledged", testExpected{number: 11, offset: 1179, size: 1179}, testExpected{number: 12, offset: 2 * 1179, size: 1179},
		testExpected{number: 13, offset: 10 * 1179, size: 1179}, testExpected{number: 14, offset: 11 * 1179, size: 1179})
	sender.expectStats("data packets 4 to 9 acknowledged", SenderStats{PacketsSent: 15, PacketsLost: 3, BytesAcknowledged: 7 * 1179, SmoothedRTT: 41250 * time.Microsecond, CongestionWindow: 6160})

	// Data packet 10 was sent when the recovery period started and does not grow the congestion window. The 4 sent after it do, in congestion avoidance:
	// each by 1232 × 1232 bytes divided by the congestion window, which is 246, 236, 228 and 220 bytes.
	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{10, 14})

	if stats := sender.Stats(); stats.CongestionWindow != 6160+246+236+228+220 || stats.PacketsLost != 3 || stats.BytesAcknowledged != 12*1179 {
		t.Fatalf("data packets 10 to 14 acknowledged: statistics %+v, expected a congestion window of %d, 3 data packets lost and %d bytes acknowledged", stats, 6160+246+236+228+220, 12*1179)
	}
}

func TestSenderLossOrder(t *testing.T) { synctest.Test(t, testSenderLossOrder) }

// testSenderLossOrder checks that the data to be sent again is sent in the order of its offset, whatever the order in which it was declared lost.
func testSenderLossOrder(t *testing.T) {
	sender := testSenderLossStart(t, 55)

	// Data packets 4 to 6 are acknowledged: 4 data packets are in flight and the congestion window takes one more, with the data of data packet 1.
	time.Sleep(5 * time.Millisecond)
	sender.ack(0, Range{3, 6})
	sender.expectSent("data packets 4 to 6 acknowledged", testExpected{number: 11, offset: 1179, size: 1179})
	sender.expectStats("data packets 4 to 6 acknowledged", SenderStats{PacketsSent: 12, PacketsLost: 3, BytesAcknowledged: 4 * 1179, SmoothedRTT: 41250 * time.Microsecond, CongestionWindow: 6160})

	// Data packet 11 is acknowledged 50 ms later. The data packets 7 to 10 are lost; 10 carried the data at offset 0. The data of data packet 2 still waits.
	time.Sleep(50 * time.Millisecond)
	sender.ack(0, Range{11, 11})
	sender.expectSent("data packet 11 acknowledged", testExpected{number: 12, offset: 0, size: 1179}, testExpected{number: 13, offset: 2 * 1179, size: 1179},
		testExpected{number: 14, offset: 7 * 1179, size: 1179}, testExpected{number: 15, offset: 8 * 1179, size: 1179}, testExpected{number: 16, offset: 9 * 1179, size: 1179})
	sender.expectStats("data packet 11 acknowledged", SenderStats{PacketsSent: 17, PacketsLost: 7, BytesAcknowledged: 5 * 1179, SmoothedRTT: 42343750, CongestionWindow: 6160 + 246})

	if sender.base != 0 {
		t.Fatalf("the lowest byte that is not acknowledged has the offset %d, expected 0", sender.base)
	}
}

func TestSenderLossProbe(t *testing.T) { synctest.Test(t, testSenderLossProbe) }

// testSenderLossProbe checks that the probe timeout follows a loss by time threshold, and that the probes carry the data to be sent again before data that was never sent.
func testSenderLossProbe(t *testing.T) {
	sender := testSenderLossStart(t, 56)

	// The probe timeout is 40 ms + 4 × 20 ms + 25 ms = 145 ms after data packet 10, which was sent 5 ms ago.
	time.Sleep(140*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the probe timeout")

	time.Sleep(time.Nanosecond)
	sender.expectSent("probe timeout", testExpected{number: 11, offset: 1179, size: 1179}, testExpected{number: 12, offset: 2 * 1179, size: 1179})

	time.Sleep(290*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the second probe timeout")

	time.Sleep(time.Nanosecond)
	sender.expectFull("second probe timeout", 13, 14, 10*1179)
	sender.expectStats("second probe timeout", SenderStats{PacketsSent: 15, PacketsLost: 3, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})
}

func TestSenderLossTimer(t *testing.T) { synctest.Test(t, testSenderLossTimer) }

// testSenderLossTimer checks that data of data packets that are lost by time threshold is sent again when the time is reached, and that the probe timeout follows.
// The probe is a data packet without data if the sender has none to send, and it does not let later data packets pass the congestion window.
func testSenderLossTimer(t *testing.T) {
	random := testRandom(t, 57)
	sender := newTestSender(t, 1196)
	sender.write("3 data packets", testBytes(random, 3*1179))
	sender.expectFull("3 data packets", 0, 2, 0)

	// The third is acknowledged after 40 ms. The first two were sent less than 3 packets before it and reach the time threshold after 45 ms.
	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{2, 2})
	sender.expectSent("third data packet acknowledged")
	sender.expectStats("third data packet acknowledged", SenderStats{PacketsSent: 3, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 12320})

	time.Sleep(5*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the time threshold")

	time.Sleep(time.Nanosecond)
	sender.expectFull("at the time threshold", 3, 4, 0)
	sender.expectStats("at the time threshold", SenderStats{PacketsSent: 5, PacketsLost: 2, BytesAcknowledged: 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})

	// The probe timeout of 145 ms. All data was sent.
	time.Sleep(145*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the probe timeout")

	time.Sleep(time.Nanosecond)
	sender.expectSent("probe timeout", testExpected{number: 5, offset: 3 * 1179})

	// Two data packets and the probe are in flight: the congestion window of 6160 bytes takes two more.
	sender.write("20 data packets", testBytes(random, 20*1179))
	sender.expectFull("20 data packets", 6, 7, 3*1179)
}

func TestSenderLastLost(t *testing.T) { synctest.Test(t, testSenderLastLost) }

// testSenderLastLost checks that a data packet without data that carried the LAST flag is sent again when it is declared lost.
func testSenderLastLost(t *testing.T) {
	random := testRandom(t, 58)
	sender := newTestSender(t, 1196)
	sender.write("5 data packets", testBytes(random, 5*1179))
	sender.expectFull("5 data packets", 0, 4, 0)

	closing := sender.startClose("Close")
	sender.expectSent("closed", testExpected{number: 5, offset: 5 * 1179, last: true})

	// Data packet 1 is lost and its data sent again as data packet 6.
	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{2, 4}, Range{0, 0})
	sender.expectSent("data packet 1 lost", testExpected{number: 6, offset: 1179, size: 1179})
	sender.expectStats("data packet 1 lost", SenderStats{PacketsSent: 7, PacketsLost: 1, BytesAcknowledged: 4 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})

	// Data packet 6 is acknowledged, 80 ms after data packet 5 was sent: that one is lost. All data is acknowledged, the LAST flag is not.
	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{6, 6})
	sender.expectSent("data packet 5 lost", testExpected{number: 7, offset: 5 * 1179, last: true})
	sender.expectStats("data packet 5 lost", SenderStats{PacketsSent: 8, PacketsLost: 2, BytesAcknowledged: 5 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})
	closing.expectWaiting("LAST not acknowledged")

	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{7, 7})
	closing.expectClosed("LAST acknowledged")
}

func TestSenderProbeTimeout(t *testing.T) { synctest.Test(t, testSenderProbeTimeout) }

// testSenderProbeTimeout checks the probe timeout. Without an acknowledgment for the probe timeout after the last data packet, the sender sends two data packets beyond the congestion window, or one without data if it has none to send.
// The probe timeout is the smoothed round-trip time plus 4 times its variation plus 25 ms: 1024 ms before the first sample. It doubles with each one until an acknowledgment arrives.
func testSenderProbeTimeout(t *testing.T) {
	random := testRandom(t, 46)
	sender := newTestSender(t, 1196)
	sender.write("data", testBytes(random, 30*1179+100))
	sender.expectFull("at the start", 0, 9, 0)

	// A timer that runs out early does nothing.
	time.Sleep(500 * time.Millisecond)
	sender.lossTimeout()
	sender.expectSent("timer that runs out early")

	// Probes after 1024 ms, 2048 ms after that and 4096 ms after that.
	number := uint64(10)
	for _, timeout := range []time.Duration{524 * time.Millisecond, 2048 * time.Millisecond, 4096 * time.Millisecond} {
		time.Sleep(timeout - time.Nanosecond)
		sender.expectSent(fmt.Sprintf("before probe timeout %d", number/2-4))

		time.Sleep(time.Nanosecond)
		sender.expectFull(fmt.Sprintf("probe timeout %d", number/2-4), number, number+1, number*1179)
		number += 2
	}

	sender.expectStats("3 probe timeouts", SenderStats{PacketsSent: 16, CongestionWindow: 12320})

	// All 16 data packets are acknowledged 65 ms after the last one: the congestion window is 32,032 bytes, and a data packet is paced per 2 ms.
	time.Sleep(65 * time.Millisecond)
	sender.ack(0, Range{0, 15})
	sender.expectFull("acknowledged", 16, 25, 16*1179)
	sender.expectStats("acknowledged", SenderStats{PacketsSent: 26, BytesAcknowledged: 16 * 1179, SmoothedRTT: 65 * time.Millisecond, CongestionWindow: 32032})

	for number = 26; number < 30; number++ {
		time.Sleep(2*time.Millisecond - time.Nanosecond)
		sender.expectSent(fmt.Sprintf("before the pacing allows data packet %d", number))

		time.Sleep(time.Nanosecond)
		sender.expectFull("pacing", number, number, number*1179)
	}

	// The probe timeout is now 65 ms + 4 × 32.5 ms + 25 ms = 220 ms, without the doubling. 100 bytes are not sent, less than a data packet of data that is not closed:
	// the probe is a data packet without data and without the LAST flag.
	time.Sleep(220*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the probe timeout of 220 ms")

	time.Sleep(time.Nanosecond)
	sender.expectSent("probe timeout of 220 ms", testExpected{number: 30, offset: 30 * 1179})

	// An acknowledgment packet that acknowledges nothing new does not end the doubling.
	sender.ack(0, Range{0, 15})

	time.Sleep(440*time.Millisecond - time.Nanosecond)
	sender.expectSent("before the probe timeout of 440 ms")

	time.Sleep(time.Nanosecond)
	sender.expectSent("probe timeout of 440 ms", testExpected{number: 31, offset: 30 * 1179})

	// The data is closed and the rest sent. It is acknowledged 65 ms later with all data before it. The first probe is lost, which halves the congestion window.
	// The second one is neither acknowledged nor lost: the transfer ends without it.
	closing := sender.startClose("Close")
	sender.expectSent("closed", testExpected{number: 32, offset: 30 * 1179, size: 100, last: true})
	closing.expectWaiting("not acknowledged")

	time.Sleep(65 * time.Millisecond)
	sender.ack(0, Range{32, 32}, Range{16, 29})
	closing.expectClosed("acknowledged")
	sender.expectStats("at the end", SenderStats{PacketsSent: 33, PacketsLost: 1, BytesAcknowledged: 30*1179 + 100, SmoothedRTT: 65 * time.Millisecond, CongestionWindow: 16016})

	time.Sleep(time.Minute)
	sender.expectSent("after the end")
}

func TestSenderProbeLast(t *testing.T) { synctest.Test(t, testSenderProbeLast) }

// testSenderProbeLast checks that a probe without data has the LAST flag once the data is closed, and that its acknowledgment ends the transfer like the one of any data packet with the flag.
func testSenderProbeLast(t *testing.T) {
	random := testRandom(t, 59)
	sender := newTestSender(t, 1196)
	sender.write("2 data packets", testBytes(random, 2*1179))
	sender.expectFull("2 data packets", 0, 1, 0)

	time.Sleep(1024 * time.Millisecond)
	sender.expectSent("probe timeout, not closed", testExpected{number: 2, offset: 2 * 1179})

	closing := sender.startClose("Close")
	sender.expectSent("closed", testExpected{number: 3, offset: 2 * 1179, last: true})

	time.Sleep(2048 * time.Millisecond)
	sender.expectSent("probe timeout, closed", testExpected{number: 4, offset: 2 * 1179, last: true})
	closing.expectWaiting("not acknowledged")

	// The probe and the data are acknowledged. The data packets 2 and 3 are lost.
	time.Sleep(40 * time.Millisecond)
	sender.ack(0, Range{4, 4}, Range{0, 1})
	closing.expectClosed("probe acknowledged")
	sender.expectSent("after the end")
	sender.expectStats("at the end", SenderStats{PacketsSent: 5, PacketsLost: 2, BytesAcknowledged: 2 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 6160})
}

func TestSenderProbeWindow(t *testing.T) { synctest.Test(t, testSenderProbeWindow) }

// testSenderProbeWindow checks that a probe timeout lets its probes pass the congestion window and no data packet after them.
func testSenderProbeWindow(t *testing.T) {
	random := testRandom(t, 60)
	sender := newTestSender(t, 1196)
	sender.write("11 data packets", testBytes(random, 11*1179))
	sender.expectFull("11 data packets", 0, 9, 0)

	// The congestion window is full, and the probe timeout has one data packet to send.
	time.Sleep(1024 * time.Millisecond)
	sender.expectFull("probe timeout", 10, 10, 10*1179)

	sender.write("5 data packets", testBytes(random, 5*1179))
	sender.expectSent("data written after the probe timeout")

	time.Sleep(2048 * time.Millisecond)
	sender.expectFull("second probe timeout", 11, 12, 11*1179)
	sender.expectStats("second probe timeout", SenderStats{PacketsSent: 13, CongestionWindow: 12320})
}

func TestSenderPersistentCongestion(t *testing.T) { synctest.Test(t, testSenderPersistentCongestion) }

// testSenderPersistentCongestion checks that the congestion window falls to the minimum of 2464 bytes when all data packets sent over more than 3 probe timeouts are lost.
func testSenderPersistentCongestion(t *testing.T) {
	random := testRandom(t, 47)

	for _, persistent := range []bool{true, false} {
		sender := newTestSender(t, 1196)
		sender.write("data", testBytes(random, 100*1179))
		sender.expectFull("at the start", 0, 9, 0)

		// The first 10 are acknowledged after 40 ms. 20 data packets follow: 10 at once, and one per 1.6 ms.
		time.Sleep(40 * time.Millisecond)
		sender.ack(0, Range{0, 9})
		sender.expectFull("acknowledged", 10, 19, 10*1179)

		for number := uint64(20); number < 30; number++ {
			time.Sleep(1600 * time.Microsecond)
			sender.expectFull("pacing", number, number, number*1179)
		}

		// None of them is acknowledged. The probe timeout is 40 ms + 4 × 20 ms + 25 ms = 145 ms: two probes each after 145 ms, 290 ms after that and 580 ms after that.
		number := uint64(30)
		for _, timeout := range []time.Duration{145 * time.Millisecond, 290 * time.Millisecond, 580 * time.Millisecond} {
			time.Sleep(timeout)
			sender.expectFull(fmt.Sprintf("probe timeout of %s", timeout), number, number+1, number*1179)
			number += 2
		}

		sender.expectStats("3 probe timeouts", SenderStats{PacketsSent: 36, BytesAcknowledged: 10 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 24640})
		time.Sleep(40 * time.Millisecond)

		// The probe timeout is now 40 ms + 4 × 15 ms + 25 ms = 125 ms, and 3 of them are 375 ms.
		if persistent {
			// The last probe is acknowledged. The data packets 10 to 33 are lost. 20 to 33 were sent after the first round-trip time sample, over 449.4 ms.
			// The congestion window is halved for the loss, set to 2464 bytes for the persistent congestion, and grows by the data packet acknowledged, in slow start.
			// Data packet 34 is in flight. Two data packets are sent: one beyond the congestion window for the loss, and one that it takes.
			sender.ack(0, Range{35, 35})
			sender.expectFull("last probe acknowledged", 36, 37, 10*1179)
			sender.expectStats("last probe acknowledged", SenderStats{PacketsSent: 38, PacketsLost: 24, BytesAcknowledged: 11 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 2464 + 1232})
		} else {
			// The last probe and one of the first two are acknowledged. The data packets 10 to 29 and 31 to 33 are lost. 20 to 29 were sent over 14.4 ms, and 31 to 33 over 290 ms:
			// no persistent congestion. The congestion window is halved to 12,320 bytes. Data packet 34 is in flight: one data packet is sent beyond the congestion window and 8 that it takes.
			sender.ack(0, Range{35, 35}, Range{30, 30})
			sender.expectFull("last probe and one of the first acknowledged", 36, 44, 10*1179)
			sender.expectStats("last probe and one of the first acknowledged", SenderStats{PacketsSent: 45, PacketsLost: 23, BytesAcknowledged: 12 * 1179, SmoothedRTT: 40 * time.Millisecond, CongestionWindow: 12320})
		}
	}
}

func TestSenderLimited(t *testing.T) { synctest.Test(t, testSenderLimited) }

// testSenderLimited checks that the congestion window does not grow when no data waited for it: the sender is limited by the data it has.
func testSenderLimited(t *testing.T) {
	random := testRandom(t, 48)
	sender := newTestSender(t, 1196)
	sender.write("5 data packets", testBytes(random, 5*1179))
	sender.expectFull("5 data packets", 0, 4, 0)

	time.Sleep(20 * time.Millisecond)
	sender.ack(0, Range{0, 4})
	sender.expectStats("5 data packets acknowledged", SenderStats{PacketsSent: 5, BytesAcknowledged: 5 * 1179, SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 12320})

	// No data packet is in flight: there is no probe timeout.
	time.Sleep(time.Minute)
	sender.expectSent("all data acknowledged, not closed")

	// 11 data packets: one waits for the congestion window, which grows by the 10 acknowledged.
	sender.write("11 data packets", testBytes(random, 11*1179))
	sender.expectFull("11 data packets", 5, 14, 5*1179)

	time.Sleep(20 * time.Millisecond)
	sender.ack(0, Range{5, 14})
	sender.expectFull("10 data packets acknowledged", 15, 15, 15*1179)
	sender.expectStats("10 data packets acknowledged", SenderStats{PacketsSent: 16, BytesAcknowledged: 15 * 1179, SmoothedRTT: 20 * time.Millisecond, CongestionWindow: 24640})
}

func TestSenderInvalidAck(t *testing.T) { synctest.Test(t, testSenderInvalidAck) }

// testSenderInvalidAck checks that the sender ignores an acknowledgment packet that does not decode, and that random bytes as acknowledgment packet acknowledge nothing:
// they are ignored, or end the transfer because they list a packet number that was not sent.
func testSenderInvalidAck(t *testing.T) {
	random := testRandom(t, 49)

	sender := newTestSender(t, 1196)
	sender.write("data", testBytes(random, 5*1179))

	for _, raw := range [][]byte{nil, {}, make([]byte, 4), make([]byte, 19), make([]byte, 21), make([]byte, 4+17*16), testAckRaw(0, []Range{{1, 0}}), testAckRaw(0, []Range{{0, 1}, {2, 3}}), testAckRaw(0, []Range{{2, 3}, {1, 2}})} {
		if err := sender.ReceiveAck(raw); err != nil {
			t.Fatalf("acknowledgment packet %x: ReceiveAck returned the error %v", raw, err)
		}
	}

	sender.expectStats("acknowledgment packets that do not decode", SenderStats{PacketsSent: 5, CongestionWindow: 12320})

	// Random bytes. A new sender follows each one that ended.
	ended := 0

	for n := 0; n < 20000; n++ {
		raw := testBytes(random, random.Intn(300))

		if err := sender.ReceiveAck(raw); err == errAckNotSent {
			ended++
			sender.expectStats("random bytes", SenderStats{PacketsSent: 5, CongestionWindow: 12320})

			sender = newTestSender(t, 1196)
			sender.write("data", testBytes(random, 5*1179))
		} else if err != nil {
			t.Fatalf("acknowledgment packet %x: ReceiveAck returned the error %v", raw, err)
		}
	}

	sender.expectStats("random bytes", SenderStats{PacketsSent: 5, CongestionWindow: 12320})

	if ended == 0 {
		t.Fatalf("none of the random acknowledgment packets decoded")
	}
}
