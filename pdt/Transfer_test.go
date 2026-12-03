/*
File Name:  Transfer_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Transfers between a sender and a receiver that are joined by a simulated link.
*/

package pdt

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"slices"
	"sort"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// testPacket is a packet under way on the simulated link.
type testPacket struct {
	at   time.Time // When it arrives. Packets that arrive at the same time arrive in the order in which they were put on the link.
	data bool      // Whether it is a data packet on its way to the receiver. Otherwise it is an acknowledgment packet on its way to the sender.
	raw  []byte
}

// testDirection is one direction of the simulated link: the data packets to the receiver, or the acknowledgment packets to the sender.
type testDirection struct {
	random      *rand.Rand
	lossPercent int                   // Share of the packets that is lost
	drop        func(raw []byte) bool // If set: whether the packet is lost
	sent        uint64                // Count of packets sent into the link
	lost        uint64                // Count of packets lost on the link

	// Reordering: a packet is held back until up to reorder packets that were sent after it have overtaken it, at most for the time reorderHold.
	reorder        int
	reorderPercent int
	reorderHold    time.Duration
	held           *testPacket // The packet held back
	heldPasses     int         // Count of packets that still overtake it
	reordered      uint64      // Count of packets held back
}

// testLink is a simulated link between a sender and a receiver. A packet arrives after the delay. It may be lost, delivered twice, held back so that later packets overtake it,
// and on the way to the receiver it may pass a bottleneck with a rate and a queue. Every random choice comes from the generator of its direction.
// The packets are delivered by run in the order of their arrival, on the goroutine of the test.
type testLink struct {
	t        *testing.T
	sender   *Sender
	receiver *Receiver

	delay            time.Duration // Time a packet is under way, in each direction
	timeout          time.Duration // run fails if a side receives no packet for this time: 30 seconds, after which a peer ends a transfer. 0: no limit.
	duplicatePercent int           // Share of the data packets that arrives twice
	rate             int           // Bytes per second the bottleneck passes on. 0: no bottleneck.
	queue            int           // Count of packets the bottleneck holds
	toReceiver       testDirection
	toSender         testDirection

	mutex      sync.Mutex
	packets    []*testPacket // Packets under way, in the order of their arrival
	departures []time.Time   // When the packets in the bottleneck leave it
	wake       chan struct{} // Signals run that a packet was sent

	lastToSender   time.Time     // When the last acknowledgment packet arrived at the sender
	lastToReceiver time.Time     // When the last data packet arrived at the receiver
	windowExceeded int           // Count of data packets sent beyond the congestion window that were no probe and not the one of a recovery period
	afterComplete  int           // Count of data packets that arrived after the data was complete
	longestWait    time.Duration // Longest time between two acknowledgment packets that arrived at the sender
}

// newTestLink returns a sender with the packet size and a receiver that are joined by a simulated link. stream is the stream of the random generators of the test; the link uses it and the next one.
func newTestLink(t *testing.T, stream int64, packetSize int) (link *testLink) {
	link = &testLink{t: t, timeout: 30 * time.Second, wake: make(chan struct{}, 1), lastToSender: time.Now(), lastToReceiver: time.Now()}
	link.toReceiver.random = rand.New(rand.NewSource(testSeed + stream))
	link.toSender.random = rand.New(rand.NewSource(testSeed + stream + 1))

	var err error
	if link.sender, err = NewSender(packetSize, link.sendData); err != nil {
		t.Fatalf("NewSender with the packet size %d: %v", packetSize, err)
	}
	link.receiver = NewReceiver(link.sendAck)

	t.Cleanup(link.end)

	return link
}

// end ends the transfer at both sides, so that no Write, Close or Read waits.
func (link *testLink) end() {
	link.sender.End(errors.New("test ended"))
	link.receiver.End(errors.New("test ended"))
	link.receiver.Close()
}

// sendData is called by the sender with a data packet. The sender is locked.
func (link *testLink) sendData(raw []byte) {
	// A data packet is sent within the congestion window, unless it is a probe or the one data packet at the start of a recovery period.
	if link.sender.exempt == 0 && link.sender.congestion.bytesInFlight > link.sender.congestion.window {
		link.windowExceeded++
	}
	if held := link.sender.writeOffset - link.sender.base; held > 1048576 {
		link.t.Errorf("the sender holds %d bytes", held)
	}

	link.mutex.Lock()
	defer link.mutex.Unlock()

	direction := &link.toReceiver
	direction.sent++
	arrival := time.Now().Add(link.delay)

	if direction.drop != nil && direction.drop(raw) || direction.drop == nil && direction.random.Intn(100) < direction.lossPercent {
		direction.lost++
		link.pass(direction, arrival)
		return
	}

	// The bottleneck passes the packets on one after the other at its rate. A packet that arrives at a full queue is lost.
	if link.rate > 0 {
		now := time.Now()
		for len(link.departures) > 0 && !link.departures[0].After(now) {
			link.departures = link.departures[1:]
		}

		if len(link.departures) >= link.queue {
			direction.lost++
			return
		}

		departure := now
		if len(link.departures) > 0 {
			departure = link.departures[len(link.departures)-1]
		}
		departure = departure.Add(time.Duration(len(raw)+link.sender.overhead) * time.Second / time.Duration(link.rate))

		link.departures = append(link.departures, departure)
		arrival = departure.Add(link.delay)
	}

	link.add(direction, &testPacket{at: arrival, data: true, raw: raw})

	if direction.random.Intn(100) < link.duplicatePercent {
		link.add(direction, &testPacket{at: arrival.Add(time.Duration(direction.random.Int63n(int64(link.delay) + 1))), data: true, raw: raw})
	}
}

// sendAck is called by the receiver with an acknowledgment packet. The receiver is locked.
func (link *testLink) sendAck(raw []byte) {
	link.mutex.Lock()
	defer link.mutex.Unlock()

	direction := &link.toSender
	direction.sent++
	arrival := time.Now().Add(link.delay)

	if direction.drop != nil && direction.drop(raw) || direction.drop == nil && direction.random.Intn(100) < direction.lossPercent {
		direction.lost++
		link.pass(direction, arrival)
		return
	}

	link.add(direction, &testPacket{at: arrival, raw: raw})
}

// add puts a packet on the link. With reordering it may be held back; a packet held back arrives right behind the last of the packets that overtake it.
func (link *testLink) add(direction *testDirection, packet *testPacket) {
	if direction.held == nil && direction.random.Intn(100) < direction.reorderPercent {
		direction.held, direction.heldPasses = packet, 1+direction.random.Intn(direction.reorder)
		direction.reordered++
		packet.at = packet.at.Add(direction.reorderHold)
		link.insert(packet)
		return
	}

	link.insert(packet)
	link.pass(direction, packet.at)
}

// pass counts a packet that was sent after the packet held back. When the last of the packets that overtake it was sent, the packet held back arrives at the same time as that one, behind it.
func (link *testLink) pass(direction *testDirection, arrival time.Time) {
	if direction.held == nil {
		return
	} else if direction.heldPasses--; direction.heldPasses > 0 {
		return
	}

	held := direction.held
	direction.held = nil

	if index := slices.Index(link.packets, held); index >= 0 && arrival.Before(held.at) {
		link.packets = slices.Delete(link.packets, index, index+1)
		held.at = arrival
		link.insert(held)
	}
}

// insert puts a packet among the packets under way and wakes run.
func (link *testLink) insert(packet *testPacket) {
	index := sort.Search(len(link.packets), func(n int) bool { return link.packets[n].at.After(packet.at) })
	link.packets = slices.Insert(link.packets, index, packet)

	select {
	case link.wake <- struct{}{}:
	default:
	}
}

// run delivers the packets in the order of their arrival until done returns true. It fails if that takes longer than the limit,
// or if one side receives no packet for the time of the timeout.
func (link *testLink) run(done func() bool, limit time.Duration) {
	link.t.Helper()
	start := time.Now()

	for {
		synctest.Wait()

		if done() {
			return
		}

		now := time.Now()
		if now.Sub(start) > limit {
			link.fail("the transfer is not complete after %s", limit)
		} else if link.timeout > 0 && now.Sub(link.lastToSender) > link.timeout {
			link.fail("the sender received no acknowledgment packet for %s", link.timeout)
		} else if link.timeout > 0 && now.Sub(link.lastToReceiver) > link.timeout && !link.receiver.Complete() {
			link.fail("the receiver received no data packet for %s", link.timeout)
		}

		// The next packet that has arrived, or the time until one arrives.
		var packet *testPacket
		wait := time.Second

		link.mutex.Lock()
		if len(link.packets) > 0 {
			if wait = link.packets[0].at.Sub(now); wait <= 0 {
				packet = link.packets[0]
				link.packets = link.packets[1:]
			}
		}
		link.mutex.Unlock()

		if packet == nil {
			select {
			case <-link.wake:
			case <-time.After(min(wait, time.Second)):
			}
			continue
		}

		if packet.data {
			link.lastToReceiver = now
			complete, acks := link.receiver.Complete(), link.receiver.Stats().AcksSent

			if err := link.receiver.ReceiveData(packet.raw); err != nil {
				link.fail("ReceiveData returned the error %v", err)
			}

			// Every data packet that arrives after the data is complete is acknowledged.
			if complete {
				link.afterComplete++
				if sent := link.receiver.Stats().AcksSent - acks; sent != 1 {
					link.fail("the receiver sent %d acknowledgment packets for a data packet that arrived after the data was complete", sent)
				}
			}
		} else {
			link.longestWait = max(link.longestWait, now.Sub(link.lastToSender))
			link.lastToSender = now
			if err := link.sender.ReceiveAck(packet.raw); err != nil {
				link.fail("ReceiveAck returned the error %v", err)
			}
		}
	}
}

// fail ends the transfer and fails the test.
func (link *testLink) fail(format string, arguments ...any) {
	link.t.Helper()
	link.end()
	synctest.Wait()
	link.t.Fatalf(format, arguments...)
}

// testTransferResult is what a transfer over a simulated link returned.
type testTransferResult struct {
	received    []byte        // The data read from the receiver
	errRead     error         // The error of the last Read
	errWrite    error         // The error of Write or Close
	duration    time.Duration // Time until the data was read and Close returned
	sender      SenderStats
	receiver    ReceiverStats
	receiverMax uint64 // Highest count of bytes the receiver held ahead of the reader
}

// transfer writes the data to the sender in pieces of random sizes and closes it, and reads from the receiver with buffers of random sizes until Read returns an error.
// If pause is set, the reader stops for that time once it has read pauseAfter bytes. It returns when the reader has finished and Close has returned.
func (link *testLink) transfer(data []byte, pauseAfter int, pause time.Duration) (result testTransferResult) {
	link.t.Helper()

	start := time.Now()
	writerDone, readerDone := make(chan struct{}), make(chan struct{})
	writerRandom := rand.New(rand.NewSource(link.toReceiver.random.Int63()))
	readerRandom := rand.New(rand.NewSource(link.toSender.random.Int63()))

	go func() {
		defer close(writerDone)

		for written := 0; written < len(data); {
			n, err := link.sender.Write(data[written:min(written+1+writerRandom.Intn(100000), len(data))])
			written += n
			if err != nil {
				result.errWrite = err
				return
			}
		}

		result.errWrite = link.sender.Close()
	}()

	go func() {
		defer close(readerDone)
		buffer := make([]byte, 100000)

		for {
			n, err := link.receiver.Read(buffer[:1+readerRandom.Intn(len(buffer))])
			result.received = append(result.received, buffer[:n]...)
			if err != nil {
				result.errRead = err
				return
			}

			if pause > 0 && len(result.received) >= pauseAfter {
				time.Sleep(pause)
				pause = 0
			}
		}
	}()

	link.run(func() bool {
		if total, _, _ := testHeld(link.receiver); total > result.receiverMax {
			result.receiverMax = total
		}

		select {
		case <-writerDone:
			select {
			case <-readerDone:
				return true
			default:
			}
		default:
		}
		return false
	}, 10*time.Minute)

	result.duration = time.Since(start)
	result.sender, result.receiver = link.sender.Stats(), link.receiver.Stats()

	return result
}

// expectData fails unless the transfer ended without an error and the data read is the data written.
func (link *testLink) expectData(result testTransferResult, data []byte) {
	link.t.Helper()

	if result.errWrite != nil || result.errRead != io.EOF {
		link.t.Fatalf("Close returned the error %v and Read the error %v, expected none and io.EOF", result.errWrite, result.errRead)
	} else if !bytes.Equal(result.received, data) {
		link.t.Fatalf("the %d bytes read are not the %d bytes written", len(result.received), len(data))
	} else if result.sender.BytesAcknowledged != uint64(len(data)) || result.receiver.BytesReceived != uint64(len(data)) {
		link.t.Fatalf("%d bytes are acknowledged and %d received, %d were written", result.sender.BytesAcknowledged, result.receiver.BytesReceived, len(data))
	} else if link.windowExceeded != 0 {
		link.t.Fatalf("%d data packets were sent beyond the congestion window", link.windowExceeded)
	} else if result.receiverMax > 1048576 {
		link.t.Fatalf("the receiver held %d bytes", result.receiverMax)
	}

	link.t.Logf("%d bytes in %s: %d data packets sent, %d lost on the link, %d declared lost, %d acknowledgment packets sent, %d lost on the link, at most %s without one, smoothed round-trip time %s, congestion window %d",
		len(data), result.duration, result.sender.PacketsSent, link.toReceiver.lost, result.sender.PacketsLost, result.receiver.AcksSent, link.toSender.lost, link.longestWait, result.sender.SmoothedRTT, result.sender.CongestionWindow)
}

// testHeld returns the count of bytes a receiver holds ahead of the reader, how many of them are next in order, and the count of segments.
func testHeld(receiver *Receiver) (total, inOrder uint64, segments int) {
	receiver.mutex.Lock()
	defer receiver.mutex.Unlock()

	for _, held := range receiver.segments {
		total += held.end - held.start
	}

	return total, receiver.inOrderEnd() - receiver.readOffset, len(receiver.segments)
}

func TestTransfer(t *testing.T) { synctest.Test(t, testTransfer) }

// testTransfer transfers 1 MB over a link that loses nothing, with the packet size of a direct transfer and of one via a relay.
// No data is sent twice, and the receiver sends one acknowledgment packet per 10 data packets and one when the data is complete.
func testTransfer(t *testing.T) {
	random := testRandom(t, 30)
	data := testBytes(random, 1048576)

	for n, packetSize := range []int{1196, 1095} {
		link := newTestLink(t, 100+int64(n)*10, packetSize)
		link.delay = 5 * time.Millisecond

		result := link.transfer(data, 0, 0)
		link.expectData(result, data)

		// Each data packet but the last one is full. The last one has the LAST flag.
		packets := uint64((len(data) + packetSize - 17 - 1) / (packetSize - 17))

		if result.sender.PacketsSent != packets || result.sender.PacketsLost != 0 || result.receiver.PacketsReceived != packets {
			t.Fatalf("packet size %d: %d data packets sent, %d declared lost, %d received. Expected %d sent and received, none lost.", packetSize, result.sender.PacketsSent, result.sender.PacketsLost, result.receiver.PacketsReceived, packets)
		} else if result.receiver.AcksSent != (packets+9)/10 {
			t.Fatalf("packet size %d: %d acknowledgment packets for %d data packets, expected %d", packetSize, result.receiver.AcksSent, packets, (packets+9)/10)
		}
	}
}

func TestTransferReorder(t *testing.T) { synctest.Test(t, testTransferReorder) }

// testTransferReorder transfers 1 MB over a link on which a tenth of the packets in each direction is overtaken by packets sent after it.
// If at most 2 packets overtake a data packet, none is declared lost: the packet threshold is 3, and a packet is held back for 5 ms at most, below the eighth of the round-trip time of 100 ms that the time threshold allows.
// If up to 5 overtake it, data packets are declared lost and their data arrives twice.
func testTransferReorder(t *testing.T) {
	random := testRandom(t, 31)
	data := testBytes(random, 1048576)

	for n, reorder := range []int{2, 5} {
		link := newTestLink(t, 200+int64(n)*10, 1196)
		link.delay = 50 * time.Millisecond

		for _, direction := range []*testDirection{&link.toReceiver, &link.toSender} {
			direction.reorder, direction.reorderPercent, direction.reorderHold = reorder, 10, 5*time.Millisecond
		}

		result := link.transfer(data, 0, 0)
		link.expectData(result, data)

		if link.toReceiver.reordered == 0 || link.toSender.reordered == 0 {
			t.Fatalf("up to %d packets overtake: %d data packets and %d acknowledgment packets were held back", reorder, link.toReceiver.reordered, link.toSender.reordered)
		} else if reorder == 2 && result.sender.PacketsLost != 0 {
			t.Fatalf("up to 2 packets overtake: %d data packets were declared lost", result.sender.PacketsLost)
		}
	}
}

func TestTransferLoss(t *testing.T) { synctest.Test(t, testTransferLoss) }

// testTransferLoss transfers 1 MB over a link that loses 1 %, 5 % and 20 % of the data packets, of the acknowledgment packets, and of both.
// Neither side is without a packet for 30 seconds, after which a peer ends a transfer. That is not checked where 20 % of the acknowledgment packets are lost:
// the probe timeout doubles from 1024 ms while the sender has no round-trip time sample, so the first 5 acknowledgment packets lost in a row are 31.7 seconds without one.
func testTransferLoss(t *testing.T) {
	random := testRandom(t, 32)
	data := testBytes(random, 1048576)

	for n, percent := range []int{1, 5, 20} {
		for m, direction := range []string{"data packets", "acknowledgment packets", "both"} {
			link := newTestLink(t, 300+int64(n)*30+int64(m)*10, 1196)
			link.delay = 25 * time.Millisecond

			if direction != "acknowledgment packets" {
				link.toReceiver.lossPercent = percent
			}
			if direction != "data packets" {
				link.toSender.lossPercent = percent
			}

			if percent == 20 && direction != "data packets" {
				link.timeout = 0
			}

			t.Logf("%d %% of the %s lost", percent, direction)
			result := link.transfer(data, 0, 0)
			link.expectData(result, data)
		}
	}
}

func TestTransferTailLoss(t *testing.T) { synctest.Test(t, testTransferTailLoss) }

// testTransferTailLoss transfers 1 MB over a link that loses the last 3 data packets. No acknowledgment follows them, so the probe timeout recovers them:
// the transfer takes at most 3 round trips longer than without the loss.
func testTransferTailLoss(t *testing.T) {
	random := testRandom(t, 33)
	data := testBytes(random, 1048576)

	link := newTestLink(t, 400, 1196)
	link.delay = 50 * time.Millisecond

	result := link.transfer(data, 0, 0)
	link.expectData(result, data)
	duration, packets := result.duration, result.sender.PacketsSent

	// The same transfer without the data packets that have the last 3 packet numbers of the transfer above.
	link = newTestLink(t, 410, 1196)
	link.delay = 50 * time.Millisecond
	link.toReceiver.drop = func(raw []byte) bool {
		packet, _ := DecodeData(raw)
		return packet.PacketNumber >= packets-3 && packet.PacketNumber < packets
	}

	result = link.transfer(data, 0, 0)
	link.expectData(result, data)

	if link.toReceiver.lost != 3 || result.sender.PacketsLost != 3 {
		t.Fatalf("%d data packets were lost on the link and %d declared lost, expected 3 each", link.toReceiver.lost, result.sender.PacketsLost)
	} else if result.duration <= duration || result.duration > duration+300*time.Millisecond {
		t.Fatalf("the transfer took %s, and %s without the loss. Expected at most 300 ms more.", result.duration, duration)
	}
}

func TestTransferAckBlackout(t *testing.T) { synctest.Test(t, testTransferAckBlackout) }

// testTransferAckBlackout transfers 4 MB over a link that loses every acknowledgment packet for 2 seconds, from 100 ms after the start. The transfer continues after that.
func testTransferAckBlackout(t *testing.T) {
	random := testRandom(t, 34)
	data := testBytes(random, 4*1048576)

	link := newTestLink(t, 500, 1196)
	link.delay = 25 * time.Millisecond

	start := time.Now()
	link.toSender.drop = func(raw []byte) bool {
		since := time.Since(start)
		return since >= 100*time.Millisecond && since < 2100*time.Millisecond
	}

	result := link.transfer(data, 0, 0)
	link.expectData(result, data)

	if link.toSender.lost == 0 || result.duration < 2100*time.Millisecond {
		t.Fatalf("%d acknowledgment packets were lost and the transfer took %s: it did not reach the 2 seconds without acknowledgment packets", link.toSender.lost, result.duration)
	}
}

func TestTransferBottleneck(t *testing.T) { synctest.Test(t, testTransferBottleneck) }

// testTransferBottleneck transfers 1 MB over a link with a bottleneck of 1 Mbit/s that holds 20 packets. The bottleneck loses the packets that arrive at a full queue.
// No data packet is sent beyond the congestion window, apart from probes and the one data packet at the start of a recovery period. The goodput is logged.
func testTransferBottleneck(t *testing.T) {
	random := testRandom(t, 35)
	data := testBytes(random, 1048576)

	link := newTestLink(t, 600, 1196)
	link.delay = 20 * time.Millisecond
	link.rate, link.queue = 125000, 20

	result := link.transfer(data, 0, 0)
	link.expectData(result, data)

	if link.toReceiver.lost == 0 {
		t.Fatalf("the bottleneck lost no data packet")
	}

	t.Logf("goodput %d bytes per second through a bottleneck of %d bytes per second", int64(len(data))*int64(time.Second)/int64(result.duration), link.rate)
}

func TestTransferDuplicate(t *testing.T) { synctest.Test(t, testTransferDuplicate) }

// testTransferDuplicate transfers 1 MB over a link on which a fifth of the data packets arrives twice, and one on which every data packet does.
// The second arrival of the last data packet is after the data is complete; run checks that every such data packet is acknowledged.
func testTransferDuplicate(t *testing.T) {
	random := testRandom(t, 36)
	data := testBytes(random, 1048576)

	for n, percent := range []int{20, 100} {
		link := newTestLink(t, 700+int64(n)*10, 1196)
		link.delay = 25 * time.Millisecond
		link.duplicatePercent = percent

		result := link.transfer(data, 0, 0)
		link.expectData(result, data)

		// The data packets that are under way when the transfer ends arrive as well.
		link.run(func() bool { return len(link.packets) == 0 }, time.Second)

		if received := link.receiver.Stats().PacketsReceived; received <= result.sender.PacketsSent || percent == 100 && received != 2*result.sender.PacketsSent {
			t.Fatalf("%d %% arrive twice: %d data packets sent, %d received", percent, result.sender.PacketsSent, received)
		} else if percent == 100 && link.afterComplete == 0 {
			t.Fatalf("no data packet arrived after the data was complete")
		}
	}
}

func TestTransferReaderPause(t *testing.T) { synctest.Test(t, testTransferReaderPause) }

// testTransferReaderPause transfers 4 MB to a reader that stops for 5 seconds after it has read 1 MB. The receiver holds 1 MB and drops the data packets that follow;
// the sender holds 1 MB that is not acknowledged. The transfer continues when the reader reads again.
func testTransferReaderPause(t *testing.T) {
	random := testRandom(t, 37)
	data := testBytes(random, 4*1048576)

	link := newTestLink(t, 800, 1196)
	link.delay = 25 * time.Millisecond

	result := link.transfer(data, 1048576, 5*time.Second)
	link.expectData(result, data)

	// The buffer is full when the data of a data packet, 1179 bytes, does not fit.
	if result.receiverMax <= 1048576-1179 || result.duration < 5*time.Second || result.sender.PacketsLost == 0 {
		t.Fatalf("the receiver held %d bytes at most, the transfer took %s and %d data packets were declared lost: the buffer of the receiver did not run full", result.receiverMax, result.duration, result.sender.PacketsLost)
	}
}

func TestTransferSizes(t *testing.T) { synctest.Test(t, testTransferSizes) }

// testTransferSizes transfers data of 0 bytes, of 1 byte, and of sizes at and around one and several full data packets, with the packet size of a direct transfer and of one via a relay.
// The data packet that ends the data has the LAST flag. If every byte was sent before the data was closed, a data packet without data carries it.
func testTransferSizes(t *testing.T) {
	random := testRandom(t, 38)

	for n, packetSize := range []int{1196, 1095} {
		full := packetSize - 17
		several := 2 + random.Intn(9)

		for m, test := range []struct {
			size    int
			packets uint64
		}{
			{0, 1},
			{1, 1},
			{full - 1, 1},
			{full, 2},
			{full + 1, 2},
			{several*full - 1, uint64(several)},
			{several * full, uint64(several) + 1},
			{several*full + 1, uint64(several) + 1},
			{15 * full, 15}, // The congestion window holds 10 data packets back until the data is closed: the last of them has the LAST flag.
		} {
			data := testBytes(random, test.size)
			link := newTestLink(t, 900+int64(n)*100+int64(m)*10, packetSize)
			link.delay = 5 * time.Millisecond

			result := link.transfer(data, 0, 0)
			link.expectData(result, data)

			if result.sender.PacketsSent != test.packets || result.receiver.PacketsReceived != test.packets || result.sender.PacketsLost != 0 {
				t.Fatalf("packet size %d, %d bytes: %d data packets sent, %d received, %d declared lost. Expected %d sent and received.", packetSize, test.size, result.sender.PacketsSent, result.receiver.PacketsReceived, result.sender.PacketsLost, test.packets)
			}
		}
	}
}
