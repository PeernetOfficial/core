/*
File Name:  Loss Detection_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package pdt

import (
	"slices"
	"testing"
	"time"
)

// testNumbers returns the packet numbers of the data packets.
func testNumbers(packets []sentPacket) (numbers []uint64) {
	for _, packet := range packets {
		numbers = append(numbers, packet.number)
	}
	return numbers
}

// TestRoundTripTime checks the round-trip time estimate against values calculated by hand from RFC 9002 section 5.3. The first sample sets it.
// Each later one changes the smoothed round-trip time by an eighth and its variation by a quarter. The acknowledgment delay is subtracted from a sample, 25 ms of it at most,
// unless the result would be below the lowest sample.
func TestRoundTripTime(t *testing.T) {
	random := testRandom(t, 50)
	loss := newLossDetection()
	now := time.Unix(random.Int63n(1<<32), random.Int63n(1000000000))
	number := uint64(random.Int63())
	var first time.Time

	if loss.smoothedRTT != 333*time.Millisecond || loss.rttVariation != 166500*time.Microsecond || loss.probeTimeout() != 1024*time.Millisecond || !loss.firstRTTSample.IsZero() {
		t.Fatalf("before the first sample: smoothed round-trip time %s, variation %s, probe timeout %s", loss.smoothedRTT, loss.rttVariation, loss.probeTimeout())
	}

	for n, test := range []struct {
		sample, delay               time.Duration // The time between a data packet and its acknowledgment, and the acknowledgment delay
		lowest, smoothed, variation time.Duration // Expected
	}{
		{100 * time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond, 50 * time.Millisecond},           // The first sample is taken as it is.
		{120 * time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, 101250 * time.Microsecond, 40 * time.Millisecond},        // 110 ms
		{104 * time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, 101593750, 30687500},                                     // 104 ms: less the delay it would be below the lowest sample.
		{200 * time.Millisecond, 60 * time.Millisecond, 100 * time.Millisecond, 110769531, 41367187},                                     // 175 ms: the delay counts as 25 ms.
		{90 * time.Millisecond, 0, 90 * time.Millisecond, 108173339, 36217773},                                                           // 90 ms, the lowest sample.
		{115 * time.Millisecond, 25 * time.Millisecond, 90 * time.Millisecond, 105901671, 31706664},                                      // 90 ms: less the delay it is the lowest sample.
		{115*time.Millisecond - time.Nanosecond, 25 * time.Millisecond, 90 * time.Millisecond, 107038962, 26054580},                      // Not subtracted: 1 ns below.
		{50 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond, (7*107038962 + 50000000) / 8, (3*26054580 + 57038962) / 4}, // A sample that is the lowest is taken as it is.
	} {
		loss.onPacketSent(sentPacket{number: number, timeSent: now})
		now = now.Add(test.sample)
		if n == 0 {
			first = now
		}

		acked := loss.onAckReceived(AckPacket{Delay: test.delay, Ranges: []Range{{number, number}}}, now)
		if len(acked) != 1 || acked[0].number != number || len(loss.sentPackets) != 0 {
			t.Fatalf("sample %d: %d data packets are acknowledged and %d are left, expected 1 and 0", n, len(acked), len(loss.sentPackets))
		} else if loss.latestRTT != test.sample || loss.minRTT != test.lowest || loss.smoothedRTT != test.smoothed || loss.rttVariation != test.variation {
			t.Fatalf("sample %d of %s with the delay %s: latest %s, lowest %s, smoothed %d ns, variation %d ns. Expected lowest %s, smoothed %d ns, variation %d ns.", n, test.sample, test.delay,
				loss.latestRTT, loss.minRTT, loss.smoothedRTT, loss.rttVariation, test.lowest, test.smoothed, test.variation)
		} else if expected := test.smoothed + 4*test.variation + 25*time.Millisecond; loss.probeTimeout() != expected {
			t.Fatalf("sample %d: probe timeout %s, expected %s", n, loss.probeTimeout(), expected)
		} else if loss.largestAcked != number {
			t.Fatalf("sample %d: highest packet number acknowledged %d, expected %d", n, loss.largestAcked, number)
		}

		number += 1 + uint64(random.Intn(10))
	}

	if !loss.firstRTTSample.Equal(first) {
		t.Fatalf("the first sample was taken at %s, expected %s", loss.firstRTTSample, first)
	}

	// No sample is taken unless the highest packet number of the acknowledgment packet is newly acknowledged.
	loss.onPacketSent(sentPacket{number: number, timeSent: now})
	loss.onPacketSent(sentPacket{number: number + 1, timeSent: now})
	loss.onPacketSent(sentPacket{number: number + 2, timeSent: now})
	now = now.Add(time.Second)

	if acked := loss.onAckReceived(AckPacket{Ranges: []Range{{number + 2, number + 2}}}, now); len(acked) != 1 || acked[0].number != number+2 || loss.latestRTT != time.Second {
		t.Fatalf("highest packet number newly acknowledged: %d data packets acknowledged, latest sample %s", len(acked), loss.latestRTT)
	}

	before := loss
	now = now.Add(time.Second)

	if acked := loss.onAckReceived(AckPacket{Ranges: []Range{{number + 2, number + 2}, {number, number}}}, now); len(acked) != 1 || acked[0].number != number {
		t.Fatalf("a lower packet number newly acknowledged: %d data packets acknowledged", len(acked))
	} else if acked = loss.onAckReceived(AckPacket{Ranges: []Range{{number + 2, number + 2}, {number, number}}}, now); len(acked) != 0 {
		t.Fatalf("the same acknowledgment packet again: %d data packets acknowledged", len(acked))
	} else if loss.latestRTT != before.latestRTT || loss.smoothedRTT != before.smoothedRTT || loss.rttVariation != before.rttVariation || loss.minRTT != before.minRTT || loss.largestAcked != number+2 {
		t.Fatalf("a sample was taken although the highest packet number was acknowledged before")
	} else if numbers := testNumbers(loss.sentPackets); !slices.Equal(numbers, []uint64{number + 1}) {
		t.Fatalf("data packets %v are left, expected %d", numbers, number+1)
	}

	// A lower highest packet number does not lower the highest one acknowledged.
	if acked := loss.onAckReceived(AckPacket{Ranges: []Range{{number + 1, number + 1}}}, now); len(acked) != 1 || loss.largestAcked != number+2 {
		t.Fatalf("lower packet number: %d data packets acknowledged, highest packet number acknowledged %d, expected 1 and %d", len(acked), loss.largestAcked, number+2)
	}
}

// TestLossThresholds checks which data packets are declared lost (RFC 9002 section 6.1): those below the highest packet number acknowledged that were sent 3 or more packets before it,
// or longer ago than 9/8 of the round-trip time, which is the higher one of the latest sample and the smoothed one, and at least 1 ms.
func TestLossThresholds(t *testing.T) {
	random := testRandom(t, 51)
	base := time.Unix(random.Int63n(1<<32), random.Int63n(1000000000))
	number := uint64(random.Int63())

	// 9 data packets, 1 ms apart. The seventh is acknowledged 100 ms after the first: a round-trip time of 94 ms, and a time threshold of 105.75 ms.
	loss := newLossDetection()
	for n := uint64(0); n < 9; n++ {
		loss.onPacketSent(sentPacket{number: number + n, timeSent: base.Add(time.Duration(n) * time.Millisecond)})
	}

	if deadline, set := loss.timeout(); !set || !deadline.Equal(base.Add(8*time.Millisecond+1024*time.Millisecond)) {
		t.Fatalf("no acknowledgment: the timer is set %t to %s after the start, expected the probe timeout after the last data packet", set, deadline.Sub(base))
	}

	now := base.Add(100 * time.Millisecond)
	loss.onAckReceived(AckPacket{Ranges: []Range{{number + 6, number + 6}}}, now)

	// The first 4 were sent 3 or more packets before it.
	if lost := testNumbers(loss.detectLost(now)); !slices.Equal(lost, []uint64{number, number + 1, number + 2, number + 3}) {
		t.Fatalf("lost by packet threshold: %v, expected the 4 from %d", lost, number)
	} else if left := testNumbers(loss.sentPackets); !slices.Equal(left, []uint64{number + 4, number + 5, number + 7, number + 8}) {
		t.Fatalf("data packets %v are left, expected the fifth, sixth, eighth and ninth from %d", left, number)
	}

	// The fifth reaches the time threshold 105.75 ms after it was sent, and the timer is set to that.
	threshold := base.Add(4*time.Millisecond + 105750*time.Microsecond)
	if deadline, set := loss.timeout(); !set || !deadline.Equal(threshold) || !loss.lossTime.Equal(threshold) {
		t.Fatalf("the timer is set %t to %s after the start, expected 109.75 ms", set, deadline.Sub(base))
	}

	if lost := loss.detectLost(threshold.Add(-time.Nanosecond)); len(lost) != 0 || !loss.lossTime.Equal(threshold) {
		t.Fatalf("1 ns before the time threshold: %d data packets are lost", len(lost))
	} else if lost := testNumbers(loss.detectLost(threshold)); !slices.Equal(lost, []uint64{number + 4}) {
		t.Fatalf("at the time threshold of the fifth data packet: %v are lost", lost)
	} else if !loss.lossTime.Equal(threshold.Add(time.Millisecond)) {
		t.Fatalf("the sixth data packet reaches the time threshold %s after the start, expected 110.75 ms", loss.lossTime.Sub(base))
	}

	// The data packets above the highest packet number acknowledged are not lost, however long ago they were sent. Without one below it, no data packet waits for the time threshold:
	// the timer is set to the probe timeout after the last data packet, 94 ms + 4 × 47 ms + 25 ms, doubled for each probe timeout before.
	if lost := testNumbers(loss.detectLost(threshold.Add(time.Hour))); !slices.Equal(lost, []uint64{number + 5}) {
		t.Fatalf("an hour later: %v are lost, expected the sixth data packet from %d", lost, number)
	} else if left := testNumbers(loss.sentPackets); !slices.Equal(left, []uint64{number + 7, number + 8}) || !loss.lossTime.IsZero() {
		t.Fatalf("data packets %v are left, expected the eighth and ninth from %d", left, number)
	}

	for count, factor := range map[int]time.Duration{0: 1, 1: 2, 2: 4, 5: 32, 20: 1 << 20, 21: 1 << 20, 1000: 1 << 20} {
		loss.probeTimeoutCount = count

		if deadline, set := loss.timeout(); !set || !deadline.Equal(base.Add(8*time.Millisecond+factor*307*time.Millisecond)) {
			t.Fatalf("%d probe timeouts: the timer is set %t to %s after the last data packet, expected %s", count, set, deadline.Sub(base.Add(8*time.Millisecond)), factor*307*time.Millisecond)
		}
	}

	// No data packet sent: the timer is not set.
	loss.onAckReceived(AckPacket{Ranges: []Range{{number + 7, number + 8}}}, now)
	if _, set := loss.timeout(); set || len(loss.sentPackets) != 0 {
		t.Fatalf("the timer is set without a data packet that is not acknowledged")
	}

	// The time threshold is 9/8 of the higher one of the latest and the smoothed round-trip time, and 1 ms at least. The variation counts 4 times in the probe timeout, and as 1 ms at least.
	for _, test := range []struct {
		latest, smoothed, variation time.Duration
		threshold, probeTimeout     time.Duration
	}{
		{80 * time.Millisecond, 40 * time.Millisecond, 10 * time.Millisecond, 90 * time.Millisecond, 105 * time.Millisecond},
		{40 * time.Millisecond, 80 * time.Millisecond, 250 * time.Microsecond, 90 * time.Millisecond, 106 * time.Millisecond},
		{40 * time.Millisecond, 80 * time.Millisecond, 250*time.Microsecond + time.Nanosecond, 90 * time.Millisecond, 106*time.Millisecond + 4*time.Nanosecond},
		{800 * time.Microsecond, 400 * time.Microsecond, 0, time.Millisecond, 26400 * time.Microsecond},
		{0, 0, 0, time.Millisecond, 26 * time.Millisecond},
		{time.Millisecond, time.Millisecond, 0, 1125 * time.Microsecond, 27 * time.Millisecond},
	} {
		loss = newLossDetection()
		loss.onPacketSent(sentPacket{number: number, timeSent: base})
		loss.onPacketSent(sentPacket{number: number + 1, timeSent: base})
		loss.largestAcked = number + 1
		loss.latestRTT, loss.smoothedRTT, loss.rttVariation = test.latest, test.smoothed, test.variation

		if lost := loss.detectLost(base); len(lost) != 0 || !loss.lossTime.Equal(base.Add(test.threshold)) {
			t.Fatalf("latest round-trip time %s, smoothed %s: %d data packets lost, time threshold %s, expected %s", test.latest, test.smoothed, len(lost), loss.lossTime.Sub(base), test.threshold)
		} else if loss.probeTimeout() != test.probeTimeout {
			t.Fatalf("smoothed round-trip time %s, variation %s: probe timeout %s, expected %s", test.smoothed, test.variation, loss.probeTimeout(), test.probeTimeout)
		}
	}
}
