/*
File Name:  Congestion_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package pdt

import (
	"math"
	"testing"
	"time"
)

// expectCongestion fails unless the congestion window, the slow start threshold and the bytes in flight are the expected ones.
func expectCongestion(t *testing.T, what string, c *congestion, window, ssthresh, bytesInFlight int) {
	t.Helper()

	if c.window != window || c.ssthresh != ssthresh || c.bytesInFlight != bytesInFlight {
		t.Fatalf("%s: congestion window %d, slow start threshold %d, %d bytes in flight. Expected %d, %d and %d.", what, c.window, c.ssthresh, c.bytesInFlight, window, ssthresh, bytesInFlight)
	}
}

// TestCongestionWindow checks the congestion window against values calculated by hand from RFC 9002 section 7: it starts at 12,320 bytes and grows by the bytes acknowledged in slow start.
// A loss halves it, down to 2464 bytes, and starts a recovery period, in which it neither grows nor is halved again for data packets sent before the period.
// After that it grows by 1232 bytes per congestion window acknowledged.
func TestCongestionWindow(t *testing.T) {
	random := testRandom(t, 52)
	start := time.Unix(random.Int63n(1<<32), random.Int63n(1000000000))
	recovery := start.Add(100 * time.Millisecond)

	c := newCongestion()
	expectCongestion(t, "at the start", &c, 12320, math.MaxInt, 0)
	c.bytesInFlight = 20000

	// Slow start.
	c.onPacketAcked(sentPacket{size: 1232, timeSent: start}, false)
	expectCongestion(t, "slow start, 1232 bytes acknowledged", &c, 13552, math.MaxInt, 18768)
	c.onPacketAcked(sentPacket{size: 500, timeSent: start}, false)
	expectCongestion(t, "slow start, 500 bytes acknowledged", &c, 14052, math.MaxInt, 18268)

	// A sender that is limited by something else than the congestion window.
	c.onPacketAcked(sentPacket{size: 1232, timeSent: start}, true)
	expectCongestion(t, "limited", &c, 14052, math.MaxInt, 17036)

	// The first loss.
	if started := c.onPacketsLost([]sentPacket{{size: 1232, timeSent: start}}, recovery, time.Time{}, time.Second); !started || !c.recoveryStart.Equal(recovery) {
		t.Fatalf("first loss: recovery period started %t at %s, expected at %s", started, c.recoveryStart, recovery)
	}
	expectCongestion(t, "first loss", &c, 7026, 7026, 15804)

	// Data packets sent before the recovery period started, and at that time: the congestion window does not grow when they are acknowledged, and their loss does not halve it.
	for _, sent := range []time.Time{start, recovery.Add(-time.Nanosecond), recovery} {
		c.bytesInFlight = 15804
		c.onPacketAcked(sentPacket{size: 1232, timeSent: sent}, false)
		expectCongestion(t, "acknowledged in the recovery period", &c, 7026, 7026, 14572)

		if started := c.onPacketsLost([]sentPacket{{size: 1232, timeSent: sent}}, recovery.Add(time.Second), time.Time{}, time.Second); started || !c.recoveryStart.Equal(recovery) {
			t.Fatalf("loss in the recovery period: a recovery period started")
		}
		expectCongestion(t, "lost in the recovery period", &c, 7026, 7026, 13340)
	}

	// Sent after the recovery period started: congestion avoidance. 1232 × 1232 / 7026 = 216 bytes, 1232 × 500 / 7242 = 85 bytes.
	c.onPacketAcked(sentPacket{size: 1232, timeSent: recovery.Add(time.Nanosecond)}, false)
	expectCongestion(t, "congestion avoidance, 1232 bytes acknowledged", &c, 7242, 7026, 12108)
	c.onPacketAcked(sentPacket{size: 500, timeSent: recovery.Add(time.Nanosecond)}, false)
	expectCongestion(t, "congestion avoidance, 500 bytes acknowledged", &c, 7327, 7026, 11608)
	c.onPacketAcked(sentPacket{size: 1232, timeSent: recovery.Add(time.Nanosecond)}, true)
	expectCongestion(t, "congestion avoidance, limited", &c, 7327, 7026, 10376)

	// A loss after the recovery period starts the next one. The data packet lost that was sent last counts.
	recovery2 := recovery.Add(time.Second)
	if started := c.onPacketsLost([]sentPacket{{size: 1232, timeSent: start}, {size: 500, timeSent: recovery.Add(time.Nanosecond)}}, recovery2, time.Time{}, time.Second); !started || !c.recoveryStart.Equal(recovery2) {
		t.Fatalf("second loss: recovery period started %t at %s, expected at %s", started, c.recoveryStart, recovery2)
	}
	expectCongestion(t, "second loss", &c, 3663, 3663, 8644)

	// The congestion window does not fall below 2464 bytes.
	if started := c.onPacketsLost([]sentPacket{{size: 1232, timeSent: recovery2.Add(time.Nanosecond)}}, recovery2.Add(time.Second), time.Time{}, time.Second); !started {
		t.Fatalf("third loss: no recovery period started")
	}
	expectCongestion(t, "third loss", &c, 2464, 1831, 7412)

	// 1232 × 1232 / 2464 = 616 bytes.
	c.onPacketAcked(sentPacket{size: 1232, timeSent: recovery2.Add(time.Second + time.Nanosecond)}, false)
	expectCongestion(t, "congestion avoidance at the minimum", &c, 3080, 1831, 6180)
}

// TestPersistentCongestion checks when a loss establishes persistent congestion (RFC 9002 section 7.6): two data packets lost were sent longer apart than the duration, after the first round-trip time sample,
// and every packet number between the two is lost with them. The congestion window is then 2464 bytes, and no recovery period is in progress.
func TestPersistentCongestion(t *testing.T) {
	random := testRandom(t, 53)
	sample := time.Unix(random.Int63n(1<<32), random.Int63n(1000000000))
	duration := time.Duration(1 + random.Int63n(int64(time.Minute)))
	number := uint64(random.Int63())

	// packets returns data packets lost. Each one is given by its distance in packet numbers and in time to the one before it.
	type step struct {
		number uint64
		time   time.Duration
	}
	packets := func(first time.Time, steps ...step) (lost []sentPacket) {
		lost = []sentPacket{{number: number, timeSent: first, size: 1232}}
		for _, next := range steps {
			lost = append(lost, sentPacket{number: lost[len(lost)-1].number + next.number, timeSent: lost[len(lost)-1].timeSent.Add(next.time), size: 1232})
		}
		return lost
	}

	after := sample.Add(time.Nanosecond)

	for _, test := range []struct {
		what       string
		lost       []sentPacket
		sample     time.Time
		persistent bool
	}{
		{"one data packet", packets(after), sample, false},
		{"two that are the duration apart", packets(after, step{1, duration}), sample, false},
		{"two that are more than the duration apart", packets(after, step{1, duration + 1}), sample, true},
		{"five, the first and the last more than the duration apart", packets(after, step{1, 0}, step{1, duration}, step{1, 0}, step{1, 1}), sample, true},
		{"two more than the duration apart, with a packet number between them that is not lost", packets(after, step{2, duration + 1}), sample, false},
		{"four more than the duration apart, with a packet number in the middle that is not lost", packets(after, step{1, duration}, step{2, 1}, step{1, duration}), sample, false},
		{"a packet number that is not lost, then two more than the duration apart", packets(after, step{2, 0}, step{1, duration + 1}), sample, true},
		{"two more than the duration apart, then a packet number that is not lost", packets(after, step{1, duration + 1}, step{2, 0}), sample, true},
		{"the first one sent at the first round-trip time sample", packets(sample, step{1, duration + 1}), sample, false},
		{"the first one sent before the first round-trip time sample", packets(sample.Add(-time.Hour), step{1, time.Hour + 1}, step{1, duration}), sample, false},
		{"the first one sent before the first round-trip time sample, the others more than the duration apart", packets(sample.Add(-time.Hour), step{1, time.Hour + 1}, step{1, duration + 1}), sample, true},
		{"no round-trip time sample", packets(after, step{1, duration + 1}), time.Time{}, false},
	} {
		c := newCongestion()
		c.window, c.bytesInFlight = 50000, 50000
		now := test.lost[len(test.lost)-1].timeSent.Add(time.Second)

		if started := c.onPacketsLost(test.lost, now, test.sample, duration); !started {
			t.Fatalf("%s: no recovery period started", test.what)
		}

		if test.persistent {
			if !c.recoveryStart.IsZero() {
				t.Fatalf("%s: a recovery period is in progress after persistent congestion", test.what)
			}
			expectCongestion(t, test.what, &c, 2464, 25000, 50000-len(test.lost)*1232)

			// Slow start follows.
			c.onPacketAcked(sentPacket{size: 1232, timeSent: now}, false)
			expectCongestion(t, test.what, &c, 3696, 25000, 50000-len(test.lost)*1232-1232)
		} else {
			if !c.recoveryStart.Equal(now) {
				t.Fatalf("%s: no recovery period is in progress", test.what)
			}
			expectCongestion(t, test.what, &c, 25000, 25000, 50000-len(test.lost)*1232)
		}
	}
}

// TestPacing checks the pacing (RFC 9002 section 7.7): the sender may send 5/4 of the congestion window per smoothed round-trip time, and at most 12,320 bytes at once.
func TestPacing(t *testing.T) {
	random := testRandom(t, 54)
	now := time.Unix(random.Int63n(1<<32), random.Int63n(1000000000))
	var p pacer

	// take fails unless the pacer returns the expected time to wait.
	take := func(what string, size, window int, smoothedRTT, expected time.Duration) {
		t.Helper()
		if wait := p.take(size, now, window, smoothedRTT); wait != expected {
			t.Fatalf("%s: wait of %s for a packet of %d bytes, expected %s", what, wait, size, expected)
		}
	}

	// At the start: 10 packets at once. With a congestion window of 12,320 bytes and a round-trip time of 333 ms, a packet of 1232 bytes may be sent per 26.64 ms.
	for n := 0; n < 10; n++ {
		take("at the start", 1232, 12320, 333*time.Millisecond, 0)
	}
	take("at the start, packet 11", 1232, 12320, 333*time.Millisecond, 26640*time.Microsecond)
	take("a packet that waits is not counted", 1232, 12320, 333*time.Millisecond, 26640*time.Microsecond)

	now = now.Add(26640*time.Microsecond - time.Nanosecond)
	take("1 ns before", 1232, 12320, 333*time.Millisecond, time.Nanosecond)
	now = now.Add(time.Nanosecond)
	take("after the wait", 1232, 12320, 333*time.Millisecond, 0)

	// A congestion window of 24,640 bytes and a round-trip time of 20 ms: 1232 bytes per 0.8 ms.
	take("24,640 bytes per 20 ms", 1232, 24640, 20*time.Millisecond, 800*time.Microsecond)
	now = now.Add(800 * time.Microsecond)
	take("24,640 bytes per 20 ms, after the wait", 1232, 24640, 20*time.Millisecond, 0)
	take("half a packet", 616, 24640, 20*time.Millisecond, 400*time.Microsecond)
	now = now.Add(100 * time.Microsecond)
	take("half a packet, 0.1 ms later", 616, 24640, 20*time.Millisecond, 300*time.Microsecond)
	now = now.Add(300 * time.Microsecond)
	take("half a packet, after the wait", 616, 24640, 20*time.Millisecond, 0)

	// Time without a packet: 4 packets after 3.2 ms, and 10 after a time of any length.
	now = now.Add(3200 * time.Microsecond)
	for n := 0; n < 4; n++ {
		take("after 3.2 ms", 1232, 24640, 20*time.Millisecond, 0)
	}
	take("after 3.2 ms, packet 5", 1232, 24640, 20*time.Millisecond, 800*time.Microsecond)

	now = now.Add(8*time.Millisecond + time.Duration(random.Int63n(int64(time.Hour))))
	for n := 0; n < 10; n++ {
		take("after a long time", 1232, 24640, 20*time.Millisecond, 0)
	}
	take("after a long time, packet 11", 1232, 24640, 20*time.Millisecond, 800*time.Microsecond)

	// The lowest congestion window: 1232 bytes per 8 ms.
	take("2464 bytes per 20 ms", 1232, 2464, 20*time.Millisecond, 8*time.Millisecond)

	// Without a round-trip time there is no pacing.
	for n := 0; n < 100; n++ {
		take("round-trip time 0", 1232, 12320, 0, 0)
	}
}
