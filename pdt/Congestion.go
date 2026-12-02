/*
File Name:  Congestion.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Congestion control of the sender, as the whitepaper defines it (§ Loss Detection and Congestion Control): the server acts as the sender of RFC 9002.
This file is the congestion controller of RFC 9002 section 7 (NewReno: slow start, recovery, congestion avoidance, persistent congestion) and the pacing of section 7.7.
It follows the pseudocode of appendix B of the RFC. Explicit Congestion Notification is not used.
*/

package pdt

import (
	"math"
	"time"
)

// maxDatagramSize is the maximum datagram size: the packet that carries a data packet does not exceed it.
const maxDatagramSize = 1232

// initialWindow is kInitialWindow of RFC 9002, the congestion window at the start of a transfer: 10 times the maximum datagram size.
const initialWindow = 10 * maxDatagramSize

// minimumWindow is kMinimumWindow of RFC 9002, the lowest congestion window: 2 times the maximum datagram size.
const minimumWindow = 2 * maxDatagramSize

// persistentCongestionThreshold is kPersistentCongestionThreshold of RFC 9002: persistent congestion is established when all data packets sent over more than this many probe timeouts are lost.
const persistentCongestionThreshold = 3

// The pacing rate is the congestion window per smoothed round-trip time, times N of RFC 9002 section 7.7: 5/4.
const pacingRateNumerator = 5
const pacingRateDenominator = 4

// congestion is the state of the congestion controller. The names in the comments are the ones of RFC 9002 appendix B.2.
type congestion struct {
	window        int       // congestion_window
	bytesInFlight int       // bytes_in_flight
	ssthresh      int       // ssthresh
	recoveryStart time.Time // congestion_recovery_start_time. Zero outside a recovery period.
}

// newCongestion returns the congestion controller at the start of a transfer: slow start with the initial window.
func newCongestion() (c congestion) {
	return congestion{window: initialWindow, ssthresh: math.MaxInt}
}

// inRecovery returns whether a data packet sent at the time was sent before the current recovery period started (InCongestionRecovery).
func (c *congestion) inRecovery(sentTime time.Time) (inRecovery bool) {
	return !sentTime.After(c.recoveryStart)
}

// onPacketAcked handles a data packet that is acknowledged (OnPacketAcked). The congestion window grows by its size in slow start, and by one maximum datagram size per congestion window acknowledged in congestion avoidance.
// It does not grow in a recovery period, and not if the sender is limited: it had no data to send, so the congestion window was not what held it back.
func (c *congestion) onPacketAcked(packet sentPacket, limited bool) {
	c.bytesInFlight -= packet.size

	if limited || c.inRecovery(packet.timeSent) {
		return
	}

	if c.window < c.ssthresh {
		c.window += packet.size
	} else {
		c.window += maxDatagramSize * packet.size / c.window
	}
}

// onCongestionEvent starts a recovery period, unless the data packet lost was sent before the current one started (OnCongestionEvent). The congestion window is halved.
// It returns whether a recovery period started.
func (c *congestion) onCongestionEvent(sentTime, now time.Time) (started bool) {
	if c.inRecovery(sentTime) {
		return false
	}

	c.recoveryStart = now
	c.ssthresh = c.window / 2
	c.window = max(c.ssthresh, minimumWindow)

	return true
}

// onPacketsLost handles data packets that are declared lost, in ascending order of the packet number (OnPacketsLost). It returns whether a recovery period started.
// firstRTTSample is when the first round-trip time sample was taken, zero if none was. If the data packets lost that were sent after it establish persistent congestion over the duration, the congestion window is set to the minimum.
func (c *congestion) onPacketsLost(lost []sentPacket, now, firstRTTSample time.Time, duration time.Duration) (started bool) {
	for _, packet := range lost {
		c.bytesInFlight -= packet.size
	}

	// The data packet lost that was sent last is the last one of the list.
	started = c.onCongestionEvent(lost[len(lost)-1].timeSent, now)

	if firstRTTSample.IsZero() {
		return started
	}

	for len(lost) > 0 && !lost[0].timeSent.After(firstRTTSample) {
		lost = lost[1:]
	}

	if inPersistentCongestion(lost, duration) {
		c.window = minimumWindow
		c.recoveryStart = time.Time{}
	}

	return started
}

// inPersistentCongestion returns whether the data packets lost, in ascending order of the packet number, establish persistent congestion (RFC 9002 section 7.6.2):
// two of them were sent longer apart than the duration, and no data packet sent between the two was acknowledged.
// A packet number between two of them that is not in the list counts as acknowledged; it may have been declared lost before, in which case persistent congestion is established later or not at all.
func inPersistentCongestion(lost []sentPacket, duration time.Duration) (persistent bool) {
	first := 0

	for n := 1; n <= len(lost); n++ {
		if n == len(lost) || lost[n].number != lost[n-1].number+1 {
			if lost[n-1].timeSent.Sub(lost[first].timeSent) > duration {
				return true
			}
			first = n
		}
	}

	return false
}

// pacer spreads the data packets over time (RFC 9002 section 7.7). The pacing rate allows a count of bytes per time; a time that passes without a packet is kept
// for a burst of at most the initial window.
type pacer struct {
	used time.Time // The time up to which the packets sent have used the pacing rate
}

// pacingInterval returns the time in which the pacing rate allows the count of bytes.
func pacingInterval(size, window int, smoothedRTT time.Duration) (interval time.Duration) {
	return time.Duration(int64(size) * pacingRateDenominator * int64(smoothedRTT) / (pacingRateNumerator * int64(window)))
}

// take returns how long the sender waits before it sends a packet of the size. If it is 0, the packet may be sent now and is counted as sent.
func (p *pacer) take(size int, now time.Time, window int, smoothedRTT time.Duration) (wait time.Duration) {
	start := now.Add(-pacingInterval(initialWindow, window, smoothedRTT))
	if p.used.After(start) {
		start = p.used
	}

	end := start.Add(pacingInterval(size, window, smoothedRTT))
	if end.After(now) {
		return end.Sub(now)
	}

	p.used = end

	return 0
}
