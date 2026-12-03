/*
File Name:  Loss Detection.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Loss detection of the sender, as the whitepaper defines it (§ Loss Detection and Congestion Control): the server acts as the sender of RFC 9002.
This file is the round-trip time estimate (RFC 9002 section 5), the detection of lost data packets by packet threshold and time threshold (section 6.1)
and the probe timeout (section 6.2). It follows the pseudocode of appendix A of the RFC with one packet number space, in which every data packet is ack-eliciting and counts as in flight.
*/

package pdt

import (
	"time"
)

// packetThreshold is kPacketThreshold of RFC 9002: a data packet is declared lost when one that was sent this many packets after it is acknowledged.
const packetThreshold = 3

// A data packet is declared lost when a later one is acknowledged and it was sent longer ago than kTimeThreshold of RFC 9002, 9/8, times the round-trip time.
const timeThresholdNumerator = 9
const timeThresholdDenominator = 8

// granularity is kGranularity of RFC 9002, the timer granularity.
const granularity = time.Millisecond

// initialRTT is kInitialRtt of RFC 9002, the round-trip time before the first sample.
const initialRTT = 333 * time.Millisecond

// probeTimeoutBackoffMax is the highest count of probe timeouts that doubles the probe timeout. It keeps the duration within its type.
const probeTimeoutBackoffMax = 20

// sentPacket is a data packet that was sent and is neither acknowledged nor declared lost.
type sentPacket struct {
	number   uint64    // Packet number
	timeSent time.Time // When it was sent
	size     int       // Count of bytes that are in flight with it: the size of the packet that carries it
	start    uint64    // Offset of its data
	end      uint64    // Offset after its data
	last     bool      // Whether it has the LAST flag
}

// lossDetection is the state of the loss detection. The names in the comments are the ones of RFC 9002 appendix A.3.
type lossDetection struct {
	latestRTT      time.Duration // latest_rtt
	smoothedRTT    time.Duration // smoothed_rtt
	rttVariation   time.Duration // rttvar
	minRTT         time.Duration // min_rtt
	firstRTTSample time.Time     // first_rtt_sample. Zero before the first sample.

	probeTimeoutCount int       // pto_count
	timeOfLastPacket  time.Time // time_of_last_ack_eliciting_packet
	largestAcked      uint64    // largest_acked_packet. Valid once an acknowledgment packet was received.
	lossTime          time.Time // loss_time. Zero if no data packet waits for the time threshold.

	sentPackets []sentPacket // sent_packets, in ascending order of the packet number
}

// newLossDetection returns the loss detection at the start of a transfer.
func newLossDetection() (l lossDetection) {
	return lossDetection{smoothedRTT: initialRTT, rttVariation: initialRTT / 2}
}

// onPacketSent records a data packet that is sent (OnPacketSent).
func (l *lossDetection) onPacketSent(packet sentPacket) {
	l.sentPackets = append(l.sentPackets, packet)
	l.timeOfLastPacket = packet.timeSent
}

// onAckReceived handles an acknowledgment packet (first part of OnAckReceived). It returns the data packets that are newly acknowledged, which are no longer among the data packets sent.
// If the highest packet number of the acknowledgment packet is newly acknowledged, the round-trip time is updated.
func (l *lossDetection) onAckReceived(ack AckPacket, now time.Time) (acked []sentPacket) {
	largest := ack.Ranges[0].Last
	if largest > l.largestAcked {
		l.largestAcked = largest
	}

	remaining := l.sentPackets[:0]
	for _, packet := range l.sentPackets {
		if rangesContain(ack.Ranges, packet.number) {
			acked = append(acked, packet)
		} else {
			remaining = append(remaining, packet)
		}
	}
	l.sentPackets = remaining

	if len(acked) > 0 && acked[len(acked)-1].number == largest {
		l.latestRTT = now.Sub(acked[len(acked)-1].timeSent)
		l.updateRTT(ack.Delay, now)
	}

	return acked
}

// rangesContain returns whether one of the ranges contains the packet number.
func rangesContain(ranges []Range, number uint64) (contained bool) {
	for _, ackRange := range ranges {
		if number >= ackRange.First && number <= ackRange.Last {
			return true
		}
	}
	return false
}

// updateRTT updates the round-trip time estimate with the latest sample and the acknowledgment delay of the acknowledgment packet (UpdateRtt).
func (l *lossDetection) updateRTT(ackDelay time.Duration, now time.Time) {
	if l.firstRTTSample.IsZero() {
		l.minRTT = l.latestRTT
		l.smoothedRTT = l.latestRTT
		l.rttVariation = l.latestRTT / 2
		l.firstRTTSample = now
		return
	}

	// min_rtt ignores the acknowledgment delay.
	l.minRTT = min(l.minRTT, l.latestRTT)

	// The acknowledgment delay is limited to the maximum acknowledgment delay and subtracted if the result is plausible.
	ackDelay = min(ackDelay, maxAckDelay)

	adjustedRTT := l.latestRTT
	if l.latestRTT >= l.minRTT+ackDelay {
		adjustedRTT = l.latestRTT - ackDelay
	}

	l.rttVariation = (3*l.rttVariation + (l.smoothedRTT - adjustedRTT).Abs()) / 4
	l.smoothedRTT = (7*l.smoothedRTT + adjustedRTT) / 8
}

// detectLost returns the data packets that are lost: sent before the highest packet number acknowledged, and either 3 or more packets before it or longer ago than the time threshold (DetectAndRemoveLostPackets).
// They are no longer among the data packets sent. If a data packet waits for the time threshold, lossTime is when it is reached.
func (l *lossDetection) detectLost(now time.Time) (lost []sentPacket) {
	l.lossTime = time.Time{}

	lossDelay := max(timeThresholdNumerator*max(l.latestRTT, l.smoothedRTT)/timeThresholdDenominator, granularity)

	// Data packets sent at or before this time are lost.
	lostSendTime := now.Add(-lossDelay)

	remaining := l.sentPackets[:0]
	for _, packet := range l.sentPackets {
		if packet.number > l.largestAcked {
			remaining = append(remaining, packet)
		} else if !packet.timeSent.After(lostSendTime) || l.largestAcked >= packet.number+packetThreshold {
			lost = append(lost, packet)
		} else {
			// The data packets are in the order in which they were sent: the first one reaches the time threshold first.
			if l.lossTime.IsZero() {
				l.lossTime = packet.timeSent.Add(lossDelay)
			}
			remaining = append(remaining, packet)
		}
	}
	l.sentPackets = remaining

	return lost
}

// probeTimeout returns the probe timeout without back-off: the time the sender waits for the acknowledgment of a data packet (RFC 9002 section 6.2.1).
func (l *lossDetection) probeTimeout() (timeout time.Duration) {
	return l.smoothedRTT + max(4*l.rttVariation, granularity) + maxAckDelay
}

// timeout returns when the loss detection timer runs out, and whether it is set (SetLossDetectionTimer):
// when a data packet reaches the time threshold, otherwise the probe timeout after the last data packet was sent, doubled with every probe timeout since the last acknowledgment.
func (l *lossDetection) timeout() (deadline time.Time, set bool) {
	if !l.lossTime.IsZero() {
		return l.lossTime, true
	} else if len(l.sentPackets) == 0 {
		return time.Time{}, false
	}

	return l.timeOfLastPacket.Add(l.probeTimeout() << min(l.probeTimeoutCount, probeTimeoutBackoffMax)), true
}
