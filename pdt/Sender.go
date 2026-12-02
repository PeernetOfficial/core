/*
File Name:  Sender.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The sender of a transfer: the side of the server. It takes the data of the transfer through Write, sends it in data packets and handles the acknowledgment packets,
as the whitepaper defines it (§ Data Packet, § Loss Detection and Congestion Control). Close marks the end of the data and returns when all data is acknowledged.

A data packet is sent when data for a full one was written, and what is left when the data was closed. A packet number is used once: the data of a data packet that is declared lost
is sent again in a data packet with a new packet number. The sender holds the data that is written and not yet acknowledged in a buffer of 1 MB; Write waits while it is full.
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

// errAckNotSent ends the transfer: an acknowledgment packet lists a packet number that was not sent.
var errAckNotSent = errors.New("acknowledgment packet: packet number that was not sent")

// SenderStats are the statistics of a sender.
type SenderStats struct {
	PacketsSent       uint64        // Count of data packets sent.
	PacketsLost       uint64        // Count of data packets declared lost.
	BytesAcknowledged uint64        // Count of bytes of data in the data packets acknowledged.
	SmoothedRTT       time.Duration // Smoothed round-trip time. 0 before the first sample.
	CongestionWindow  int           // Congestion window in bytes.
}

// Sender is the sender of a transfer. The data of the transfer is written to it, and Close ends the data.
type Sender struct {
	mutex    sync.Mutex
	writable sync.Cond        // Wakes Write and Close: data was acknowledged or the transfer ended.
	send     func(raw []byte) // Sends a data packet to the client.
	maxData  int              // Highest count of bytes of data in a data packet.
	overhead int              // Count of bytes that the packet which carries a data packet has on top of it.

	buffer       []byte    // Data written and not yet acknowledged. The byte with the offset n is at n modulo the size of the buffer.
	scratch      []byte    // Data of the data packet that is sent.
	base         uint64    // Offset of the lowest byte that is not acknowledged.
	sendOffset   uint64    // Offset of the next byte that was never sent.
	writeOffset  uint64    // Offset after the last byte written.
	lost         []segment // Data of the data packets declared lost that is to be sent again, in ascending order. Each segment is the data of one data packet.
	closed       bool      // Whether the data was closed: its size is writeOffset.
	lastInFlight int       // Count of data packets with the LAST flag that are sent and neither acknowledged nor declared lost.
	lastAcked    bool      // Whether a data packet with the LAST flag was acknowledged.
	ended        bool      // Whether the transfer ended.
	err          error     // The error the transfer ended with. Nil if all data was acknowledged.
	nextNumber   uint64    // Packet number of the next data packet.

	loss         lossDetection
	congestion   congestion
	pacer        pacer
	exempt       int         // Count of data packets that are sent next without regard to the congestion window and the pacing: 1 when a recovery period starts, 2 at a probe timeout.
	lossTimer    *time.Timer // Loss detection timer of RFC 9002.
	lossDeadline time.Time   // When the loss detection timer runs out. Zero if it is not set.
	pacingTimer  *time.Timer // Runs out when the pacing allows the next data packet.

	packetsSent       uint64
	packetsLost       uint64
	bytesAcknowledged uint64
}

// NewSender returns the sender of a transfer. packetSize is the highest size of a data packet: 1232 bytes less what the packet that carries it has on top.
// send sends a data packet to the client; it is called while the sender is locked and must not call the sender.
func NewSender(packetSize int, send func(raw []byte)) (s *Sender, err error) {
	if packetSize <= dataHeaderSize || packetSize > maxDatagramSize {
		return nil, errors.New("sender: invalid packet size")
	}

	s = &Sender{
		send:       send,
		maxData:    packetSize - dataHeaderSize,
		overhead:   maxDatagramSize - packetSize,
		scratch:    make([]byte, packetSize-dataHeaderSize),
		loss:       newLossDetection(),
		congestion: newCongestion(),
	}
	s.writable.L = &s.mutex

	return s, nil
}

// Write takes data of the transfer. It waits while the sender holds 1 MB that is not acknowledged. It returns the error of the transfer if it ended.
func (s *Sender) Write(p []byte) (n int, err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	for len(p) > 0 {
		for !s.ended && !s.closed && s.writeOffset-s.base == bufferSize {
			s.writable.Wait()
		}

		if s.ended || s.closed {
			if s.err != nil {
				return n, s.err
			}
			return n, io.ErrClosedPipe
		}

		if s.buffer == nil {
			s.buffer = make([]byte, bufferSize)
		}

		count := int(min(uint64(len(p)), bufferSize-(s.writeOffset-s.base)))
		index := s.writeOffset % bufferSize
		copied := copy(s.buffer[index:], p[:count])
		copy(s.buffer, p[copied:count])

		s.writeOffset += uint64(count)
		n += count
		p = p[count:]

		s.trySend()
	}

	return n, nil
}

// Close marks the end of the data and waits until all data is acknowledged or the transfer ended. It returns the error of the transfer if it ended before that.
func (s *Sender) Close() (err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if !s.closed && !s.ended {
		s.closed = true
		s.trySend()
	}

	for !s.ended {
		s.writable.Wait()
	}

	return s.err
}

// End ends the transfer with an error, which Write and Close return. It has no effect if the transfer ended before.
func (s *Sender) End(err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if !s.ended {
		s.end(err)
	}
}

// end ends the transfer. The error is nil if all data was acknowledged.
func (s *Sender) end(err error) error {
	s.ended, s.err = true, err
	s.buffer, s.lost, s.loss.sentPackets = nil, nil, nil
	s.writable.Broadcast()

	if s.lossTimer != nil {
		s.lossTimer.Stop()
	}
	if s.pacingTimer != nil {
		s.pacingTimer.Stop()
	}

	return err
}

// Stats returns the statistics of the sender.
func (s *Sender) Stats() (stats SenderStats) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	stats = SenderStats{PacketsSent: s.packetsSent, PacketsLost: s.packetsLost, BytesAcknowledged: s.bytesAcknowledged, CongestionWindow: s.congestion.window}
	if !s.loss.firstRTTSample.IsZero() {
		stats.SmoothedRTT = s.loss.smoothedRTT
	}

	return stats
}

// ReceiveAck handles an acknowledgment packet of the transfer. It does not block. A packet that does not decode is ignored.
// It returns an error if the acknowledgment packet ends the transfer: it lists a packet number that was not sent.
func (s *Sender) ReceiveAck(raw []byte) (err error) {
	ack, err := DecodeAck(raw)
	if err != nil {
		return nil
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.ended {
		return nil
	} else if ack.Ranges[0].Last >= s.nextNumber {
		return s.end(errAckNotSent)
	}

	// The sender is limited if no data waits for the congestion window: the acknowledgment then does not increase it (RFC 9002 section 7.8).
	_, _, _, waiting := s.next()
	now := time.Now()

	acked := s.loss.onAckReceived(ack, now)
	if len(acked) == 0 {
		return nil
	}

	if lost := s.loss.detectLost(now); len(lost) > 0 {
		s.onPacketsLost(lost, now)
	}

	for _, packet := range acked {
		s.congestion.onPacketAcked(packet, !waiting)
		s.bytesAcknowledged += packet.end - packet.start

		if packet.last {
			s.lastAcked = true
			s.lastInFlight--
		}
	}

	s.loss.probeTimeoutCount = 0

	// The lowest byte that is not acknowledged was never sent, is to be sent again or is in a data packet sent.
	s.base = s.sendOffset
	if len(s.lost) > 0 {
		s.base = s.lost[0].start
	}
	for _, packet := range s.loss.sentPackets {
		if packet.start < packet.end {
			s.base = min(s.base, packet.start)
		}
	}

	// The transfer ends when all data is acknowledged.
	if s.closed && s.lastAcked && s.base == s.writeOffset {
		s.end(nil)
		return nil
	}

	s.setLossTimer()
	s.trySend()
	s.writable.Broadcast()

	return nil
}

// onPacketsLost handles data packets that are declared lost: their data is sent again, and the congestion controller is told.
func (s *Sender) onPacketsLost(lost []sentPacket, now time.Time) {
	s.packetsLost += uint64(len(lost))

	for _, packet := range lost {
		if packet.last {
			s.lastInFlight--
		}

		// The data is added to the data to be sent again.
		if packet.start < packet.end {
			index := sort.Search(len(s.lost), func(n int) bool { return s.lost[n].start > packet.start })
			s.lost = slices.Insert(s.lost, index, segment{start: packet.start, end: packet.end})
		}
	}

	// One data packet may be sent beyond the congestion window when a recovery period starts (RFC 9002 section 7.3.2).
	if s.congestion.onPacketsLost(lost, now, s.loss.firstRTTSample, persistentCongestionThreshold*s.loss.probeTimeout()) {
		s.exempt = 1
	}
}

// next returns the data of the next data packet to send and whether it has the LAST flag. Data of data packets declared lost comes first.
// Data that was never sent follows if it fills a data packet, or what is left of it once the data was closed. A data packet without data carries the LAST flag if no other one does.
func (s *Sender) next() (start, end uint64, last, available bool) {
	if len(s.lost) > 0 {
		start, end = s.lost[0].start, s.lost[0].end
	} else if unsent := s.writeOffset - s.sendOffset; unsent >= uint64(s.maxData) || s.closed && unsent > 0 {
		start = s.sendOffset
		end = start + min(unsent, uint64(s.maxData))
	} else if s.closed && !s.lastAcked && s.lastInFlight == 0 {
		start, end = s.writeOffset, s.writeOffset
	} else {
		return 0, 0, false, false
	}

	return start, end, s.closed && end == s.writeOffset, true
}

// trySend sends data packets as long as there is data to send and the congestion window and the pacing allow it. It returns the count of data packets sent.
func (s *Sender) trySend() (count int) {
	for !s.ended {
		start, end, last, available := s.next()
		if !available {
			break
		}

		if s.exempt == 0 {
			size := dataHeaderSize + int(end-start) + s.overhead

			if s.congestion.bytesInFlight+size > s.congestion.window {
				break
			} else if wait := s.pacer.take(size, time.Now(), s.congestion.window, s.loss.smoothedRTT); wait > 0 {
				if s.pacingTimer == nil {
					s.pacingTimer = time.AfterFunc(wait, s.pacingTimeout)
				} else {
					s.pacingTimer.Reset(wait)
				}
				break
			}
		}

		s.sendPacket(start, end, last)
		count++

		if s.exempt > 0 {
			s.exempt--
		}
	}

	s.exempt = 0

	return count
}

// sendPacket sends a data packet with the data from the offset start to before the offset end.
func (s *Sender) sendPacket(start, end uint64, last bool) {
	data := s.scratch[:end-start]
	index := start % bufferSize
	copied := copy(data, s.buffer[index:])
	copy(data[copied:], s.buffer)

	raw := EncodeData(last, s.nextNumber, start, data)
	packet := sentPacket{number: s.nextNumber, timeSent: time.Now(), size: len(raw) + s.overhead, start: start, end: end, last: last}
	s.nextNumber++

	// The data is no longer waiting: it was never sent before, or it is the first of the data to be sent again.
	if end > s.sendOffset {
		s.sendOffset = end
	} else if start < end {
		s.lost = slices.Delete(s.lost, 0, 1)
	}

	if last {
		s.lastInFlight++
	}

	s.loss.onPacketSent(packet)
	s.congestion.bytesInFlight += packet.size
	s.packetsSent++
	s.setLossTimer()

	s.send(raw)
}

// setLossTimer sets the loss detection timer (SetLossDetectionTimer of RFC 9002).
func (s *Sender) setLossTimer() {
	deadline, set := s.loss.timeout()
	if !set {
		s.lossDeadline = time.Time{}
		return
	}

	s.lossDeadline = deadline

	if s.lossTimer == nil {
		s.lossTimer = time.AfterFunc(time.Until(deadline), s.lossTimeout)
	} else {
		s.lossTimer.Reset(time.Until(deadline))
	}
}

// lossTimeout is called when the loss detection timer runs out (OnLossDetectionTimeout of RFC 9002).
func (s *Sender) lossTimeout() {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	now := time.Now()
	if s.ended || s.lossDeadline.IsZero() || now.Before(s.lossDeadline) {
		return
	}

	if !s.loss.lossTime.IsZero() {
		// A data packet reached the time threshold.
		if lost := s.loss.detectLost(now); len(lost) > 0 {
			s.onPacketsLost(lost, now)
		}

		s.setLossTimer()
		s.trySend()
		return
	}

	// Probe timeout: one or two data packets are sent as probe. If there is no data to send, the probe is a data packet without data. All data was sent if it is closed, so the probe then has the LAST flag.
	s.exempt = 2
	if _, _, _, available := s.next(); !available {
		s.sendPacket(s.sendOffset, s.sendOffset, s.closed)
	}
	s.trySend()

	s.loss.probeTimeoutCount++
	s.setLossTimer()
}

// pacingTimeout is called when the pacing allows the next data packet.
func (s *Sender) pacingTimeout() {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.trySend()
}
