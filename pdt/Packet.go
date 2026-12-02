/*
File Name:  Packet.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Packets of the Peernet Data Transfer protocol (PDT), as the whitepaper defines them (§ Data Packet, § Acknowledgment Packet).
The server sends the data of a transfer in data packets, and the client confirms the data packets it received in acknowledgment packets.
A lite packet from the server to the client is a data packet; a lite packet from the client to the server is an acknowledgment packet.

Data packet:
Offset  Size   Info
0       1      Flags. Bit 0: LAST, the data of the transfer ends with this packet. Bits 1-7 are 0.
1       8      Packet number
9       8      Offset of the data within the data of the transfer
17      ?      Data. Its size follows from the size of the lite packet.

Acknowledgment packet:
Offset  Size   Info
0       4      Acknowledgment delay in microseconds: the time from the receipt of the data packet with the highest packet number to the sending of this packet.
4       16*n   Ranges of packet numbers received. Each is the first and the last packet number of the range, 8 bytes each.

An acknowledgment packet has 1 to 16 ranges. The first range contains the highest packet number received. The ranges that follow are the next lower ones, in descending order.
*/

package pdt

import (
	"encoding/binary"
	"errors"
	"math"
	"time"
)

// dataHeaderSize is the size of the header of a data packet: flags, packet number and offset.
const dataHeaderSize = 17

// flagLast is bit 0 of the flags of a data packet: the data of the transfer ends with this packet.
const flagLast = 1 << 0

// ackRangesMax is the highest count of ranges in an acknowledgment packet.
const ackRangesMax = 16

// Size of the acknowledgment delay and of one range in an acknowledgment packet.
const ackDelaySize = 4
const ackRangeSize = 16

// DataPacket is a decoded data packet.
type DataPacket struct {
	Last         bool   // LAST flag: the data of the transfer ends with this packet.
	PacketNumber uint64 // Packet number
	Offset       uint64 // Offset of the data within the data of the transfer
	Data         []byte // Data
}

// Range is a range of packet numbers received, from First to Last, both included.
type Range struct {
	First uint64 // First packet number of the range
	Last  uint64 // Last packet number of the range
}

// AckPacket is a decoded acknowledgment packet.
type AckPacket struct {
	Delay  time.Duration // Acknowledgment delay: the time from the receipt of the data packet with the highest packet number to the sending of the acknowledgment packet.
	Ranges []Range       // Ranges of packet numbers received. The first one contains the highest packet number received, the ranges that follow are the next lower ones.
}

// EncodeData encodes a data packet.
func EncodeData(last bool, packetNumber, offset uint64, data []byte) (raw []byte) {
	raw = make([]byte, dataHeaderSize+len(data))

	if last {
		raw[0] = flagLast
	}
	binary.LittleEndian.PutUint64(raw[1:9], packetNumber)
	binary.LittleEndian.PutUint64(raw[9:17], offset)
	copy(raw[dataHeaderSize:], data)

	return raw
}

// DecodeData decodes a data packet. Bits 1 to 7 of the flags are ignored. The data returned is a slice of raw.
func DecodeData(raw []byte) (packet DataPacket, err error) {
	if len(raw) < dataHeaderSize {
		return packet, errors.New("data packet: invalid minimum length")
	}

	packet.Last = raw[0]&flagLast != 0
	packet.PacketNumber = binary.LittleEndian.Uint64(raw[1:9])
	packet.Offset = binary.LittleEndian.Uint64(raw[9:17])
	packet.Data = raw[dataHeaderSize:]

	return packet, nil
}

// EncodeAck encodes an acknowledgment packet. A delay above what the field holds (about 71 minutes) is encoded as its highest value, a delay below 0 as 0.
func EncodeAck(delay time.Duration, ranges []Range) (raw []byte, err error) {
	if len(ranges) < 1 || len(ranges) > ackRangesMax {
		return nil, errors.New("acknowledgment packet: invalid count of ranges")
	} else if err = validateRanges(ranges); err != nil {
		return nil, err
	}

	microseconds := max(delay.Microseconds(), 0)
	microseconds = min(microseconds, math.MaxUint32)

	raw = make([]byte, ackDelaySize+len(ranges)*ackRangeSize)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(microseconds))

	for n, ackRange := range ranges {
		index := ackDelaySize + n*ackRangeSize
		binary.LittleEndian.PutUint64(raw[index:index+8], ackRange.First)
		binary.LittleEndian.PutUint64(raw[index+8:index+16], ackRange.Last)
	}

	return raw, nil
}

// DecodeAck decodes an acknowledgment packet.
func DecodeAck(raw []byte) (packet AckPacket, err error) {
	count := (len(raw) - ackDelaySize) / ackRangeSize
	if count < 1 || count > ackRangesMax || len(raw) != ackDelaySize+count*ackRangeSize {
		return packet, errors.New("acknowledgment packet: invalid length")
	}

	packet.Delay = time.Duration(binary.LittleEndian.Uint32(raw[0:4])) * time.Microsecond
	packet.Ranges = make([]Range, count)

	for n := range packet.Ranges {
		index := ackDelaySize + n*ackRangeSize
		packet.Ranges[n].First = binary.LittleEndian.Uint64(raw[index : index+8])
		packet.Ranges[n].Last = binary.LittleEndian.Uint64(raw[index+8 : index+16])
	}

	if err = validateRanges(packet.Ranges); err != nil {
		return AckPacket{}, err
	}

	return packet, nil
}

// validateRanges checks the ranges of an acknowledgment packet: each has its first packet number at or below its last one,
// and every range after the first one is below the range before it.
func validateRanges(ranges []Range) (err error) {
	for n, ackRange := range ranges {
		if ackRange.First > ackRange.Last {
			return errors.New("acknowledgment packet: range with first packet number above the last")
		} else if n > 0 && ackRange.Last >= ranges[n-1].First {
			return errors.New("acknowledgment packet: ranges not in descending order")
		}
	}

	return nil
}
