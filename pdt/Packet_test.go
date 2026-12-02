/*
File Name:  Packet_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package pdt

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand"
	"slices"
	"testing"
	"time"
)

// testSeed is the seed of every random choice of the tests. It is random in each run and logged by every test that uses it. Set it here to repeat a run.
var testSeed = time.Now().UnixNano()

// testRandom returns the random generator of a test and logs the seed. Each test uses a stream of its own.
func testRandom(t *testing.T, stream int64) *rand.Rand {
	t.Logf("seed %d", testSeed)
	return rand.New(rand.NewSource(testSeed + stream))
}

// testRanges returns count ranges in descending order, the first one ending at highest. With gapMin 1 there is at least one packet number between two ranges, with 0 a range may start right below the one before it.
func testRanges(random *rand.Rand, count int, highest, gapMin uint64) (ranges []Range) {
	last := highest
	for n := 0; n < count; n++ {
		first := last - uint64(random.Intn(1000))
		ranges = append(ranges, Range{First: first, Last: last})
		last = first - 1 - gapMin - uint64(random.Intn(1000))
	}
	return ranges
}

// testAckRaw returns the bytes of an acknowledgment packet as the whitepaper defines them, without any check of the ranges.
func testAckRaw(delayMicroseconds uint32, ranges []Range) (raw []byte) {
	raw = binary.LittleEndian.AppendUint32(nil, delayMicroseconds)
	for _, ackRange := range ranges {
		raw = binary.LittleEndian.AppendUint64(raw, ackRange.First)
		raw = binary.LittleEndian.AppendUint64(raw, ackRange.Last)
	}
	return raw
}

// TestDataPacket checks the bytes of a data packet and that decoding returns its fields: the flags at offset 0, the packet number at 1, the offset at 9 and the data at 17.
// The data may have 0 bytes. Bits 1 to 7 of the flags are ignored. A packet that ends before the data starts is not decoded.
func TestDataPacket(t *testing.T) {
	random := testRandom(t, 1)

	for _, test := range []struct {
		name     string
		last     bool
		dataSize int
	}{
		{"data", false, 1 + random.Intn(1179)},
		{"data with LAST", true, 1 + random.Intn(1179)},
		{"no data", false, 0},
		{"no data with LAST", true, 0},
	} {
		packetNumber, offset := random.Uint64(), random.Uint64()
		data := make([]byte, test.dataSize)
		random.Read(data)

		expected := []byte{0}
		if test.last {
			expected[0] = 1
		}
		expected = binary.LittleEndian.AppendUint64(expected, packetNumber)
		expected = binary.LittleEndian.AppendUint64(expected, offset)
		expected = append(expected, data...)

		raw := EncodeData(test.last, packetNumber, offset, data)
		if !bytes.Equal(raw, expected) {
			t.Fatalf("%s: packet is\n%x, expected\n%x", test.name, raw, expected)
		}

		// Every value of bits 1 to 7 of the flags decodes to the same packet.
		for bits := 0; bits < 128; bits++ {
			raw[0] = expected[0] | uint8(bits<<1)

			packet, err := DecodeData(raw)
			if err != nil {
				t.Fatalf("%s, flags %#x: decoding: %v", test.name, raw[0], err)
			}
			if packet.Last != test.last || packet.PacketNumber != packetNumber || packet.Offset != offset || !bytes.Equal(packet.Data, data) {
				t.Fatalf("%s, flags %#x: decoded LAST %t, packet number %d, offset %d, %d bytes of data. Expected LAST %t, packet number %d, offset %d, %d bytes of data.", test.name, raw[0], packet.Last, packet.PacketNumber, packet.Offset, len(packet.Data), test.last, packetNumber, offset, len(data))
			}
		}

		// A packet below 17 bytes is not decoded.
		for size := 0; size < 17; size++ {
			if _, err := DecodeData(raw[:size:size]); err == nil {
				t.Fatalf("%s: a packet of %d bytes was decoded", test.name, size)
			}
		}
	}
}

// TestAckPacket checks the bytes of an acknowledgment packet and that decoding returns its fields: the acknowledgment delay in microseconds at offset 0 and the ranges from offset 4, each with its first and its last packet number.
// It has 1 to 16 ranges. A packet of any other size is not decoded.
func TestAckPacket(t *testing.T) {
	random := testRandom(t, 2)

	for count := 1; count <= 16; count++ {
		delay := random.Uint32()
		ranges := testRanges(random, count, math.MaxUint64-uint64(random.Int63()), uint64(random.Intn(2)))
		expected := testAckRaw(delay, ranges)

		if len(expected) != 4+16*count {
			t.Fatalf("%d ranges: the expected packet has %d bytes", count, len(expected))
		}

		raw, err := EncodeAck(time.Duration(delay)*time.Microsecond, ranges)
		if err != nil {
			t.Fatalf("%d ranges: encoding: %v", count, err)
		} else if !bytes.Equal(raw, expected) {
			t.Fatalf("%d ranges: packet is\n%x, expected\n%x", count, raw, expected)
		}

		packet, err := DecodeAck(raw)
		if err != nil {
			t.Fatalf("%d ranges: decoding: %v", count, err)
		}
		if packet.Delay != time.Duration(delay)*time.Microsecond || !slices.Equal(packet.Ranges, ranges) {
			t.Fatalf("%d ranges: decoded delay %s and ranges %v, expected delay %d microseconds and ranges %v", count, packet.Delay, packet.Ranges, delay, ranges)
		}
	}

	// The bytes of 17 valid ranges, cut to every size: a packet is decoded only if it holds 1 to 16 whole ranges.
	ranges := testRanges(random, 17, math.MaxUint64-uint64(random.Int63()), 1)
	raw := testAckRaw(random.Uint32(), ranges)

	for size := 0; size <= len(raw); size++ {
		count := (size - 4) / 16
		valid := size >= 4 && (size-4)%16 == 0 && count >= 1 && count <= 16

		packet, err := DecodeAck(raw[:size:size])
		if valid && err != nil {
			t.Fatalf("a packet of %d bytes: decoding: %v", size, err)
		} else if valid && !slices.Equal(packet.Ranges, ranges[:count]) {
			t.Fatalf("a packet of %d bytes: decoded ranges %v, expected %v", size, packet.Ranges, ranges[:count])
		} else if !valid && err == nil {
			t.Fatalf("a packet of %d bytes was decoded", size)
		}
	}

	// 0 and 17 ranges are not encoded.
	for _, count := range []int{0, 17} {
		if _, err := EncodeAck(0, ranges[:count]); err == nil {
			t.Fatalf("%d ranges were encoded", count)
		}
	}
}

// TestAckPacketRanges checks which ranges an acknowledgment packet may carry: the first packet number of a range is at or below its last one, and every range after the first one is below the range before it.
// A packet with other ranges is neither encoded nor decoded.
func TestAckPacketRanges(t *testing.T) {
	random := testRandom(t, 3)

	// A packet number above 2000 and below the highest one, so that every range of a case stays within the packet numbers.
	base := 2000 + uint64(random.Int63())
	t.Logf("base %d", base)

	for _, test := range []struct {
		name   string
		ranges []Range
		valid  bool
	}{
		{"one packet number", []Range{{base, base}}, true},
		{"packet number 0", []Range{{0, 0}}, true},
		{"all packet numbers", []Range{{0, math.MaxUint64}}, true},
		{"highest and lowest packet number", []Range{{math.MaxUint64, math.MaxUint64}, {base, base + 5}, {0, 0}}, true},
		{"one packet number between two ranges", []Range{{base + 10, base + 20}, {base, base + 8}}, true},
		{"a range that ends right below the one before it", []Range{{base + 10, base + 20}, {base, base + 9}}, true},
		{"first above last", []Range{{base + 1, base}}, false},
		{"first above last in the second range", []Range{{base + 10, base + 20}, {base + 5, base + 4}}, false},
		{"first above last in the last of 16 ranges", append(testRanges(random, 15, base+1_000_000, 1), Range{base + 1, base}), false},
		{"ascending order", []Range{{base, base + 8}, {base + 10, base + 20}}, false},
		{"the same range twice", []Range{{base, base + 8}, {base, base + 8}}, false},
		{"a range that ends at the first packet number of the one before it", []Range{{base + 10, base + 20}, {base, base + 10}}, false},
		{"a range within the one before it", []Range{{base + 10, base + 20}, {base + 12, base + 14}}, false},
		{"the third range above the second", []Range{{base + 100, base + 200}, {base, base + 8}, {base + 10, base + 20}}, false},
	} {
		raw, err := EncodeAck(0, test.ranges)
		if test.valid && err != nil {
			t.Fatalf("%s: encoding %v: %v", test.name, test.ranges, err)
		} else if !test.valid && err == nil {
			t.Fatalf("%s: %v was encoded as %x", test.name, test.ranges, raw)
		}

		packet, err := DecodeAck(testAckRaw(0, test.ranges))
		if test.valid && err != nil {
			t.Fatalf("%s: decoding %v: %v", test.name, test.ranges, err)
		} else if test.valid && !slices.Equal(packet.Ranges, test.ranges) {
			t.Fatalf("%s: decoded ranges %v, expected %v", test.name, packet.Ranges, test.ranges)
		} else if !test.valid && err == nil {
			t.Fatalf("%s: %v was decoded", test.name, test.ranges)
		}
	}
}

// TestAckPacketDelay checks the acknowledgment delay: it is encoded in microseconds, and a delay above what the 4 bytes hold is encoded as their highest value.
func TestAckPacketDelay(t *testing.T) {
	for _, test := range []struct {
		delay        time.Duration
		microseconds uint32
	}{
		{0, 0},
		{999 * time.Nanosecond, 0},
		{time.Microsecond, 1},
		{25 * time.Millisecond, 25000},
		{30 * time.Second, 30_000_000},
		{math.MaxUint32 * time.Microsecond, math.MaxUint32},
		{(math.MaxUint32 + 1) * time.Microsecond, math.MaxUint32},
		{24 * time.Hour, math.MaxUint32},
		{-time.Second, 0},
	} {
		raw, err := EncodeAck(test.delay, []Range{{0, 0}})
		if err != nil {
			t.Fatalf("delay %s: encoding: %v", test.delay, err)
		}
		if microseconds := binary.LittleEndian.Uint32(raw[0:4]); microseconds != test.microseconds {
			t.Fatalf("delay %s: encoded as %d microseconds, expected %d", test.delay, microseconds, test.microseconds)
		}

		packet, err := DecodeAck(raw)
		if err != nil {
			t.Fatalf("delay %s: decoding: %v", test.delay, err)
		} else if packet.Delay != time.Duration(test.microseconds)*time.Microsecond {
			t.Fatalf("delay %s: decoded as %s, expected %d microseconds", test.delay, packet.Delay, test.microseconds)
		}
	}
}
