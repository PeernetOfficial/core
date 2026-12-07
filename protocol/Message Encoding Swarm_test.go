/*
File Name:  Message Encoding Swarm_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand"
	"slices"
	"testing"
	"time"
)

// testSwarmDecode decodes the payload as Swarm message.
func testSwarmDecode(payload []byte) (*MessageSwarm, error) {
	return DecodeSwarm(&MessageRaw{PacketRaw: PacketRaw{Command: CommandSwarm, Payload: payload}})
}

// testHashes returns the given count of random file hashes.
func testHashes(count int) (hashes [][]byte) {
	for n := 0; n < count; n++ {
		hash := make([]byte, HashSize)
		rand.Read(hash)
		hashes = append(hashes, hash)
	}
	return hashes
}

// testFileRanges returns the given count of file ranges with random file hashes, offsets and sizes.
func testFileRanges(count int) (files []FileRange) {
	for _, hash := range testHashes(count) {
		files = append(files, FileRange{Hash: hash, Offset: mathrand.Uint64(), Size: mathrand.Uint64()})
	}
	return files
}

// testFileRangesRaw returns the file ranges as they are encoded in a request: the file hash, the offset and the size of each.
func testFileRangesRaw(files []FileRange) (raw []byte) {
	for _, file := range files {
		raw = append(raw, file.Hash...)
		raw = binary.LittleEndian.AppendUint64(raw, file.Offset)
		raw = binary.LittleEndian.AppendUint64(raw, file.Size)
	}
	return raw
}

// testFileRangesEqual returns whether the file ranges are the same.
func testFileRangesEqual(a, b []FileRange) bool {
	return slices.EqualFunc(a, b, func(x, y FileRange) bool {
		return bytes.Equal(x.Hash, y.Hash) && x.Offset == y.Offset && x.Size == y.Size
	})
}

// TestSwarmJoin checks the bytes of a Join against the whitepaper § Swarm, and that the blockchain record it carries is decoded and verifies.
func TestSwarmJoin(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	blockchain := testKey(t)
	now := time.Now()

	record := BlockchainRecordSign(privateKey, blockchain, 3, 0x0102030405060708, BlockchainFlagCompleteFiles|1<<7, uint32(now.Unix()))

	raw, err := EncodeSwarmJoin(&record)
	if err != nil {
		t.Fatal(err)
	}

	// The packet of a Join is 186 bytes without the randomized garbage.
	if len(raw) != 118 || PacketLengthMin+len(raw) != 186 {
		t.Fatalf("Join of %d bytes, expected 118", len(raw))
	}
	if raw[0] != 0 || !bytes.Equal(raw[1:33], blockchain) {
		t.Errorf("control %d and Peer ID of the blockchain %x", raw[0], raw[1:33])
	}
	if binary.LittleEndian.Uint64(raw[33:41]) != 3 || binary.LittleEndian.Uint64(raw[41:49]) != 0x0102030405060708 || raw[49] != 0x82 || binary.LittleEndian.Uint32(raw[50:54]) != uint32(now.Unix()) {
		t.Errorf("version, count, flags and time are % x", raw[33:54])
	}
	if !bytes.Equal(raw[54:118], record.Signature[:]) {
		t.Errorf("signature is not at byte 54")
	}

	msg, err := testSwarmDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Control != SwarmControlJoin || !msg.BlockchainPublicKey.Equal(blockchain) || !msg.Record.PublicKey.Equal(blockchain) {
		t.Errorf("control %d, blockchain %x, blockchain of the record %x", msg.Control, msg.BlockchainPublicKey, msg.Record.PublicKey)
	}
	if msg.Record.Version != record.Version || msg.Record.Count != record.Count || msg.Record.Flags != record.Flags || msg.Record.Time != record.Time || msg.Record.Signature != record.Signature {
		t.Errorf("record decoded as %+v", msg.Record)
	}
	if !BlockchainRecordValid(publicKey, &msg.Record, now) {
		t.Errorf("the blockchain record of the Join does not verify")
	}

	// A Join that is cut is not decoded. Data after the record is ignored.
	for size := 0; size < len(raw); size++ {
		if _, err := testSwarmDecode(raw[:size]); err == nil {
			t.Errorf("Join cut to %d bytes: decoded", size)
		}
	}
	if msg, err := testSwarmDecode(append(slices.Clone(raw), 1, 2, 3)); err != nil || msg.Record.Signature != record.Signature {
		t.Errorf("Join followed by 3 bytes: %v", err)
	}

	if _, err := EncodeSwarmJoin(&BlockchainRecord{PublicKey: blockchain[:31]}); err == nil {
		t.Errorf("Join with a Peer ID of 31 bytes: encoded")
	}
}

// TestSwarmLeave checks the bytes of a Leave and of Not available against the whitepaper § Swarm.
func TestSwarmLeave(t *testing.T) {
	blockchain := testKey(t)

	raw, err := EncodeSwarmLeave(blockchain, 0x6A0B0C0D)
	if err != nil {
		t.Fatal(err)
	}

	// The packet of a Leave is 105 bytes without the randomized garbage.
	if len(raw) != 37 || PacketLengthMin+len(raw) != 105 {
		t.Fatalf("Leave of %d bytes, expected 37", len(raw))
	}
	if raw[0] != 1 || !bytes.Equal(raw[1:33], blockchain) || !bytes.Equal(raw[33:37], []byte{0x0D, 0x0C, 0x0B, 0x6A}) {
		t.Errorf("Leave is % x", raw)
	}

	msg, err := testSwarmDecode(raw)
	if err != nil || msg.Control != SwarmControlLeave || !msg.BlockchainPublicKey.Equal(blockchain) || msg.LeaveTime != 0x6A0B0C0D {
		t.Fatalf("Leave decoded as %+v: %v", msg, err)
	}

	for size := 0; size < len(raw); size++ {
		if _, err := testSwarmDecode(raw[:size]); err == nil {
			t.Errorf("Leave cut to %d bytes: decoded", size)
		}
	}
	if msg, err := testSwarmDecode(append(slices.Clone(raw), 9)); err != nil || msg.LeaveTime != 0x6A0B0C0D {
		t.Errorf("Leave followed by 1 byte: %v", err)
	}

	// Not available: the packet is 101 bytes without the randomized garbage.
	raw, err = EncodeSwarmNotAvailable(blockchain)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 33 || PacketLengthMin+len(raw) != 101 || raw[0] != 4 || !bytes.Equal(raw[1:33], blockchain) {
		t.Fatalf("Not available is % x", raw)
	}
	if msg, err := testSwarmDecode(raw); err != nil || msg.Control != SwarmControlNotAvailable || !msg.BlockchainPublicKey.Equal(blockchain) {
		t.Errorf("Not available decoded as %+v: %v", msg, err)
	}
	for size := 0; size < len(raw); size++ {
		if _, err := testSwarmDecode(raw[:size]); err == nil {
			t.Errorf("Not available cut to %d bytes: decoded", size)
		}
	}

	// A message with a control that is not defined is not decoded.
	for _, control := range []byte{5, 6, 255} {
		unknown := slices.Clone(raw)
		unknown[0] = control
		if _, err := testSwarmDecode(append(unknown, make([]byte, 200)...)); err == nil {
			t.Errorf("control %d: decoded", control)
		}
	}

	if _, err := EncodeSwarmLeave(blockchain[:31], 1); err == nil {
		t.Errorf("Leave with a Peer ID of 31 bytes: encoded")
	}
	if _, err := EncodeSwarmNotAvailable(append(slices.Clone(blockchain), 0)); err == nil {
		t.Errorf("Not available with a Peer ID of 33 bytes: encoded")
	}
}

// TestSwarmRequestStored checks the bytes of a request for stored data against the whitepaper § Swarm, and the requests that are not decoded.
func TestSwarmRequestStored(t *testing.T) {
	blockchain := testKey(t)
	blocks := []BlockRange{{Offset: 0x1122334455667788, Limit: 2}, {Offset: 7, Limit: 0xA1A2A3A4A5A6A7A8}}
	files := testFileRanges(3)
	files[1].Offset, files[1].Size = 0x0102030405060708, 0xF1F2F3F4F5F6F7F8

	raw, countBlocks, countFiles, err := EncodeSwarmRequestStored(blockchain, blocks, files, SwarmPayloadMax)
	if err != nil || countBlocks != 2 || countFiles != 3 {
		t.Fatalf("request names %d block ranges and %d file ranges: %v", countBlocks, countFiles, err)
	}

	if len(raw) != 35+2*16+3*48 || raw[0] != 2 || !bytes.Equal(raw[1:33], blockchain) || binary.LittleEndian.Uint16(raw[33:35]) != 2 {
		t.Fatalf("request of %d bytes starts with % x", len(raw), raw[:35])
	}
	if binary.LittleEndian.Uint64(raw[35:43]) != 0x1122334455667788 || binary.LittleEndian.Uint64(raw[43:51]) != 2 || binary.LittleEndian.Uint64(raw[51:59]) != 7 || binary.LittleEndian.Uint64(raw[59:67]) != 0xA1A2A3A4A5A6A7A8 {
		t.Errorf("block ranges are % x", raw[35:67])
	}
	if !bytes.Equal(raw[67:], testFileRangesRaw(files)) {
		t.Errorf("the file ranges do not follow the block ranges")
	}
	if !bytes.Equal(raw[67+48:67+48+32], files[1].Hash) || binary.LittleEndian.Uint64(raw[67+48+32:67+48+40]) != 0x0102030405060708 || binary.LittleEndian.Uint64(raw[67+48+40:67+96]) != 0xF1F2F3F4F5F6F7F8 {
		t.Errorf("the second file range is % x", raw[67+48:67+96])
	}

	msg, err := testSwarmDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Control != SwarmControlRequestStored || !msg.BlockchainPublicKey.Equal(blockchain) || !slices.Equal(msg.RequestBlocks, blocks) || !testFileRangesEqual(msg.RequestFiles, files) {
		t.Errorf("request decoded as %+v", msg)
	}

	// The file hashes decoded do not share the bytes of the packet.
	packet := bytes.Clone(raw)
	if msg, err = testSwarmDecode(packet); err != nil {
		t.Fatal(err)
	}
	clear(packet[67:])
	if !testFileRangesEqual(msg.RequestFiles, files) {
		t.Errorf("the file ranges decoded change with the bytes of the packet")
	}

	// The packet of a request with one block range is 119 bytes, with one file range 151 bytes, without the randomized garbage.
	for _, test := range []struct {
		blocks, files, size, packet int
	}{{1, 0, 51, 119}, {0, 1, 83, 151}, {0, 0, 35, 103}} {
		raw, _, _, err := EncodeSwarmRequestStored(blockchain, blocks[:test.blocks], files[:test.files], SwarmPayloadMax)
		if err != nil || len(raw) != test.size || PacketLengthMin+len(raw) != test.packet {
			t.Errorf("request with %d block ranges and %d file ranges: %d bytes, expected %d: %v", test.blocks, test.files, len(raw), test.size, err)
		}

		msg, err := testSwarmDecode(raw)
		if err != nil || len(msg.RequestBlocks) != test.blocks || len(msg.RequestFiles) != test.files {
			t.Errorf("request with %d block ranges and %d file ranges: decoded as %+v: %v", test.blocks, test.files, msg, err)
		}
	}

	// A request that is cut is decoded only where it ends after the block ranges or after a file range.
	for size := 0; size < len(raw); size++ {
		_, err := testSwarmDecode(raw[:size:size])
		if valid := size >= 67 && (size-67)%48 == 0; valid != (err == nil) {
			t.Errorf("request cut to %d bytes: %v", size, err)
		}
	}

	// A count of block ranges above the ones that follow.
	more := slices.Clone(raw[:67])
	binary.LittleEndian.PutUint16(more[33:35], 3)
	if _, err := testSwarmDecode(more); err == nil {
		t.Errorf("count of 3 block ranges with 2 that follow: decoded")
	}
	binary.LittleEndian.PutUint16(more[33:35], 65535)
	if _, err := testSwarmDecode(more); err == nil {
		t.Errorf("count of 65535 block ranges with 2 that follow: decoded")
	}

	if _, _, _, err := EncodeSwarmRequestStored(blockchain[:31], blocks, files, SwarmPayloadMax); err == nil {
		t.Errorf("request with a Peer ID of 31 bytes: encoded")
	}
	if _, _, _, err := EncodeSwarmRequestStored(blockchain, nil, []FileRange{files[0], {Hash: files[1].Hash[:31]}}, SwarmPayloadMax); err == nil {
		t.Errorf("request with a file hash of 31 bytes: encoded")
	}
	if _, _, _, err := EncodeSwarmRequestStored(blockchain, blocks, files, 34); err == nil {
		t.Errorf("request with a max payload size of 34 bytes: encoded")
	}
}

// TestSwarmRequestStoredFit checks how many block ranges and file ranges a request names for a max size of its payload: block ranges first.
// A request of 508 bytes names 8 file ranges, one of 1232 bytes 23 file ranges or 70 block ranges.
func TestSwarmRequestStoredFit(t *testing.T) {
	blockchain := testKey(t)
	blocks := make([]BlockRange, 200)
	for n := range blocks {
		blocks[n] = BlockRange{Offset: uint64(n * 10), Limit: uint64(n + 1)}
	}
	files := testFileRanges(100)

	if SwarmPayloadMax != 1232-68 || SwarmPayloadMaxRelay != 1232-68-69 {
		t.Fatalf("max payload sizes %d and %d", SwarmPayloadMax, SwarmPayloadMaxRelay)
	}

	for _, test := range []struct {
		name                          string
		blocks, files                 int
		payloadMax                    int
		expectedBlocks, expectedFiles int
		expectedSize                  int
	}{
		{"packet of 508 bytes, file ranges", 0, 100, 508 - PacketLengthMin, 0, 8, 35 + 8*48},
		{"packet of 1232 bytes, file ranges", 0, 100, SwarmPayloadMax, 0, 23, 35 + 23*48},
		{"packet of 1232 bytes, block ranges", 200, 0, SwarmPayloadMax, 70, 0, 35 + 70*16},
		{"packet of 1232 bytes, both", 200, 100, SwarmPayloadMax, 70, 0, 35 + 70*16},
		{"69 block ranges", 69, 100, SwarmPayloadMax, 69, 0, 35 + 69*16},
		{"68 block ranges", 68, 100, SwarmPayloadMax, 68, 0, 35 + 68*16},
		{"67 block ranges", 67, 100, SwarmPayloadMax, 67, 1, 35 + 67*16 + 48},
		{"10 block ranges", 10, 100, SwarmPayloadMax, 10, 20, 35 + 10*16 + 20*48},
		{"all fit", 3, 4, SwarmPayloadMax, 3, 4, 35 + 3*16 + 4*48},
		{"relay, file ranges", 0, 100, SwarmPayloadMaxRelay, 0, 22, 35 + 22*48},
		{"relay, block ranges", 200, 100, SwarmPayloadMaxRelay, 66, 0, 35 + 66*16},
		{"no space", 200, 100, 35, 0, 0, 35},
		{"space for one block range less one byte", 200, 100, 35 + 15, 0, 0, 35},
		{"space for one block range", 200, 100, 35 + 16, 1, 0, 35 + 16},
		{"space for one file range less one byte", 0, 100, 35 + 47, 0, 0, 35},
		{"space for one file range", 0, 100, 35 + 48, 0, 1, 35 + 48},
		{"max payload size above a packet", 5, 5, 1 << 20, 5, 5, 35 + 5*16 + 5*48},
	} {
		raw, countBlocks, countFiles, err := EncodeSwarmRequestStored(blockchain, blocks[:test.blocks], files[:test.files], test.payloadMax)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if countBlocks != test.expectedBlocks || countFiles != test.expectedFiles || len(raw) != test.expectedSize || len(raw) > test.payloadMax {
			t.Errorf("%s: %d block ranges and %d file ranges in %d bytes, expected %d and %d in %d", test.name, countBlocks, countFiles, len(raw), test.expectedBlocks, test.expectedFiles, test.expectedSize)
		}

		msg, err := testSwarmDecode(raw)
		if err != nil || !slices.Equal(msg.RequestBlocks, blocks[:countBlocks]) || !testFileRangesEqual(msg.RequestFiles, files[:countFiles]) {
			t.Errorf("%s: decoded with %d block ranges and %d file ranges, or they differ: %v", test.name, len(msg.RequestBlocks), len(msg.RequestFiles), err)
		}
	}
}

// TestSwarmStored checks the bytes of an answer to a request for stored data against the whitepaper § Swarm, and the answers that are not decoded.
func TestSwarmStored(t *testing.T) {
	blockchain := testKey(t)
	stored := SwarmStored{
		Version: 0x0807060504030201,
		Blocks:  []BlockRange{{Offset: 5, Limit: 0x1122334455667788}, {Offset: 0xFFFFFFFFFFFFFFFF, Limit: 1}},
		Files:   [][]ByteRange{{{Offset: 0, Size: 700}, {Offset: 0xB1B2B3B4B5B6B7B8, Size: 0xC1C2C3C4C5C6C7C8}}, nil, {{Offset: 9, Size: 1}}},
	}

	raw, countBlocks, countFiles, err := EncodeSwarmStored(blockchain, &stored, SwarmPayloadMax)
	if err != nil || countBlocks != 2 || countFiles != 3 {
		t.Fatalf("answer lists %d block ranges and %d file entries: %v", countBlocks, countFiles, err)
	}

	if len(raw) != 44+2*16+(2+2*16)+2+(2+16) || raw[0] != 3 || !bytes.Equal(raw[1:33], blockchain) {
		t.Fatalf("answer of %d bytes starts with % x", len(raw), raw[:33])
	}
	if !bytes.Equal(raw[33:41], []byte{1, 2, 3, 4, 5, 6, 7, 8}) || raw[41] != 0 || binary.LittleEndian.Uint16(raw[42:44]) != 2 {
		t.Errorf("version, flags and count of block ranges are % x", raw[33:44])
	}
	if binary.LittleEndian.Uint64(raw[44:52]) != 5 || binary.LittleEndian.Uint64(raw[52:60]) != 0x1122334455667788 || binary.LittleEndian.Uint64(raw[60:68]) != 0xFFFFFFFFFFFFFFFF || binary.LittleEndian.Uint64(raw[68:76]) != 1 {
		t.Errorf("block ranges are % x", raw[44:76])
	}
	if binary.LittleEndian.Uint16(raw[76:78]) != 2 || binary.LittleEndian.Uint64(raw[78:86]) != 0 || binary.LittleEndian.Uint64(raw[86:94]) != 700 || binary.LittleEndian.Uint64(raw[94:102]) != 0xB1B2B3B4B5B6B7B8 || binary.LittleEndian.Uint64(raw[102:110]) != 0xC1C2C3C4C5C6C7C8 {
		t.Errorf("first file entry is % x", raw[76:110])
	}
	if !bytes.Equal(raw[110:112], []byte{0, 0}) || !bytes.Equal(raw[112:114], []byte{1, 0}) || binary.LittleEndian.Uint64(raw[114:122]) != 9 || binary.LittleEndian.Uint64(raw[122:130]) != 1 {
		t.Errorf("second and third file entry are % x", raw[110:])
	}

	// equal compares the file entries: an entry without byte ranges is equal whether it is nil or empty.
	equalFiles := func(a, b [][]ByteRange) bool {
		return slices.EqualFunc(a, b, func(x, y []ByteRange) bool { return slices.Equal(x, y) })
	}

	msg, err := testSwarmDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Control != SwarmControlStored || !msg.BlockchainPublicKey.Equal(blockchain) || msg.Stored.Version != stored.Version || msg.Stored.More {
		t.Errorf("answer decoded as %+v", msg)
	}
	if !slices.Equal(msg.Stored.Blocks, stored.Blocks) || !equalFiles(msg.Stored.Files, stored.Files) {
		t.Errorf("answer decoded with the block ranges %v and the file entries %v", msg.Stored.Blocks, msg.Stored.Files)
	}

	// The packet of an answer that lists nothing is 112 bytes without the randomized garbage. A block range adds 16 bytes, a file entry 2 bytes, a byte range 16 bytes.
	for _, test := range []struct {
		blocks, files, ranges, size int
	}{{0, 0, 0, 44}, {1, 0, 0, 60}, {0, 1, 0, 46}, {0, 1, 1, 62}, {0, 2, 1, 80}, {2, 2, 0, 80}} {
		answer := SwarmStored{Blocks: stored.Blocks[:test.blocks]}
		for n := 0; n < test.files; n++ {
			answer.Files = append(answer.Files, stored.Files[0][:test.ranges])
		}

		raw, _, _, err := EncodeSwarmStored(blockchain, &answer, SwarmPayloadMax)
		if err != nil || len(raw) != test.size {
			t.Errorf("answer with %d block ranges and %d file entries of %d byte ranges: %d bytes, expected %d: %v", test.blocks, test.files, test.ranges, len(raw), test.size, err)
		}
		if msg, err := testSwarmDecode(raw); err != nil || len(msg.Stored.Blocks) != test.blocks || !equalFiles(msg.Stored.Files, answer.Files) {
			t.Errorf("answer with %d block ranges and %d file entries of %d byte ranges: decoded as %+v: %v", test.blocks, test.files, test.ranges, msg, err)
		}
	}
	if PacketLengthMin+44 != 112 {
		t.Errorf("packet of an answer that lists nothing is %d bytes", PacketLengthMin+44)
	}

	// MORE is bit 0 of the flags. The other bits are ignored.
	stored.More = true
	if raw, _, _, _ = EncodeSwarmStored(blockchain, &stored, SwarmPayloadMax); raw[41] != 1 {
		t.Errorf("flags of an answer with MORE are %#x", raw[41])
	}
	for _, flags := range []byte{0x01, 0xFF, 0x03} {
		raw[41] = flags
		if msg, err := testSwarmDecode(raw); err != nil || !msg.Stored.More {
			t.Errorf("flags %#x: MORE not decoded: %v", flags, err)
		}
	}
	for _, flags := range []byte{0x00, 0xFE, 0x02} {
		raw[41] = flags
		if msg, err := testSwarmDecode(raw); err != nil || msg.Stored.More {
			t.Errorf("flags %#x: MORE decoded: %v", flags, err)
		}
	}

	// An answer that is cut is decoded only where it ends after the block ranges or after a file entry.
	for size := 0; size < len(raw); size++ {
		_, err := testSwarmDecode(raw[:size])
		if valid := size == 76 || size == 110 || size == 112; valid != (err == nil) {
			t.Errorf("answer cut to %d bytes: %v", size, err)
		}
	}

	// A count of block ranges, and a count of byte ranges, above the ones that follow.
	more := slices.Clone(raw)
	binary.LittleEndian.PutUint16(more[42:44], 6)
	if _, err := testSwarmDecode(more); err == nil {
		t.Errorf("count of 6 block ranges with 5 ranges of 16 bytes and 6 bytes that follow: decoded")
	}
	more = slices.Clone(raw)
	binary.LittleEndian.PutUint16(more[112:114], 2)
	if _, err := testSwarmDecode(more); err == nil {
		t.Errorf("count of 2 byte ranges with 1 that follows: decoded")
	}

	if _, _, _, err := EncodeSwarmStored(blockchain[:31], &stored, SwarmPayloadMax); err == nil {
		t.Errorf("answer with a Peer ID of 31 bytes: encoded")
	}
	if _, _, _, err := EncodeSwarmStored(blockchain, &stored, 43); err == nil {
		t.Errorf("answer with a max payload size of 43 bytes: encoded")
	}
}

// TestSwarmStoredFit checks an answer that does not fit: it lists the block ranges and then the file entries that fit, and sets MORE.
// A file entry that does not fit is cut to the byte ranges that fit, at least one, and is the last one listed.
// An answer of 1232 bytes holds 70 block ranges, or 62 files with one byte range each; through a relay 65 block ranges, or 58 files.
func TestSwarmStoredFit(t *testing.T) {
	blockchain := testKey(t)
	blocks := make([]BlockRange, 200)
	for n := range blocks {
		blocks[n] = BlockRange{Offset: uint64(n * 10), Limit: uint64(n + 1)}
	}

	// files returns file entries with the given counts of byte ranges.
	files := func(counts ...int) (entries [][]ByteRange) {
		for n, count := range counts {
			var ranges []ByteRange
			for m := 0; m < count; m++ {
				ranges = append(ranges, ByteRange{Offset: uint64(n*1000 + m*10), Size: uint64(m + 1)})
			}
			entries = append(entries, ranges)
		}
		return entries
	}
	// repeat returns the count repeated.
	repeat := func(count, times int) (counts []int) {
		for n := 0; n < times; n++ {
			counts = append(counts, count)
		}
		return counts
	}

	for _, test := range []struct {
		name           string
		blocks         int
		files          [][]ByteRange
		payloadMax     int
		expectedBlocks int
		expectedFiles  int
		expectedSize   int
		expectedMore   bool
	}{
		{"block ranges", 200, nil, SwarmPayloadMax, 70, 0, 44 + 70*16, true},
		{"70 block ranges", 70, nil, SwarmPayloadMax, 70, 0, 44 + 70*16, false},
		{"71 block ranges", 71, nil, SwarmPayloadMax, 70, 0, 44 + 70*16, true},
		{"files with one byte range", 0, files(repeat(1, 100)...), SwarmPayloadMax, 0, 62, 44 + 62*18, true},
		{"62 files with one byte range", 0, files(repeat(1, 62)...), SwarmPayloadMax, 0, 62, 44 + 62*18, false},
		{"relay, block ranges", 200, nil, SwarmPayloadMaxRelay, 65, 0, 44 + 65*16, true},
		{"relay, files with one byte range", 0, files(repeat(1, 100)...), SwarmPayloadMaxRelay, 0, 58, 44 + 58*18, true},
		{"files without a byte range", 0, files(repeat(0, 1000)...), SwarmPayloadMax, 0, 560, 44 + 560*2, true},
		{"block ranges, then files", 10, files(1, 0, 3, 2), SwarmPayloadMax, 10, 4, 44 + 10*16 + 4*2 + 6*16, false},
		{"block ranges fit, a file is cut to 6 byte ranges", 60, files(1, 2, 8, 0, 0), SwarmPayloadMax, 60, 3, 44 + 60*16 + 3*2 + 9*16, true},
		{"block ranges fit, no file does", 69, files(1, 0), SwarmPayloadMax, 69, 0, 44 + 69*16, true},
		{"block ranges fit, a file without a byte range does", 69, files(0, 1), SwarmPayloadMax, 69, 1, 44 + 69*16 + 2, true},
		{"block ranges do not fit, space for a file entry", 4, files(0), 44 + 3*16 + 10, 3, 0, 44 + 3*16, true},
		{"file of 69 byte ranges", 0, files(69, 1), SwarmPayloadMax, 0, 1, 44 + 2 + 69*16, true},
		{"file of 69 byte ranges and a file without one", 0, files(69, 0), SwarmPayloadMax, 0, 2, 44 + 2 + 69*16 + 2, false},
		{"file of 69 byte ranges after a block range, cut to 68", 1, files(69), SwarmPayloadMax, 1, 1, 44 + 16 + 2 + 68*16, true},
		{"file of 70 byte ranges after a file, cut to 69", 0, files(0, 70), SwarmPayloadMax, 0, 2, 44 + 2 + 2 + 69*16, true},
		{"file of 2 byte ranges after block ranges, space for one", 68, files(2), SwarmPayloadMax, 68, 1, 44 + 68*16 + 2 + 16, true},
		{"no space", 5, files(0), 44, 0, 0, 44, true},
		{"no space for a file entry", 0, files(0), 44, 0, 0, 44, true},
		{"space of one byte for a file entry", 0, files(1), 45, 0, 0, 44, true},
		{"space for a file entry less one byte", 0, files(1), 44 + 17, 0, 0, 44, true},
		{"space for a file entry with one byte range", 0, files(1), 44 + 18, 0, 1, 44 + 18, false},
		{"nothing stored", 0, nil, SwarmPayloadMax, 0, 0, 44, false},
		{"max payload size above a packet", 3, files(2, 2), 1 << 20, 3, 2, 44 + 3*16 + 2*34, false},
	} {
		stored := SwarmStored{Version: 7, Blocks: blocks[:test.blocks], Files: test.files}

		raw, countBlocks, countFiles, err := EncodeSwarmStored(blockchain, &stored, test.payloadMax)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if countBlocks != test.expectedBlocks || countFiles != test.expectedFiles || len(raw) != test.expectedSize || len(raw) > test.payloadMax {
			t.Errorf("%s: %d block ranges and %d file entries in %d bytes, expected %d and %d in %d", test.name, countBlocks, countFiles, len(raw), test.expectedBlocks, test.expectedFiles, test.expectedSize)
		}

		msg, err := testSwarmDecode(raw)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if msg.Stored.More != test.expectedMore || msg.Stored.Version != 7 {
			t.Errorf("%s: MORE %t, expected %t", test.name, msg.Stored.More, test.expectedMore)
		}
		if !slices.Equal(msg.Stored.Blocks, blocks[:countBlocks]) || len(msg.Stored.Files) != countFiles {
			t.Errorf("%s: decoded with %d block ranges and %d file entries", test.name, len(msg.Stored.Blocks), len(msg.Stored.Files))
			continue
		}
		// The last file entry may be cut to its first byte ranges, at least one, if MORE is set. Its count of byte ranges follows from the size of the answer.
		for n, ranges := range msg.Stored.Files {
			cut := test.expectedMore && n == countFiles-1 && len(ranges) > 0 && len(ranges) < len(test.files[n])
			if !slices.Equal(ranges, test.files[n]) && !(cut && slices.Equal(ranges, test.files[n][:len(ranges)])) {
				t.Errorf("%s: file entry %d decoded with %d byte ranges, expected %d", test.name, n, len(ranges), len(test.files[n]))
			}
		}
	}

	// A file entry that does not fit is cut to the byte ranges that fit: 69 in a packet of 1232 bytes that lists nothing else.
	// It is the last one listed, and MORE is set.
	for _, entries := range [][][]ByteRange{files(70), files(70, 0), files(300, 1)} {
		raw, countBlocks, countFiles, err := EncodeSwarmStored(blockchain, &SwarmStored{Files: entries}, SwarmPayloadMax)
		if err != nil || countBlocks != 0 || countFiles != 1 || len(raw) != 44+2+69*16 {
			t.Fatalf("file of %d byte ranges: %d file entries in %d bytes: %v", len(entries[0]), countFiles, len(raw), err)
		}
		if msg, err := testSwarmDecode(raw); err != nil || len(msg.Stored.Files) != 1 || !slices.Equal(msg.Stored.Files[0], entries[0][:69]) || !msg.Stored.More {
			t.Errorf("file of %d byte ranges: decoded as %+v: %v", len(entries[0]), msg, err)
		}
	}

	// An entry is cut to at least one byte range: with less space the answer lists no file entry.
	for space, expected := range map[int]int{2 + 15: 0, 2 + 16: 1, 2 + 31: 1, 2 + 32: 2} {
		raw, _, countFiles, err := EncodeSwarmStored(blockchain, &SwarmStored{Files: files(3)}, 44+space)
		if err != nil || countFiles != min(expected, 1) || len(raw) != 44+min(expected, 1)*2+expected*16 {
			t.Fatalf("file of 3 byte ranges in a space of %d bytes: %d file entries in %d bytes: %v", space, countFiles, len(raw), err)
		}
		if msg, err := testSwarmDecode(raw); err != nil || !msg.Stored.More || len(msg.Stored.Files) != countFiles || countFiles == 1 && len(msg.Stored.Files[0]) != expected {
			t.Errorf("file of 3 byte ranges in a space of %d bytes: decoded as %+v: %v", space, msg, err)
		}
	}
}
