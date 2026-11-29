/*
File Name:  Message Encoding Get Block_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	mathrand "math/rand"
	"testing"
)

// TestGetBlockMessage checks the bytes of the Get Block messages and that decoding returns their fields.
// The request carries the control, the transfer protocol, the Peer ID of the blockchain, the Lite ID, the version of the blockchain, the count of block ranges and the block ranges.
// Not available ends after the Peer ID. Terminate carries the Lite ID. A message that ends before its last field is not decoded.
func TestGetBlockMessage(t *testing.T) {
	publicKey := make([]byte, 32)
	rand.Read(publicKey)

	liteID := testLiteID()
	transferProtocol := uint8(mathrand.Intn(256))
	version := mathrand.Uint64()

	targets := make([]BlockRange, 1+mathrand.Intn(5))
	for n := range targets {
		targets[n] = BlockRange{Offset: mathrand.Uint64(), Limit: mathrand.Uint64()}
	}
	t.Logf("transfer protocol %d, Lite ID %s, version %d, %d block ranges", transferProtocol, liteID, version, len(targets))

	header := func(control uint8) (expected []byte) {
		expected = []byte{control, transferProtocol}
		return append(expected, publicKey...)
	}

	request := append(header(0), liteID[:]...)
	request = binary.LittleEndian.AppendUint64(request, version)
	request = binary.LittleEndian.AppendUint16(request, uint16(len(targets)))
	for _, target := range targets {
		request = binary.LittleEndian.AppendUint64(request, target.Offset)
		request = binary.LittleEndian.AppendUint64(request, target.Limit)
	}

	for _, test := range []struct {
		name          string
		control       uint8
		expected      []byte
		expectLiteID  LiteID
		expectVersion uint64
		expectTargets []BlockRange
	}{
		{"request", GetBlockControlRequestStart, request, liteID, version, targets},
		{"not available", GetBlockControlNotAvailable, header(1), LiteID{}, 0, nil},
		{"terminate", GetBlockControlTerminate, append(header(2), liteID[:]...), liteID, 0, nil},
	} {
		raw, err := EncodeGetBlock(test.control, transferProtocol, publicKey, liteID, version, targets)
		if err != nil {
			t.Fatalf("%s: encoding: %v", test.name, err)
		} else if !bytes.Equal(raw, test.expected) {
			t.Fatalf("%s: message is\n%x, expected\n%x", test.name, raw, test.expected)
		}

		msg, err := DecodeGetBlock(&MessageRaw{PacketRaw: PacketRaw{Payload: raw}})
		if err != nil {
			t.Fatalf("%s: decoding: %v", test.name, err)
		}

		if msg.Control != test.control || msg.TransferProtocol != transferProtocol || !bytes.Equal(msg.BlockchainPublicKey, publicKey) || msg.LiteID != test.expectLiteID || msg.BlockchainVersion != test.expectVersion {
			t.Errorf("%s: decoded control %d, transfer protocol %d, Peer ID %x, Lite ID %s, version %d", test.name, msg.Control, msg.TransferProtocol, msg.BlockchainPublicKey, msg.LiteID, msg.BlockchainVersion)
		}
		if len(msg.TargetBlocks) != len(test.expectTargets) {
			t.Fatalf("%s: decoded %d block ranges, expected %d", test.name, len(msg.TargetBlocks), len(test.expectTargets))
		}
		for n := range test.expectTargets {
			if msg.TargetBlocks[n] != test.expectTargets[n] {
				t.Errorf("%s: decoded block range %d is %d count %d, expected %d count %d", test.name, n, msg.TargetBlocks[n].Offset, msg.TargetBlocks[n].Limit, test.expectTargets[n].Offset, test.expectTargets[n].Limit)
			}
		}

		// every size below the size of the message
		for size := 0; size < len(raw); size++ {
			if _, err := DecodeGetBlock(&MessageRaw{PacketRaw: PacketRaw{Payload: raw[:size:size]}}); err == nil {
				t.Errorf("%s: message cut to %d bytes: no error returned", test.name, size)
			}
		}
	}

	if len(request) != 52+16*len(targets) {
		t.Errorf("request of %d bytes, expected %d", len(request), 52+16*len(targets))
	}

	// A request without a block range is neither encoded nor decoded.
	if _, err := EncodeGetBlock(GetBlockControlRequestStart, transferProtocol, publicKey, liteID, version, nil); err == nil {
		t.Errorf("request without a block range: encoded")
	}

	empty := append(header(0), liteID[:]...)
	empty = binary.LittleEndian.AppendUint64(empty, version)
	empty = binary.LittleEndian.AppendUint16(empty, 0)
	if _, err := DecodeGetBlock(&MessageRaw{PacketRaw: PacketRaw{Payload: empty}}); err == nil {
		t.Errorf("request without a block range: decoded")
	}
}

// testBlock returns random data of the size with the block number and the size in the fields of a block header.
func testBlock(number uint64, size int, sizeField uint32) (block []byte) {
	block = make([]byte, size)
	rand.Read(block)
	binary.LittleEndian.PutUint64(block[104:112], number)
	binary.LittleEndian.PutUint32(block[112:116], sizeField)
	return block
}

// TestBlockTransferRead checks that the height and the blocks of a block transfer are read as they were written: each block ends at the size in its header.
// A block whose size is below the size of a block header or above the max block size is not read, and neither is one that ends early.
func TestBlockTransferRead(t *testing.T) {
	const maxBlockSize = 32768

	height := mathrand.Uint64()

	// Blocks of the smallest and of the largest size, and of random sizes between.
	sizes := []int{118, maxBlockSize}
	for n := 0; n < 5; n++ {
		sizes = append(sizes, 118+mathrand.Intn(maxBlockSize-118))
	}

	var buffer bytes.Buffer
	var blocks [][]byte

	if err := BlockTransferWriteHeight(&buffer, height); err != nil {
		t.Fatal(err)
	}
	for n, size := range sizes {
		blocks = append(blocks, testBlock(uint64(1000+n), size, uint32(size)))
		buffer.Write(blocks[n])
	}

	if buffer.Len() < 8 || binary.LittleEndian.Uint64(buffer.Bytes()[:8]) != height {
		t.Fatalf("the transfer does not start with the height in 8 bytes")
	}

	if heightRead, err := BlockTransferReadHeight(&buffer); err != nil || heightRead != height {
		t.Fatalf("height read as %d, expected %d: %v", heightRead, height, err)
	}
	for n, block := range blocks {
		data, number, err := BlockTransferReadBlock(&buffer, maxBlockSize)
		if err != nil {
			t.Fatalf("block %d of %d bytes: %v", n, len(block), err)
		} else if number != uint64(1000+n) || !bytes.Equal(data, block) {
			t.Fatalf("block %d of %d bytes: read number %d and %d bytes, or the block differs", n, len(block), number, len(data))
		}
	}
	if _, _, err := BlockTransferReadBlock(&buffer, maxBlockSize); err != io.EOF {
		t.Errorf("end of the transfer: %v, expected EOF", err)
	}

	// A block of one byte above the max block size, sent in full, is not read.
	if _, _, err := BlockTransferReadBlock(bytes.NewReader(testBlock(1, maxBlockSize+1, maxBlockSize+1)), maxBlockSize); err == nil || err.Error() != "remote block size exceeds limit" {
		t.Errorf("block of %d bytes: %v, expected remote block size exceeds limit", maxBlockSize+1, err)
	}

	// invalid size in the header
	for _, sizeField := range []uint32{0, 117, maxBlockSize + 1, 1 << 31, 1<<32 - 1} {
		if _, _, err := BlockTransferReadBlock(bytes.NewReader(testBlock(1, maxBlockSize, sizeField)), maxBlockSize); err == nil {
			t.Errorf("block with size %d in the header: read", sizeField)
		}
	}

	// A height and a block that end early: every size below the full one.
	for size := 0; size < 8; size++ {
		if _, err := BlockTransferReadHeight(bytes.NewReader(make([]byte, size))); err == nil {
			t.Errorf("height of %d bytes: read", size)
		}
	}

	block := testBlock(1, 300, 300)
	for size := 0; size < len(block); size++ {
		if _, _, err := BlockTransferReadBlock(bytes.NewReader(block[:size]), maxBlockSize); err == nil {
			t.Errorf("block of 300 bytes cut to %d bytes: read", size)
		}
	}
}
