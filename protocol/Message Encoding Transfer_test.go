/*
File Name:  Message Encoding Transfer_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand"
	"testing"
)

// TestTransferMessage checks the bytes of the Transfer messages and that decoding returns their fields.
// Every message carries the control, the transfer protocol, the file hash and the Lite ID. The request carries the offset and the limit after them.
// A message that ends before its last field is not decoded.
func TestTransferMessage(t *testing.T) {
	hash := make([]byte, HashSize)
	rand.Read(hash)

	liteID := testLiteID()
	transferProtocol := uint8(mathrand.Intn(256))
	offset, limit := mathrand.Uint64(), mathrand.Uint64()
	t.Logf("transfer protocol %d, Lite ID %s, offset %d, limit %d", transferProtocol, liteID, offset, limit)

	header := func(control uint8) (expected []byte) {
		expected = []byte{control, transferProtocol}
		expected = append(expected, hash...)
		return append(expected, liteID[:]...)
	}

	request := binary.LittleEndian.AppendUint64(header(0), offset)
	request = binary.LittleEndian.AppendUint64(request, limit)

	for _, test := range []struct {
		name         string
		control      uint8
		expected     []byte
		expectOffset uint64
		expectLimit  uint64
	}{
		{"request", TransferControlRequestStart, request, offset, limit},
		{"not available", TransferControlNotAvailable, header(1), 0, 0},
		{"terminate", TransferControlTerminate, header(2), 0, 0},
	} {
		raw, err := EncodeTransfer(test.control, transferProtocol, hash, liteID, offset, limit)
		if err != nil {
			t.Fatalf("%s: encoding: %v", test.name, err)
		} else if !bytes.Equal(raw, test.expected) {
			t.Fatalf("%s: message is\n%x, expected\n%x", test.name, raw, test.expected)
		}

		msg, err := DecodeTransfer(&MessageRaw{PacketRaw: PacketRaw{Payload: raw}})
		if err != nil {
			t.Fatalf("%s: decoding: %v", test.name, err)
		}
		if msg.Control != test.control || msg.TransferProtocol != transferProtocol || !bytes.Equal(msg.Hash, hash) || msg.LiteID != liteID || msg.Offset != test.expectOffset || msg.Limit != test.expectLimit {
			t.Errorf("%s: decoded control %d, transfer protocol %d, hash %x, Lite ID %s, offset %d, limit %d", test.name, msg.Control, msg.TransferProtocol, msg.Hash, msg.LiteID, msg.Offset, msg.Limit)
		}

		// every size below the size of the message
		for size := 0; size < len(raw); size++ {
			if _, err := DecodeTransfer(&MessageRaw{PacketRaw: PacketRaw{Payload: raw[:size:size]}}); err == nil {
				t.Errorf("%s: message cut to %d bytes: no error returned", test.name, size)
			}
		}
	}

	if len(request) != 58 || len(header(1)) != 42 {
		t.Errorf("request of %d bytes, expected 58; message without data of %d bytes, expected 42", len(request), len(header(1)))
	}
}
