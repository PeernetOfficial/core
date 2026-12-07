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
	"io"
	mathrand "math/rand"
	"testing"
	"testing/iotest"
)

// TestTransferMessage checks the bytes of the Transfer messages and that decoding returns their fields.
// Every message carries the control, the transfer protocol, the file hash and the Lite ID. The request for file data and the request for the hash tree carry the offset and the limit after them.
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

	requestHashTree := binary.LittleEndian.AppendUint64(header(3), offset)
	requestHashTree = binary.LittleEndian.AppendUint64(requestHashTree, limit)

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
		{"request for the hash tree", TransferControlRequestHashTree, requestHashTree, offset, limit},
		{"control that is not defined", 4, header(4), 0, 0},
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

	if len(request) != 58 || len(requestHashTree) != 58 || len(header(1)) != 42 {
		t.Errorf("requests of %d and %d bytes, expected 58; message without data of %d bytes, expected 42", len(request), len(requestHashTree), len(header(1)))
	}
}

// TestFileTransferHeader checks the bytes of the header of a file transfer and that reading returns its fields: the size of the file at offset 0, the offset of the file data at 8 and its size at 16.
// The header is read from a reader that returns it in pieces, and nothing after it is read. A header that ends early is not read.
func TestFileTransferHeader(t *testing.T) {
	fileSize, offset, transferSize := mathrand.Uint64(), mathrand.Uint64(), mathrand.Uint64()
	t.Logf("file size %d, offset %d, size of the file data %d", fileSize, offset, transferSize)

	expected := binary.LittleEndian.AppendUint64(nil, fileSize)
	expected = binary.LittleEndian.AppendUint64(expected, offset)
	expected = binary.LittleEndian.AppendUint64(expected, transferSize)

	var buffer bytes.Buffer
	if err := FileTransferWriteHeader(&buffer, fileSize, offset, transferSize); err != nil {
		t.Fatalf("writing the header: %v", err)
	} else if !bytes.Equal(buffer.Bytes(), expected) {
		t.Fatalf("header %x, expected %x", buffer.Bytes(), expected)
	}

	// File data follows the header. The reader returns one byte per read.
	reader := bytes.NewReader(append(bytes.Clone(expected), 1, 2, 3))

	if fileSizeRead, offsetRead, transferSizeRead, err := FileTransferReadHeader(iotest.OneByteReader(reader)); err != nil {
		t.Fatalf("reading the header: %v", err)
	} else if fileSizeRead != fileSize || offsetRead != offset || transferSizeRead != transferSize {
		t.Fatalf("header read: file size %d, offset %d, size of the file data %d", fileSizeRead, offsetRead, transferSizeRead)
	} else if reader.Len() != 3 {
		t.Fatalf("%d bytes are left after the header, expected 3", reader.Len())
	}

	for size := 0; size < len(expected); size++ {
		if _, _, _, err := FileTransferReadHeader(bytes.NewReader(expected[:size])); err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Fatalf("header of %d bytes: read with the error %v", size, err)
		}
	}

	// A writer that fails, and one that takes 23 bytes of the header.
	if err := FileTransferWriteHeader(testWriter{0, io.ErrClosedPipe}, fileSize, offset, transferSize); err != io.ErrClosedPipe {
		t.Fatalf("writer that fails: the error %v returned, expected %v", err, io.ErrClosedPipe)
	} else if err = FileTransferWriteHeader(testWriter{23, nil}, fileSize, offset, transferSize); err == nil {
		t.Fatalf("writer that takes 23 bytes: no error returned")
	}
}

// testWriter is a writer that returns the count and the error.
type testWriter struct {
	n   int
	err error
}

func (writer testWriter) Write(p []byte) (n int, err error) {
	return writer.n, writer.err
}
