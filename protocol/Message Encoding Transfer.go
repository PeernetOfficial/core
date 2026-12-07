/*
File Name:  Message Encoding Transfer.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Transfer message encoding:
Offset  Size   Info
0       1      Control
1       1      Transfer Protocol
2       32     File Hash
34      8      Lite ID of the transfer. It identifies the lite packets of the transfer.

Control = 0: Request Start
42      8      Offset to start reading in the file
50      8      Limit of bytes to read at the offset

Control = 3: Request hash tree
42      8      Offset to start reading in the encoded hash tree of the file
50      8      Limit of bytes to read at the offset

The file data and the hash tree are sent in lite packets.

*/

package protocol

import (
	"encoding/binary"
	"errors"
)

// MessageTransfer is the decoded transfer message.
// It is sent to initiate the transfer of file data or of the hash tree of a file. The file data and the hash tree are sent in lite packets.
type MessageTransfer struct {
	*MessageRaw             // Underlying raw message.
	Control          uint8  // Control. See TransferControlX.
	TransferProtocol uint8  // Transfer protocol: 0 = PDT
	Hash             []byte // Hash of the file to transfer.
	LiteID           LiteID // Lite ID of the transfer. It identifies the lite packets of the transfer.
	Offset           uint64 // Offset to start reading at. Only TransferControlRequestStart and TransferControlRequestHashTree.
	Limit            uint64 // Limit (count of bytes) to read starting at the offset. Only TransferControlRequestStart and TransferControlRequestHashTree.
}

const (
	TransferControlRequestStart = 0 // Request start transfer of file. Data at byte 42 is the offset and the limit to read, each 8 bytes.
	TransferControlNotAvailable = 1 // Requested file not available
	TransferControlTerminate    = 2 // Terminate

	// Request the hash tree of the file. Data at byte 42 is the offset and the limit to read, each 8 bytes. They count bytes of the encoded hash tree.
	TransferControlRequestHashTree = 3
)

// transferIsRequest returns whether a Transfer message with the control is a request, which has the offset and the limit.
func transferIsRequest(control uint8) bool {
	return control == TransferControlRequestStart || control == TransferControlRequestHashTree
}

const (
	TransferProtocolPDT = 0 // PDT in lite packets.
)

// Size of a Transfer message up to the Lite ID, and of one that requests a transfer.
const transferPayloadHeaderSize = 34 + LiteIDSize
const transferRequestSize = transferPayloadHeaderSize + 16

// DecodeTransfer decodes a transfer message
func DecodeTransfer(msg *MessageRaw) (result *MessageTransfer, err error) {
	if len(msg.Payload) < transferPayloadHeaderSize {
		return nil, errors.New("transfer: invalid minimum length")
	}

	result = &MessageTransfer{
		MessageRaw: msg,
		Hash:       make([]byte, HashSize),
	}

	result.Control = msg.Payload[0]
	result.TransferProtocol = msg.Payload[1]
	copy(result.Hash, msg.Payload[2:2+HashSize])
	copy(result.LiteID[:], msg.Payload[34:34+LiteIDSize])

	if transferIsRequest(result.Control) {
		// Offset and Limit must be provided after the header.
		if len(msg.Payload) < transferRequestSize {
			return nil, errors.New("transfer: invalid minimum length")
		}

		result.Offset = binary.LittleEndian.Uint64(msg.Payload[42 : 42+8])
		result.Limit = binary.LittleEndian.Uint64(msg.Payload[50 : 50+8])
	}

	return result, nil
}

// TransferMaxEmbedSizeLite is the max size of the data of the transfer protocol in a lite packet, to be used as MaxPacketSize limit in the transfer protocol.
// This value is chosen as the lowest denominator of different environments (IPv4, IPv6, Ethernet, Internet) for safe transfer, not for highest performance.
// The caller may send bigger payloads but may risk that data packets are simply dropped and never arrive. A MTU negotiation or detection could pimp that.
const TransferMaxEmbedSizeLite = internetSafeMTU - PacketLiteLengthMin

// TransferMaxEmbedSizeLiteRelay is the max size of the data of the transfer protocol in a lite packet that is embedded in a Relay message.
const TransferMaxEmbedSizeLiteRelay = internetSafeMTU - PacketLengthMin - relayPayloadHeaderSize - PacketLiteLengthMin

// EncodeTransfer encodes a transfer message. Offset and limit are used for TransferControlRequestStart and TransferControlRequestHashTree.
func EncodeTransfer(control, transferProtocol uint8, hash []byte, liteID LiteID, offset, limit uint64) (packetRaw []byte, err error) {
	packetSize := transferPayloadHeaderSize
	if transferIsRequest(control) {
		packetSize = transferRequestSize
	}

	raw := make([]byte, packetSize)

	raw[0] = control
	raw[1] = transferProtocol
	copy(raw[2:2+HashSize], hash)
	copy(raw[34:34+LiteIDSize], liteID[:])

	if transferIsRequest(control) {
		binary.LittleEndian.PutUint64(raw[42:42+8], offset)
		binary.LittleEndian.PutUint64(raw[50:50+8], limit)
	}

	return raw, nil
}
