/*
File Name:  Message Encoding Transfer.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Transfer message encoding:
Offset  Size   Info
0       1      Control
1       1      Transfer Protocol
2       32     File Hash

Control = 0: Request Start
34      8      Lite ID. It identifies the lite packets of the transfer.
42      8      Offset to start reading in the file
50      8      Limit of bytes to read at the offset

Control = 2: Terminate
34      8      Lite ID of the transfer to terminate

Offset + limit must not exceed the file size. The file data is sent in lite packets.

*/

package protocol

import (
	"encoding/binary"
	"errors"
)

// MessageTransfer is the decoded transfer message.
// It is sent to initiate a file transfer. The file data is sent in lite packets.
type MessageTransfer struct {
	*MessageRaw             // Underlying raw message.
	Control          uint8  // Control. See TransferControlX.
	TransferProtocol uint8  // Transfer protocol: 0 = UDT
	Hash             []byte // Hash of the file to transfer.
	LiteID           LiteID // Lite ID that identifies the lite packets of the transfer. Only TransferControlRequestStart and TransferControlTerminate.
	Offset           uint64 // Offset to start reading at. Only TransferControlRequestStart.
	Limit            uint64 // Limit (count of bytes) to read starting at the offset. Only TransferControlRequestStart.
}

const (
	TransferControlRequestStart = 0 // Request start transfer of file. Data at byte 34 is the Lite ID, then offset and limit to read, each 8 bytes. Limit may be 0 to indicate entire file.
	TransferControlNotAvailable = 1 // Requested file not available
	TransferControlTerminate    = 2 // Terminate. Data at byte 34 is the Lite ID.
)

const (
	TransferProtocolUDT = 0 // UDT in lite packets.
)

const transferPayloadHeaderSize = 34

// Size of a Transfer message that requests a transfer, and of one that terminates a transfer.
const transferRequestSize = transferPayloadHeaderSize + LiteIDSize + 16
const transferTerminateSize = transferPayloadHeaderSize + LiteIDSize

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

	switch result.Control {
	case TransferControlRequestStart:
		// Lite ID, Offset and Limit must be provided after the header.
		if len(msg.Payload) < transferRequestSize {
			return nil, errors.New("transfer: invalid minimum length")
		}

		copy(result.LiteID[:], msg.Payload[34:34+LiteIDSize])
		result.Offset = binary.LittleEndian.Uint64(msg.Payload[42 : 42+8])
		result.Limit = binary.LittleEndian.Uint64(msg.Payload[50 : 50+8])

	case TransferControlTerminate:
		if len(msg.Payload) < transferTerminateSize {
			return nil, errors.New("transfer: invalid minimum length")
		}

		copy(result.LiteID[:], msg.Payload[34:34+LiteIDSize])

	}

	return result, nil
}

// TransferMaxEmbedSizeLite is the max size of the data of the transfer protocol in a lite packet, to be used as MaxPacketSize limit in the transfer protocol.
// This value is chosen as the lowest denominator of different environments (IPv4, IPv6, Ethernet, Internet) for safe transfer, not for highest performance.
// The caller may send bigger payloads but may risk that data packets are simply dropped and never arrive. A MTU negotiation or detection could pimp that.
const TransferMaxEmbedSizeLite = internetSafeMTU - PacketLiteLengthMin

// EncodeTransfer encodes a transfer message. The Lite ID is used for TransferControlRequestStart and TransferControlTerminate, offset and limit for TransferControlRequestStart.
func EncodeTransfer(control, transferProtocol uint8, hash []byte, liteID LiteID, offset, limit uint64) (packetRaw []byte, err error) {
	packetSize := transferPayloadHeaderSize
	if control == TransferControlRequestStart {
		packetSize = transferRequestSize
	} else if control == TransferControlTerminate {
		packetSize = transferTerminateSize
	}

	raw := make([]byte, packetSize)

	raw[0] = control
	raw[1] = transferProtocol
	copy(raw[2:2+HashSize], hash)

	if control == TransferControlRequestStart {
		copy(raw[34:34+LiteIDSize], liteID[:])
		binary.LittleEndian.PutUint64(raw[42:42+8], offset)
		binary.LittleEndian.PutUint64(raw[50:50+8], limit)
	} else if control == TransferControlTerminate {
		copy(raw[34:34+LiteIDSize], liteID[:])
	}

	return raw, nil
}
