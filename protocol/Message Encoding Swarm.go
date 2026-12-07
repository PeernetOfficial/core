/*
File Name:  Message Encoding Swarm.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Swarm message encoding (whitepaper § Swarm):
Offset  Size    Info
0       1       Control
1       32      Peer ID of the blockchain
33      ?       Data, depending on control

Control = 0: Join. The data is the blockchain record after the Peer ID of the blockchain.
33      8       Blockchain version stored
41      8       Count of blocks stored
49      1       Flags
50      4       Time of the record, Unix time in seconds, UTC
54      64      Signature by the sender

Control = 1: Leave
33      4       Time of the Leave, Unix time in seconds, UTC

Control = 2: Request stored data
33      2       Count of block ranges that follow
35      16 * n  Block ranges. Each is a block number and a count of blocks, 8 bytes each.
?       48 * m  File ranges. Each is a file hash, 32 bytes, and a byte range of the file: an offset and a size, 8 bytes each. Their number follows from the size of the message.

Control = 3: Stored data
33      8       Blockchain version stored
41      1       Flags. Bit 0: MORE. Bits 1-7 are 0 and are ignored by the receiver.
42      2       Count of block ranges that follow
44      16 * n  Block ranges stored
?       ?       File entries, one per file range of the request

File entry:
0       2       Count of byte ranges that follow
2       16 * n  Byte ranges that the peer stores within the requested byte range, in ascending order. Each is an offset and a size, 8 bytes each.

Control = 4: Not available. No data.
*/

package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

// Control values of the Swarm message.
const (
	SwarmControlJoin          = 0 // Join: the sender stores data of the blockchain. The data is the blockchain record.
	SwarmControlLeave         = 1 // Leave: the sender no longer stores data of the blockchain. The data is the time of the Leave.
	SwarmControlRequestStored = 2 // Request stored data: which of the block ranges and files the receiver stores.
	SwarmControlStored        = 3 // Stored data: the answer to a request.
	SwarmControlNotAvailable  = 4 // Not available: the answer to a request by a peer that stores no data of the blockchain.
)

// Sizes of a Swarm message: up to the data, of a Leave, of a request up to the block ranges, of an answer up to the block ranges, of a block range or byte range, and of a file range.
const (
	swarmPayloadHeaderSize = 1 + ed25519.PublicKeySize
	swarmLeaveSize         = swarmPayloadHeaderSize + 4
	swarmRequestHeaderSize = swarmPayloadHeaderSize + 2
	swarmStoredHeaderSize  = swarmPayloadHeaderSize + 8 + 1 + 2
	swarmRangeSize         = 16
	swarmFileRangeSize     = HashSize + swarmRangeSize
)

// swarmStoredFlagMore is the flag MORE of an answer: the answer ended early. It is complete up to the last block it lists and, in its last file entry, up to the end of the last byte range.
const swarmStoredFlagMore = 1 << 0

// SwarmPayloadMax is the max size of the payload of a Swarm message whose packet does not exceed 1232 bytes.
const SwarmPayloadMax = internetSafeMTU - PacketLengthMin

// SwarmPayloadMaxRelay is the max size of the payload of a Swarm message that is embedded in a Relay message whose packet does not exceed 1232 bytes.
const SwarmPayloadMaxRelay = SwarmPayloadMax - relayPayloadHeaderSize - PacketLengthMinRelay

// ByteRange is a part of a file: an offset and a size in bytes.
type ByteRange struct {
	Offset uint64 // Offset in the file
	Size   uint64 // Size in bytes
}

// FileRange is a byte range of a file: the hash of the file, an offset and a size in bytes.
type FileRange struct {
	Hash   []byte // Hash of the file
	Offset uint64 // Offset in the file
	Size   uint64 // Size in bytes
}

// SwarmStored is the answer to a request for stored data: what the peer stores of the request, in the order of the request.
type SwarmStored struct {
	Version uint64       // Blockchain version stored
	More    bool         // MORE: the answer ended early. It is complete up to the last block it lists and, in its last file entry, up to the end of the last byte range. A last file entry without byte ranges is complete.
	Blocks  []BlockRange // The blocks of the requested block ranges that the peer stores in that version

	// One entry for each file range of the request: the byte ranges that the peer stores within the requested byte range, in ascending order.
	// No byte range is a file the peer stores no data of within the requested byte range.
	Files [][]ByteRange
}

// MessageSwarm is the decoded Swarm message.
type MessageSwarm struct {
	*MessageRaw                           // Underlying raw message.
	Control             uint8             // Control. See SwarmControlX.
	BlockchainPublicKey ed25519.PublicKey // Peer ID of the blockchain

	Record        BlockchainRecord // SwarmControlJoin: The blockchain record. It is not verified.
	LeaveTime     uint32           // SwarmControlLeave: Time of the Leave, Unix time in seconds, UTC
	RequestBlocks []BlockRange     // SwarmControlRequestStored: Block ranges requested
	RequestFiles  []FileRange      // SwarmControlRequestStored: File ranges requested
	Stored        SwarmStored      // SwarmControlStored: The answer
}

// DecodeSwarm decodes a Swarm message. A message with an unknown control is not decoded.
func DecodeSwarm(msg *MessageRaw) (result *MessageSwarm, err error) {
	if len(msg.Payload) < swarmPayloadHeaderSize {
		return nil, errors.New("swarm: invalid minimum length")
	}

	result = &MessageSwarm{
		MessageRaw:          msg,
		Control:             msg.Payload[0],
		BlockchainPublicKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
	}
	copy(result.BlockchainPublicKey, msg.Payload[1:swarmPayloadHeaderSize])

	data := msg.Payload[swarmPayloadHeaderSize:]

	switch result.Control {
	case SwarmControlJoin:
		if len(data) < blockchainRecordInfoSize {
			return nil, errors.New("swarm: join without a blockchain record")
		}

		result.Record.PublicKey = result.BlockchainPublicKey
		decodeBlockchainRecordInfo(data, &result.Record)

	case SwarmControlLeave:
		if len(data) < 4 {
			return nil, errors.New("swarm: leave without a time")
		}

		result.LeaveTime = binary.LittleEndian.Uint32(data[0:4])

	case SwarmControlRequestStored:
		if len(data) < 2 {
			return nil, errors.New("swarm: request without a count of block ranges")
		}

		if result.RequestBlocks, data, err = decodeBlockRanges(data); err != nil {
			return nil, err
		} else if len(data)%swarmFileRangeSize != 0 {
			return nil, errors.New("swarm: request with an incomplete file range")
		}

		for ; len(data) > 0; data = data[swarmFileRangeSize:] {
			file := FileRange{Hash: make([]byte, HashSize), Offset: binary.LittleEndian.Uint64(data[HashSize : HashSize+8]), Size: binary.LittleEndian.Uint64(data[HashSize+8 : HashSize+16])}
			copy(file.Hash, data[:HashSize])
			result.RequestFiles = append(result.RequestFiles, file)
		}

	case SwarmControlStored:
		if len(data) < 8+1+2 {
			return nil, errors.New("swarm: answer below the minimum length")
		}

		result.Stored.Version = binary.LittleEndian.Uint64(data[0:8])
		result.Stored.More = data[8]&swarmStoredFlagMore > 0

		if result.Stored.Blocks, data, err = decodeBlockRanges(data[9:]); err != nil {
			return nil, err
		}

		for len(data) > 0 {
			if len(data) < 2 {
				return nil, errors.New("swarm: answer with an incomplete file entry")
			}

			count := int(binary.LittleEndian.Uint16(data[0:2]))
			if data = data[2:]; len(data) < count*swarmRangeSize {
				return nil, errors.New("swarm: answer with an incomplete file entry")
			}

			var ranges []ByteRange
			for n := 0; n < count; n++ {
				ranges = append(ranges, ByteRange{Offset: binary.LittleEndian.Uint64(data[0:8]), Size: binary.LittleEndian.Uint64(data[8:16])})
				data = data[swarmRangeSize:]
			}
			result.Stored.Files = append(result.Stored.Files, ranges)
		}

	case SwarmControlNotAvailable:

	default:
		return nil, errors.New("swarm: unknown control")
	}

	return result, nil
}

// decodeBlockRanges decodes a count of block ranges (2 bytes) followed by the block ranges. It returns the data that follows them.
func decodeBlockRanges(data []byte) (blocks []BlockRange, remaining []byte, err error) {
	count := int(binary.LittleEndian.Uint16(data[0:2]))
	if data = data[2:]; len(data) < count*swarmRangeSize {
		return nil, nil, errors.New("swarm: count of block ranges exceeds length")
	}

	for n := 0; n < count; n++ {
		blocks = append(blocks, BlockRange{Offset: binary.LittleEndian.Uint64(data[0:8]), Limit: binary.LittleEndian.Uint64(data[8:16])})
		data = data[swarmRangeSize:]
	}

	return blocks, data, nil
}

// encodeSwarmHeader returns the start of a Swarm message, the control and the Peer ID of the blockchain, with the capacity for a message of the given size.
func encodeSwarmHeader(control uint8, blockchainPublicKey ed25519.PublicKey, size int) (raw []byte, err error) {
	if len(blockchainPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("swarm encode: invalid Peer ID of the blockchain")
	}

	raw = make([]byte, 0, size)
	raw = append(raw, control)

	return append(raw, blockchainPublicKey...), nil
}

// EncodeSwarmJoin encodes a Join with the blockchain record.
func EncodeSwarmJoin(record *BlockchainRecord) (packetRaw []byte, err error) {
	raw, err := encodeSwarmHeader(SwarmControlJoin, record.PublicKey, swarmPayloadHeaderSize+blockchainRecordInfoSize)
	if err != nil {
		return nil, err
	}

	return appendBlockchainRecordInfo(raw, record), nil
}

// EncodeSwarmLeave encodes a Leave with its time, Unix time in seconds, UTC.
func EncodeSwarmLeave(blockchainPublicKey ed25519.PublicKey, leaveTime uint32) (packetRaw []byte, err error) {
	raw, err := encodeSwarmHeader(SwarmControlLeave, blockchainPublicKey, swarmLeaveSize)
	if err != nil {
		return nil, err
	}

	return binary.LittleEndian.AppendUint32(raw, leaveTime), nil
}

// EncodeSwarmNotAvailable encodes Not available.
func EncodeSwarmNotAvailable(blockchainPublicKey ed25519.PublicKey) (packetRaw []byte, err error) {
	return encodeSwarmHeader(SwarmControlNotAvailable, blockchainPublicKey, swarmPayloadHeaderSize)
}

// swarmPayloadSpace returns the space for ranges, file ranges and file entries in a Swarm message whose payload does not exceed payloadMax, after a header of the given size.
func swarmPayloadSpace(payloadMax, headerSize int) (space int, err error) {
	if payloadMax = min(payloadMax, messagePayloadMax); payloadMax < headerSize {
		return 0, errors.New("swarm encode: max payload size below the size of the message")
	}

	return payloadMax - headerSize, nil
}

// EncodeSwarmRequestStored encodes a request for stored data whose payload does not exceed payloadMax bytes: as many of the block ranges as fit, then as many of the file ranges as fit.
// It returns the count of block ranges and of file ranges that the request names. The caller sends a further request for the others.
func EncodeSwarmRequestStored(blockchainPublicKey ed25519.PublicKey, blocks []BlockRange, files []FileRange, payloadMax int) (packetRaw []byte, countBlocks, countFiles int, err error) {
	space, err := swarmPayloadSpace(payloadMax, swarmRequestHeaderSize)
	if err != nil {
		return nil, 0, 0, err
	}

	for _, file := range files {
		if len(file.Hash) != HashSize {
			return nil, 0, 0, errors.New("swarm encode: invalid file hash")
		}
	}

	countBlocks = min(len(blocks), space/swarmRangeSize)
	countFiles = min(len(files), (space-countBlocks*swarmRangeSize)/swarmFileRangeSize)

	raw, err := encodeSwarmHeader(SwarmControlRequestStored, blockchainPublicKey, swarmRequestHeaderSize+countBlocks*swarmRangeSize+countFiles*swarmFileRangeSize)
	if err != nil {
		return nil, 0, 0, err
	}

	raw = binary.LittleEndian.AppendUint16(raw, uint16(countBlocks))
	for _, target := range blocks[:countBlocks] {
		raw = binary.LittleEndian.AppendUint64(raw, target.Offset)
		raw = binary.LittleEndian.AppendUint64(raw, target.Limit)
	}
	for _, file := range files[:countFiles] {
		raw = append(raw, file.Hash...)
		raw = binary.LittleEndian.AppendUint64(raw, file.Offset)
		raw = binary.LittleEndian.AppendUint64(raw, file.Size)
	}

	return raw, countBlocks, countFiles, nil
}

// EncodeSwarmStored encodes an answer to a request for stored data whose payload does not exceed payloadMax bytes: as many of the block ranges as fit, then as many of the file entries as fit.
// It returns the count of block ranges and of file entries that the answer lists. MORE is set if the answer does not list all of them, and if stored.More is set.
// A file entry that does not fit is cut to the byte ranges that fit, at least one: it is the last one listed, and MORE is set. The answer is then complete up to the end of its last byte range.
func EncodeSwarmStored(blockchainPublicKey ed25519.PublicKey, stored *SwarmStored, payloadMax int) (packetRaw []byte, countBlocks, countFiles int, err error) {
	space, err := swarmPayloadSpace(payloadMax, swarmStoredHeaderSize)
	if err != nil {
		return nil, 0, 0, err
	}

	countBlocks = min(len(stored.Blocks), space/swarmRangeSize)
	space -= countBlocks * swarmRangeSize

	// The file entries follow the block ranges: none is listed if a block range is left out.
	var files [][]ByteRange
	more := stored.More || countBlocks < len(stored.Blocks)

	if countBlocks == len(stored.Blocks) {
		for _, ranges := range stored.Files {
			if size := 2 + len(ranges)*swarmRangeSize; size > space {
				more = true
				if space < 2+swarmRangeSize {
					break
				}

				ranges = ranges[:(space-2)/swarmRangeSize]
				files = append(files, ranges)
				space -= 2 + len(ranges)*swarmRangeSize
				break
			}

			files = append(files, ranges)
			space -= 2 + len(ranges)*swarmRangeSize
		}
	}
	countFiles = len(files)

	raw, err := encodeSwarmHeader(SwarmControlStored, blockchainPublicKey, min(payloadMax, messagePayloadMax)-space)
	if err != nil {
		return nil, 0, 0, err
	}

	raw = binary.LittleEndian.AppendUint64(raw, stored.Version)
	if more {
		raw = append(raw, swarmStoredFlagMore)
	} else {
		raw = append(raw, 0)
	}

	raw = binary.LittleEndian.AppendUint16(raw, uint16(countBlocks))
	for _, blocks := range stored.Blocks[:countBlocks] {
		raw = binary.LittleEndian.AppendUint64(raw, blocks.Offset)
		raw = binary.LittleEndian.AppendUint64(raw, blocks.Limit)
	}

	for _, ranges := range files {
		raw = binary.LittleEndian.AppendUint16(raw, uint16(len(ranges)))
		for _, part := range ranges {
			raw = binary.LittleEndian.AppendUint64(raw, part.Offset)
			raw = binary.LittleEndian.AppendUint64(raw, part.Size)
		}
	}

	return raw, countBlocks, countFiles, nil
}
