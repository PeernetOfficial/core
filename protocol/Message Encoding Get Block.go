/*
File Name:  Message Encoding Get Block.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Get Block message encoding:
Offset  Size    Info
0       1       Control
1       1       Transfer Protocol
2       32      Peer ID of the blockchain
34      8       Lite ID of the transfer. It identifies the lite packets of the transfer.

Control = 0: Request Blocks
42      8       Version of the blockchain
50      2       Count of block ranges that follow
52      16 * ?  Block ranges

Block range:
0       8       Block number
8       8       Count of blocks

The blocks are sent in lite packets: the height that the peer stores (8 bytes), followed by the requested blocks below that height, in the order of the request.
The size of a block is the one in its header.
*/

package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
)

const (
	GetBlockControlRequestStart = 0 // Request blocks. Data at byte 42 is the version of the blockchain and the block ranges.
	GetBlockControlNotAvailable = 1 // Requested blockchain not available in the version requested
	GetBlockControlTerminate    = 2 // Terminate
)

// Size of a Get Block message up to the Lite ID, and of one that requests blocks up to the count of block ranges.
const getBlockPayloadHeaderSize = 34 + LiteIDSize
const getBlockRequestHeaderSize = getBlockPayloadHeaderSize + 8 + 2

// MessageGetBlock is the decoded Get Block message.
type MessageGetBlock struct {
	*MessageRaw                           // Underlying raw message.
	Control             uint8             // Control. See GetBlockControlX.
	TransferProtocol    uint8             // Transfer protocol: 0 = PDT
	BlockchainPublicKey ed25519.PublicKey // Peer ID of blockchain to transfer.
	LiteID              LiteID            // Lite ID of the transfer. It identifies the lite packets of the transfer.

	// fields valid only for GetBlockControlRequestStart
	BlockchainVersion uint64       // Version of the blockchain to transfer.
	TargetBlocks      []BlockRange // Target list of block ranges to transfer.
}

// BlockRange is a single start-count range.
type BlockRange struct {
	Offset uint64 // Block number start
	Limit  uint64 // Count of blocks
}

// DecodeGetBlock decodes a Get Block message
func DecodeGetBlock(msg *MessageRaw) (result *MessageGetBlock, err error) {
	if len(msg.Payload) < getBlockPayloadHeaderSize {
		return nil, errors.New("get block: invalid minimum length")
	}

	result = &MessageGetBlock{
		MessageRaw: msg,
	}

	result.Control = msg.Payload[0]
	result.TransferProtocol = msg.Payload[1]

	result.BlockchainPublicKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(result.BlockchainPublicKey, msg.Payload[2:34])
	copy(result.LiteID[:], msg.Payload[34:34+LiteIDSize])

	if result.Control == GetBlockControlRequestStart {
		if len(msg.Payload) < getBlockRequestHeaderSize {
			return nil, errors.New("get block: invalid minimum length")
		}

		result.BlockchainVersion = binary.LittleEndian.Uint64(msg.Payload[42 : 42+8])

		countBlockRanges := int(binary.LittleEndian.Uint16(msg.Payload[50 : 50+2]))
		if countBlockRanges == 0 {
			return nil, errors.New("get block: empty block range")
		} else if len(msg.Payload) < getBlockRequestHeaderSize+16*countBlockRanges {
			return nil, errors.New("get block: cound block ranges exceeds length")
		}

		index := getBlockRequestHeaderSize

		for n := 0; n < countBlockRanges; n++ {
			var target BlockRange
			target.Offset = binary.LittleEndian.Uint64(msg.Payload[index : index+8])
			target.Limit = binary.LittleEndian.Uint64(msg.Payload[index+8 : index+16])
			result.TargetBlocks = append(result.TargetBlocks, target)

			index += 16
		}
	}

	return result, nil
}

// EncodeGetBlock encodes a Get Block message. The version and the block ranges are used for GetBlockControlRequestStart.
func EncodeGetBlock(control, transferProtocol uint8, blockchainPublicKey ed25519.PublicKey, liteID LiteID, blockchainVersion uint64, targetBlocks []BlockRange) (packetRaw []byte, err error) {
	packetSize := getBlockPayloadHeaderSize

	if control == GetBlockControlRequestStart {
		if len(targetBlocks) == 0 {
			return nil, errors.New("get block encode: empty block range")
		} else if len(targetBlocks) > 65535 || isPacketSizeExceed(getBlockRequestHeaderSize, len(targetBlocks)*16) {
			return nil, errors.New("get block encode: too many target block ranges")
		}

		packetSize = getBlockRequestHeaderSize + len(targetBlocks)*16
	}

	raw := make([]byte, packetSize)

	raw[0] = control
	raw[1] = transferProtocol
	copy(raw[2:34], blockchainPublicKey)
	copy(raw[34:34+LiteIDSize], liteID[:])

	if control == GetBlockControlRequestStart {
		binary.LittleEndian.PutUint64(raw[42:42+8], blockchainVersion)
		binary.LittleEndian.PutUint16(raw[50:50+2], uint16(len(targetBlocks)))

		index := getBlockRequestHeaderSize
		for _, target := range targetBlocks {
			binary.LittleEndian.PutUint64(raw[index:index+8], target.Offset)
			binary.LittleEndian.PutUint64(raw[index+8:index+16], target.Limit)

			index += 16
		}
	}

	return raw, nil
}

// The header of a block has 118 bytes. It carries the block number (8 bytes at offset 104) and the size of the entire block including the header (4 bytes at offset 112).
const (
	blockHeaderSize   = 118
	blockOffsetNumber = 104
	blockOffsetSize   = 112
)

// BlockTransferWriteHeight starts a block transfer: it writes the height of the blockchain that the peer stores.
func BlockTransferWriteHeight(writer io.Writer, height uint64) (err error) {
	header := make([]byte, 8)
	binary.LittleEndian.PutUint64(header, height)

	_, err = writer.Write(header)
	return err
}

// BlockTransferReadHeight reads the start of a block transfer: the height of the blockchain that the remote peer stores.
func BlockTransferReadHeight(reader io.Reader) (height uint64, err error) {
	header := make([]byte, 8)

	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, err
	}

	return binary.LittleEndian.Uint64(header), nil
}

// BlockTransferReadBlock reads the next block from the reader. The size of the block is the one in its header.
// It returns the block number of the header. The block is not verified.
func BlockTransferReadBlock(reader io.Reader, maxBlockSize uint64) (data []byte, blockNumber uint64, err error) {
	header := make([]byte, blockHeaderSize)

	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, 0, err
	}

	blockNumber = binary.LittleEndian.Uint64(header[blockOffsetNumber : blockOffsetNumber+8])
	blockSize := uint64(binary.LittleEndian.Uint32(header[blockOffsetSize : blockOffsetSize+4]))

	if blockSize < blockHeaderSize {
		return nil, blockNumber, errors.New("remote block size below the size of the header")
	} else if blockSize > maxBlockSize {
		return nil, blockNumber, errors.New("remote block size exceeds limit")
	}

	// read the block
	data = make([]byte, blockSize)
	copy(data, header)

	if _, err := io.ReadFull(reader, data[blockHeaderSize:]); err != nil {
		return nil, blockNumber, err
	}

	return data, blockNumber, nil
}
