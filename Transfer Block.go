/*
File Name:  Transfer Block.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"errors"
	"io"
	"math"
	"sync/atomic"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// blockchainFlagsOwn are the flags of the blockchain record of the own blockchain: the peer stores the blocks 0 to height-1, and every file of its file records is considered as stored, without checking.
// The caller stores a file in the warehouse before it adds the file record of it, and deletes a published file by deleting its file record.
const blockchainFlagsOwn = protocol.BlockchainFlagCompleteBlocks | protocol.BlockchainFlagCompleteFiles

// storedBlockchain returns what the peer stores of the blockchain if it stores a block of it: the version, the count of blocks, and the flags of its blockchain record.
// COMPLETE_BLOCKS is set if the blocks stored are the blocks 0 to count-1. The peer stores its own blockchain, see blockchainFlagsOwn, and blocks of other blockchains in the blockchain cache:
// COMPLETE_FILES is set for them if the warehouse stores every file of their file records, see storedFiles.
func (backend *Backend) storedBlockchain(publicKey ed25519.PublicKey) (version, count uint64, flags uint8, found bool) {
	if publicKey.Equal(backend.peerPublicKey) {
		_, height, version := backend.UserBlockchain.Header()
		return version, height, blockchainFlagsOwn, height > 0
	}

	cache := backend.GlobalBlockchainCache
	if cache == nil {
		return 0, 0, 0, false
	}

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil || !found {
		return 0, 0, 0, false
	}

	if header.Height == header.Count {
		flags = protocol.BlockchainFlagCompleteBlocks
	}
	if backend.storedFiles(header) {
		flags |= protocol.BlockchainFlagCompleteFiles
	}

	return header.Version, header.Count, flags, header.Count > 0
}

// storedFiles returns whether the warehouse stores, whole, the file of every file record in the blocks that the blockchain cache stores of the blockchain. It compares two counts and reads no block:
// the count of file records in the blocks stored, which the header of the blockchain file holds, and the count of file records of the ledger of the warehouse for the blockchain,
// see warehouse.AddRecord, that are not missing, whose block is stored in the version stored and whose file the warehouse stores whole. Blocks without a file record have every file stored.
// A file record of a blockchain counts once: the same content under two File IDs is stored for both once the file was downloaded for both.
// The file records of the ledger are counted only if the ledger has as many for the blockchain as the blocks stored hold: a peer that stores a few files of a blockchain counts none.
func (backend *Backend) storedFiles(header *blockchain.MultiBlockchainHeader) bool {
	if header.Stats.CountFileRecords == 0 {
		return true
	} else if backend.UserWarehouse == nil || backend.UserWarehouse.CountRecords(header.PublicKey) < header.Stats.CountFileRecords {
		return false
	}

	return backend.UserWarehouse.CountWhole(header.PublicKey, func(record warehouse.FileRecord) bool {
		return record.Missing.IsZero() && record.Version == header.Version && header.IsStored(record.Block)
	}) == header.Stats.CountFileRecords
}

// storedBlocks returns the blocks that the peer stores of the blockchain in the given version, as block ranges in ascending order, and a function that returns the block with the number.
// The function finds a block while the peer stores it in that version. The peer stores its own blockchain, and blocks of other blockchains in the blockchain cache.
func (backend *Backend) storedBlocks(publicKey ed25519.PublicKey, version uint64) (stored []protocol.BlockRange, read func(blockNumber uint64) (raw []byte, found bool)) {
	if publicKey.Equal(backend.peerPublicKey) {
		_, height, versionStored := backend.UserBlockchain.Header()
		if version != versionStored || height == 0 {
			return nil, nil
		}

		return []protocol.BlockRange{{Offset: 0, Limit: height}}, func(blockNumber uint64) (raw []byte, found bool) {
			raw, status, err := backend.UserBlockchain.GetBlockRawVersion(version, blockNumber)
			return raw, err == nil && status == blockchain.StatusOK
		}
	}

	cache := backend.GlobalBlockchainCache
	if cache == nil {
		return nil, nil
	}

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil || !found || version != header.Version || header.Count == 0 {
		return nil, nil
	}

	return header.Blocks, func(blockNumber uint64) (raw []byte, found bool) {
		return cache.Store.ReadBlock(publicKey, version, blockNumber)
	}
}

// blockRangeLast returns the number of the last block of a block range of at least one block. A range that reaches beyond the highest block number ends at it.
func blockRangeLast(blocks protocol.BlockRange) (last uint64) {
	if last = blocks.Offset + blocks.Limit - 1; last < blocks.Offset {
		return math.MaxUint64
	}

	return last
}

// blockRangesStored returns the blocks of the requested block range that are stored, as block ranges in ascending order. stored are the block ranges stored, in ascending order.
func blockRangesStored(requested protocol.BlockRange, stored []protocol.BlockRange) (result []protocol.BlockRange) {
	if requested.Limit == 0 {
		return nil
	}

	for _, blocks := range stored {
		if blocks.Limit == 0 {
			continue
		}

		first, last := max(requested.Offset, blocks.Offset), min(blockRangeLast(requested), blockRangeLast(blocks))
		if first <= last {
			result = append(result, protocol.BlockRange{Offset: first, Limit: last - first + 1})
		}
	}

	return result
}

// blocksStored returns whether a block of the requested block ranges is stored. stored are the block ranges stored, in ascending order.
func blocksStored(requested []protocol.BlockRange, stored []protocol.BlockRange) bool {
	for _, target := range requested {
		if len(blockRangesStored(target, stored)) > 0 {
			return true
		}
	}

	return false
}

// startBlockTransfer starts the transfer of the requested blocks that are stored. stored are the block ranges stored, in ascending order; read returns the block with the number.
// It returns when all data is acknowledged, or when the transfer ended before.
func (peer *PeerInfo) startBlockTransfer(BlockchainPublicKey ed25519.PublicKey, stored []protocol.BlockRange, read func(blockNumber uint64) (raw []byte, found bool), TargetBlocks []protocol.BlockRange, liteID protocol.LiteID) (err error) {
	virtualConn := newVirtualPacketConn(peer, false)
	virtualConn.blockchainPublicKey = BlockchainPublicKey
	virtualConn.Stats = &BlockTransferStats{BlockchainPublicKey: BlockchainPublicKey, Direction: DirectionOut, TargetBlocks: TargetBlocks}

	if virtualConn.sender, err = pdt.NewSender(int(peer.transferMaxPacketSize()), virtualConn.sendLite); err != nil {
		virtualConn.terminate(TransferEndLocal, err)
		return err
	}

	// Use the Lite ID indicated by the remote peer. A request with a Lite ID that is in use is ignored.
	virtualConn.liteID = liteID
	if _, registered := peer.Backend.networks.LiteRouter.RegisterLiteID(liteID, peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeout, virtualConn.sequenceTerminate); !registered {
		virtualConn.Terminate(TransferEndExpired)
		return errors.New("lite ID in use")
	}

	return virtualConn.finish(sendBlocks(virtualConn.sender, read, stored, TargetBlocks))
}

// sendBlocks writes the requested blocks that are stored to the writer, in the order of the request. stored are the block ranges stored, in ascending order; read returns the block with the number.
// It ends at a block stored that is not found, and at the first error of the writer.
func sendBlocks(writer io.Writer, read func(blockNumber uint64) (raw []byte, found bool), stored []protocol.BlockRange, TargetBlocks []protocol.BlockRange) (err error) {
	for _, target := range TargetBlocks {
		for _, blocks := range blockRangesStored(target, stored) {
			for n := uint64(0); n < blocks.Limit; n++ {
				blockData, found := read(blocks.Offset + n)
				if !found {
					return errors.New("block not found")
				}

				if _, err = writer.Write(blockData); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// BlockTransferRequest requests blocks of the blockchain in the given version from the peer.
// The peer sends the requested blocks that it stores, in the order of the request. See BlockDownload for reading them.
// The caller must close the reader. Closing it before all data was read ends the transfer.
func (peer *PeerInfo) BlockTransferRequest(BlockchainPublicKey ed25519.PublicKey, BlockchainVersion uint64, TargetBlocks []protocol.BlockRange) (reader io.ReadCloser, virtualConn *VirtualPacketConn, err error) {
	virtualConn = newVirtualPacketConn(peer, false)
	virtualConn.blockchainPublicKey = BlockchainPublicKey
	virtualConn.receiver = pdt.NewReceiver(virtualConn.sendLite)
	virtualConn.Stats = &BlockTransferStats{BlockchainPublicKey: BlockchainPublicKey, Direction: DirectionIn, TargetBlocks: TargetBlocks}

	// New Lite ID. The transfer is terminated if the first lite packet does not appear within transferTimeoutFirst.
	liteID, err := peer.Backend.networks.LiteRouter.NewLiteID(peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeoutFirst, transferTimeout, virtualConn.sequenceTerminate)
	if err != nil {
		virtualConn.Terminate(TransferEndExpired)
		return nil, nil, err
	}
	virtualConn.liteID = liteID.ID

	// request block transfer
	err = peer.sendGetBlock(protocol.GetBlockControlRequestStart, BlockchainPublicKey, virtualConn.liteID, BlockchainVersion, TargetBlocks, atomic.AddUint32(&peer.messageSequence, 1))
	if err != nil {
		virtualConn.terminate(TransferEndLocal, err)
		return nil, nil, err
	}

	return transferReader{virtualConn}, virtualConn, nil
}

// BlockDownload downloads the requested blocks of the blockchain in the given version from the remote peer.
// The callback is called for each block: the requested blocks that the remote peer stores, in the order of the request. The blocks are not verified. The download ends if the callback returns an error.
func (peer *PeerInfo) BlockDownload(BlockchainPublicKey ed25519.PublicKey, BlockchainVersion uint64, TargetBlocks []protocol.BlockRange, callback func(data []byte, blockNumber uint64) (err error)) (err error) {
	conn, _, err := peer.BlockTransferRequest(BlockchainPublicKey, BlockchainVersion, TargetBlocks)
	if err != nil {
		return err
	}
	defer conn.Close()

	return receiveBlocks(conn, TargetBlocks, callback)
}

// errBlockNotRequested is the error of a block transfer that sends a block that is not one of the request in its order.
var errBlockNotRequested = errors.New("block transfer: block is not one of the request in its order")

// receiveBlocks reads blocks from the reader up to its end: requested blocks in the order of the request. The callback is called for each block.
// It ends at a block that is not one of the request in its order, and at the first error of the reader or of the callback.
func receiveBlocks(reader io.Reader, TargetBlocks []protocol.BlockRange, callback func(data []byte, blockNumber uint64) (err error)) (err error) {
	// target is the first block range of the request that the next block may be of, first the lowest block number it may have in that range.
	target, first := 0, uint64(0)

	for {
		data, blockNumber, err := protocol.BlockTransferReadBlock(reader, blockchain.MaxBlockSize)
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}

		for ; target < len(TargetBlocks); target, first = target+1, 0 {
			if blocks := TargetBlocks[target]; blockNumber >= max(blocks.Offset, first) && blockNumber-blocks.Offset < blocks.Limit {
				break
			}
		}
		if target == len(TargetBlocks) {
			return errBlockNotRequested
		}

		// A further block of the same range has a higher number.
		if first = blockNumber + 1; first == 0 {
			target++
		}

		if err = callback(data, blockNumber); err != nil {
			return err
		}
	}
}

type BlockTransferStats struct {
	BlockchainPublicKey ed25519.PublicKey     // Target blockchain
	Direction           int                   // Direction of the data transfer
	TargetBlocks        []protocol.BlockRange // List of blocks to transfer
}
