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
	"sync/atomic"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// storedBlockchain returns the version and height of the blockchain if the peer stores it with a block: its own blockchain, or a copy in the blockchain cache.
func (backend *Backend) storedBlockchain(publicKey ed25519.PublicKey) (version, height uint64, found bool) {
	if publicKey.Equal(backend.peerPublicKey) {
		_, height, version = backend.UserBlockchain.Header()
		return version, height, height > 0
	}

	cache := backend.GlobalBlockchainCache
	if cache == nil {
		return 0, 0, false
	}

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil || !found {
		return 0, 0, false
	}

	return header.Version, header.Height, header.Height > 0
}

// storedBlocks returns the height of the blockchain if the peer stores it in the given version, and a function that returns the block with the number.
// The function finds a block while the peer stores the blockchain in that version. The peer stores its own blockchain, and the copies of blockchains in the blockchain cache.
func (backend *Backend) storedBlocks(publicKey ed25519.PublicKey, version uint64) (height uint64, read func(blockNumber uint64) (raw []byte, found bool), found bool) {
	if publicKey.Equal(backend.peerPublicKey) {
		_, height, versionStored := backend.UserBlockchain.Header()
		if version != versionStored {
			return 0, nil, false
		}

		return height, func(blockNumber uint64) (raw []byte, found bool) {
			raw, status, err := backend.UserBlockchain.GetBlockRawVersion(version, blockNumber)
			return raw, err == nil && status == blockchain.StatusOK
		}, true
	}

	cache := backend.GlobalBlockchainCache
	if cache == nil {
		return 0, nil, false
	}

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil || !found || version != header.Version {
		return 0, nil, false
	}

	return header.Height, func(blockNumber uint64) (raw []byte, found bool) {
		return cache.Store.ReadBlock(publicKey, version, blockNumber)
	}, true
}

// startBlockTransfer starts the transfer of blocks of a blockchain of the given height. read returns the block with the number.
// It returns when all data is acknowledged, or when the transfer ended before.
func (peer *PeerInfo) startBlockTransfer(BlockchainPublicKey ed25519.PublicKey, height uint64, read func(blockNumber uint64) (raw []byte, found bool), TargetBlocks []protocol.BlockRange, liteID protocol.LiteID) (err error) {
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

	return virtualConn.finish(sendBlocks(virtualConn.sender, read, height, TargetBlocks))
}

// sendBlocks writes the height of the blockchain to the writer, followed by the requested blocks below that height, in the order of the request. read returns the block with the number.
// It ends at a block below the height that is not found, and at the first error of the writer.
func sendBlocks(writer io.Writer, read func(blockNumber uint64) (raw []byte, found bool), height uint64, TargetBlocks []protocol.BlockRange) (err error) {
	if err = protocol.BlockTransferWriteHeight(writer, height); err != nil {
		return err
	}

	for _, target := range TargetBlocks {
		for blockN := target.Offset; blockN < height && blockN-target.Offset < target.Limit; blockN++ {
			blockData, found := read(blockN)
			if !found {
				return errors.New("block not found")
			}

			if _, err = writer.Write(blockData); err != nil {
				return err
			}
		}
	}

	return nil
}

// BlockTransferRequest requests blocks of the blockchain in the given version from the peer.
// The peer sends the height of the blockchain that it stores, followed by the requested blocks below that height, in the order of the request. See BlockDownload for reading them.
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

// BlockDownload downloads the requested blocks of the blockchain in the given version from the remote peer. It returns the height of the blockchain that the remote peer stores.
// The callback is called for each block: the requested blocks below that height, in the order of the request. The blocks are not verified. The download ends if the callback returns an error.
func (peer *PeerInfo) BlockDownload(BlockchainPublicKey ed25519.PublicKey, BlockchainVersion uint64, TargetBlocks []protocol.BlockRange, callback func(data []byte, blockNumber uint64) (err error)) (height uint64, err error) {
	conn, virtualConn, err := peer.BlockTransferRequest(BlockchainPublicKey, BlockchainVersion, TargetBlocks)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if height, err = receiveBlocks(conn, TargetBlocks, callback); err != nil {
		return height, err
	}

	// The data of the transfer ends with the last block.
	return height, transferReader{virtualConn}.readEnd()
}

// receiveBlocks reads the height of the blockchain from the reader, followed by the requested blocks below that height, in the order of the request. The callback is called for each block.
// It ends at a block that is not the next one of the request, and at the first error of the reader or of the callback.
func receiveBlocks(reader io.Reader, TargetBlocks []protocol.BlockRange, callback func(data []byte, blockNumber uint64) (err error)) (height uint64, err error) {
	if height, err = protocol.BlockTransferReadHeight(reader); err != nil {
		return 0, err
	}

	for _, target := range TargetBlocks {
		for blockN := target.Offset; blockN < height && blockN-target.Offset < target.Limit; blockN++ {
			data, blockNumber, err := protocol.BlockTransferReadBlock(reader, blockchain.MaxBlockSize)
			if err != nil {
				return height, err
			} else if blockNumber != blockN {
				return height, errors.New("invalid returned block number")
			}

			if err = callback(data, blockNumber); err != nil {
				return height, err
			}
		}
	}

	return height, nil
}

type BlockTransferStats struct {
	BlockchainPublicKey ed25519.PublicKey     // Target blockchain
	Direction           int                   // Direction of the data transfer
	TargetBlocks        []protocol.BlockRange // List of blocks to transfer
}
