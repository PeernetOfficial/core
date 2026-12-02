/*
File Name:  Transfer File.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

TODO: Add timeouts for listening and sending.
*/

package core

import (
	"errors"
	"sync/atomic"
	"time"

	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/udt"
)

// transferTimeout is the timeout for the next lite packet of a transfer to appear, otherwise the transfer will be terminated.
var transferTimeout = time.Second * 30

// transferTimeoutFirst is the timeout for the first lite packet to appear at the peer that requests a transfer, otherwise the transfer will be terminated.
var transferTimeoutFirst = time.Second * 10

// maxFlowWinSize is the maximum number of unacknowledged packets to permit. A higher number means using more memory, but reduces potential overhead since it does not stop so quickly for missing packets.
// Each unacknowledged packet may store protocol.TransferMaxEmbedSizeLite (1196 bytes) payload data in memory. A too high number may impact the speed of real-time streaming in case of lost packets.
// The actual used number will be negotiated through the UDT handshake and must be a minimum of 32.
const maxFlowWinSize = 64

// transferMaxPacketSize returns the max size of the data of the transfer protocol in a lite packet to the peer.
// A lite packet to a peer that is reached via a relay is embedded in a relay message.
func (peer *PeerInfo) transferMaxPacketSize() uint {
	if peer.relayPeer != nil {
		return protocol.TransferMaxEmbedSizeLiteRelay
	}

	return protocol.TransferMaxEmbedSizeLite
}

// startFileTransferUDT starts a file transfer from the local warehouse to the remote peer.
// It creates a virtual UDT client to transfer data to a remote peer. Counterintuitively, this will be the "file server" peer.
func (peer *PeerInfo) startFileTransferUDT(hash []byte, fileSize uint64, offset, limit uint64, liteID protocol.LiteID) (err error) {
	if limit > 0 && offset+limit > fileSize {
		return errors.New("invalid limit")
	} else if offset > fileSize {
		return errors.New("invalid offset")
	} else if limit == 0 {
		limit = fileSize - offset
	}

	virtualConn := newVirtualPacketConn(peer, true)
	virtualConn.Stats = &FileTransferStats{Hash: hash, Direction: DirectionOut, FileSize: fileSize, Offset: offset, Limit: limit}

	// Use the Lite ID indicated by the remote peer. A request with a Lite ID that is in use is ignored.
	virtualConn.liteID = liteID
	if _, registered := peer.Backend.networks.LiteRouter.RegisterLiteID(liteID, peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeout, virtualConn.sequenceTerminate); !registered {
		virtualConn.Terminate(3)
		return errors.New("lite ID in use")
	}

	udtConfig := udt.DefaultConfig()
	udtConfig.MaxPacketSize = peer.transferMaxPacketSize()
	udtConfig.MaxFlowWinSize = maxFlowWinSize

	// start UDT sender
	// Set streaming to true, otherwise udtSocket.Read returns the error "Message truncated" in case the reader has a smaller buffer.
	udtConn, err := udt.DialUDT(udtConfig, virtualConn, virtualConn.incomingData, virtualConn.outgoingData, virtualConn.terminationSignal, true)
	if err != nil {
		return err
	}

	defer udtConn.Close()
	virtualConn.Stats.(*FileTransferStats).UDTConn = udtConn

	// First send the header (Total File Size, Transfer Size) and then the file data.
	protocol.FileTransferWriteHeader(udtConn, fileSize, limit)

	_, _, err = peer.Backend.UserWarehouse.ReadFile(hash, int64(offset), int64(limit), udtConn)

	return err
}

// FileTransferRequestUDT creates a UDT server listening for incoming data transfer via the lite protocol and requests a file transfer from a remote peer.
// The caller must call udtConn.Close() when done. Do not use any of the closing functions of virtualConn.
// Limit is optional. 0 means the entire file.
// A peer that is reached via a relay is requested via that relay. It fails if the relay does not set RELAY_FILE in its feature bit array.
func (peer *PeerInfo) FileTransferRequestUDT(hash []byte, offset, limit uint64) (udtConn *udt.UDTSocket, virtualConn *VirtualPacketConn, err error) {
	if peer.relayPeer != nil && peer.relayPeer.Features&(1<<protocol.FeatureRelayFile) == 0 {
		return nil, nil, errors.New("relay does not forward file transfers")
	}

	virtualConn = newVirtualPacketConn(peer, true)

	// New Lite ID. The transfer is terminated if the first lite packet does not appear within transferTimeoutFirst.
	liteID, err := peer.Backend.networks.LiteRouter.NewLiteID(peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeoutFirst, transferTimeout, virtualConn.sequenceTerminate)
	if err != nil {
		virtualConn.Terminate(3)
		return nil, nil, err
	}
	virtualConn.liteID = liteID.ID
	virtualConn.Stats = &FileTransferStats{Hash: hash, Direction: DirectionIn, Offset: offset, Limit: limit}

	udtConfig := udt.DefaultConfig()
	udtConfig.MaxPacketSize = peer.transferMaxPacketSize()
	udtConfig.MaxFlowWinSize = maxFlowWinSize

	// start UDT receiver
	udtListener := udt.ListenUDT(udtConfig, virtualConn, virtualConn.incomingData, virtualConn.outgoingData, virtualConn.terminationSignal)

	// request file transfer
	err = peer.sendTransfer(protocol.TransferControlRequestStart, protocol.TransferProtocolUDT, hash, virtualConn.liteID, offset, limit, atomic.AddUint32(&peer.messageSequence, 1))
	if err != nil {
		udtListener.Close()
		return nil, nil, err
	}

	// accept the connection
	udtConn, err = udtListener.Accept()
	if err != nil {
		udtListener.Close()
		return nil, nil, err
	}
	virtualConn.Stats.(*FileTransferStats).UDTConn = udtConn

	// We do not close the UDT listener here. It should automatically close after udtConn is closed.

	return udtConn, virtualConn, nil
}

type FileTransferStats struct {
	Hash      []byte         // Hash of the file to transfer
	Direction int            // Direction of the data transfer
	FileSize  uint64         // File size if known
	Offset    uint64         // Offset to start the transfer
	Limit     uint64         // Limit in bytes to transfer
	UDTConn   *udt.UDTSocket // Underlying UDT connection
}

// Transfer directions
const (
	DirectionIn  = 0
	DirectionOut = 1
	DirectionBi  = 2
)
