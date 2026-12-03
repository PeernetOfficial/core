/*
File Name:  Transfer Virtual Connection.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

This file defines a virtual connection between a transfer protocol and Peernet messages.
If either the downstream transfer protocol or upstream Peernet messages indicate termination, the virtual connection ceases to exist.
*/

package core

import (
	"crypto/ed25519"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// Reasons why a transfer ended at this peer. See GetTerminateReason.
const (
	TransferEndTerminate    = 2    // The other peer of the transfer sent Terminate.
	TransferEndExpired      = 3    // The Lite ID of the transfer expired: no lite packet of the transfer was received for the time of the timeout.
	TransferEndNotAvailable = 404  // The other peer of the transfer sent Not available.
	TransferEndComplete     = 1000 // The data of the transfer is complete: at the peer that serves it all data is acknowledged, at the peer that requested it all data is received.
	TransferEndLocal        = 1001 // This peer ended the transfer before the data was complete.
)

// The errors that reading and writing the data of a transfer return after the transfer ended for the reason.
var (
	errTransferTerminate    = errors.New("transfer: terminated by the other peer")
	errTransferExpired      = errors.New("transfer: no lite packet received in time")
	errTransferNotAvailable = errors.New("transfer: not available at the other peer")
	errTransferEnded        = errors.New("transfer: ended")
	errTransferDataAfterEnd = errors.New("transfer: data after the end")
)

// VirtualPacketConn is a virtual connection.
type VirtualPacketConn struct {
	Peer *PeerInfo

	// Started is when the transfer started at this peer.
	Started time.Time

	// Stats are maintained by the caller
	Stats interface{}

	// Lite ID identifies the lite packets of the transfer. It is valid only for the duration of the transfer.
	liteID protocol.LiteID

	// isFile is whether it is a file transfer. Otherwise it is a block transfer.
	isFile bool

	// What the messages of the transfer name: the hash of the file of a file transfer, the public key of the blockchain of a block transfer.
	fileHash            []byte
	blockchainPublicKey ed25519.PublicKey

	// The peer that serves the transfer has the sender of its data, the peer that requested it the receiver.
	sender   *pdt.Sender
	receiver *pdt.Receiver

	// internal data
	closed        bool
	reason        int       // Reason why it was closed
	ended         time.Time // When the transfer ended at this peer
	dataSize      uint64    // Size of the data of the transfer, if known
	dataSizeKnown bool
	sync.Mutex
}

// newVirtualPacketConn creates a new virtual connection (both incoming and outgoing). The transfer counts as running with the peer until the connection is terminated.
// isFile is whether it is a file transfer; otherwise it is a block transfer.
func newVirtualPacketConn(peer *PeerInfo, isFile bool) (v *VirtualPacketConn) {
	v = &VirtualPacketConn{
		Peer:    peer,
		Started: time.Now(),
		isFile:  isFile,
	}

	atomic.AddInt32(&peer.transfers, 1)

	return
}

// sendLite sends a data packet or an acknowledgment packet of the transfer in a lite packet. One that is not sent is a lost packet to the transfer.
func (v *VirtualPacketConn) sendLite(raw []byte) {
	v.Peer.sendLiteData(raw, v.liteID, v.isFile)
}

// sendTerminate sends Terminate with the Lite ID of the transfer to the other peer of the transfer.
func (v *VirtualPacketConn) sendTerminate() {
	sequence := atomic.AddUint32(&v.Peer.messageSequence, 1)

	if v.isFile {
		v.Peer.sendTransfer(protocol.TransferControlTerminate, protocol.TransferProtocolPDT, v.fileHash, v.liteID, 0, 0, sequence)
	} else {
		v.Peer.sendGetBlock(protocol.GetBlockControlTerminate, v.blockchainPublicKey, v.liteID, 0, nil, sequence)
	}
}

// liteTransfer returns the transfer with the Lite ID if the peer is the other peer of that transfer.
func (peer *PeerInfo) liteTransfer(liteID protocol.LiteID) (v *VirtualPacketConn) {
	session := peer.Backend.networks.LiteRouter.LookupLiteID(liteID)
	if session == nil || !session.PublicKey.Equal(peer.PublicKey) {
		return nil
	}

	v, _ = session.Data.(*VirtualPacketConn)
	return v
}

// receiveData receives incoming data via an external message. Non-blocking.
// It is an acknowledgment packet at the peer that serves the transfer, and a data packet at the peer that requested it.
// The peer that requested the transfer acknowledges data packets after the data is complete, until the Lite ID expires.
func (v *VirtualPacketConn) receiveData(data []byte) {
	if v.sender != nil {
		// An acknowledgment packet that ends the transfer ends the writing of the data with its error, and finish ends the transfer.
		v.sender.ReceiveAck(data)
	} else if v.receiver != nil {
		if err := v.receiver.ReceiveData(data); err != nil {
			v.end(err)
		} else if v.receiver.Complete() {
			v.terminate(TransferEndComplete, errTransferEnded)
		}
	}
}

// terminate ends the transfer at this peer with the reason. Reading and writing the data of the transfer return the error, unless the data is complete.
// It returns false if the transfer ended before.
func (v *VirtualPacketConn) terminate(reason int, err error) (ended bool) {
	v.Lock()
	defer v.Unlock()

	if v.closed { // if already closed, take no action
		return false
	}

	v.closed = true
	v.reason = reason
	v.ended = time.Now()

	atomic.AddInt32(&v.Peer.transfers, -1)

	if v.sender != nil {
		v.sender.End(err)
	}
	if v.receiver != nil {
		v.receiver.End(err)
	}

	return true
}

// end ends the transfer at this peer for a reason of its own, with the error. It sends Terminate to the other peer of the transfer, unless the transfer ended before.
// At the peer that requested the transfer, a transfer whose data is complete ends as complete.
func (v *VirtualPacketConn) end(err error) {
	if v.receiver != nil && v.receiver.Complete() {
		v.terminate(TransferEndComplete, errTransferEnded)
	} else if v.terminate(TransferEndLocal, err) {
		v.sendTerminate()
	}
}

// finish is called by the peer that serves the transfer when the writing of the data ended: with all data written, or with an error.
// With all data written it waits until all data is acknowledged or the transfer ended. A transfer whose data was not written to its end is ended with Terminate.
func (v *VirtualPacketConn) finish(errWrite error) (err error) {
	if errWrite == nil {
		if errWrite = v.sender.Close(); errWrite == nil {
			v.terminate(TransferEndComplete, errTransferEnded)
			return nil
		}
	}

	v.end(errWrite)

	return errWrite
}

// Terminate ends the transfer at this peer with the reason, see TransferEndX. It sends no message to the other peer of the transfer.
func (v *VirtualPacketConn) Terminate(reason int) (err error) {
	switch reason {
	case TransferEndTerminate:
		err = errTransferTerminate
	case TransferEndExpired:
		err = errTransferExpired
	case TransferEndNotAvailable:
		err = errTransferNotAvailable
	default:
		err = errTransferEnded
	}

	v.terminate(reason, err)

	return nil
}

// IsTerminated checks if the connection is terminated
func (v *VirtualPacketConn) IsTerminated() bool {
	return v.closed
}

// sequenceTerminate is a wrapper for sequenece termination (invalidation or expiration)
func (v *VirtualPacketConn) sequenceTerminate() {
	v.Terminate(TransferEndExpired)
}

// GetTerminateReason returns the termination reason. 0 = Not yet terminated.
func (v *VirtualPacketConn) GetTerminateReason() int {
	return v.reason
}

// Ended returns when the transfer ended at this peer. It is the zero time while the transfer runs.
func (v *VirtualPacketConn) Ended() (ended time.Time) {
	v.Lock()
	defer v.Unlock()

	return v.ended
}

// BytesTransferred returns the count of bytes of the data of the transfer that arrived at the peer that requested it:
// the bytes acknowledged at the peer that serves the transfer, the bytes received at the peer that requested it.
func (v *VirtualPacketConn) BytesTransferred() (count uint64) {
	if v.sender != nil {
		return v.sender.Stats().BytesAcknowledged
	} else if v.receiver != nil {
		return v.receiver.Stats().BytesReceived
	}

	return 0
}

// DataSize returns the size of the data of the transfer, which for a file transfer is the header and the file data.
// known is false while this peer does not know the size: at the peer that requested a file transfer until it has read the header, and for a block transfer.
func (v *VirtualPacketConn) DataSize() (size uint64, known bool) {
	v.Lock()
	defer v.Unlock()

	return v.dataSize, v.dataSizeKnown
}

// setFileDataSize sets the size of the data of a file transfer: the header and the file data of the given size.
func (v *VirtualPacketConn) setFileDataSize(transferSize uint64) {
	v.Lock()
	defer v.Unlock()

	v.dataSize, v.dataSizeKnown = math.MaxUint64, true
	if transferSize <= math.MaxUint64-protocol.FileTransferHeaderSize {
		v.dataSize = protocol.FileTransferHeaderSize + transferSize
	}
}

// SenderStats returns the statistics of the sender of the data of the transfer. ok is false at the peer that requested the transfer.
func (v *VirtualPacketConn) SenderStats() (stats pdt.SenderStats, ok bool) {
	if v.sender == nil {
		return stats, false
	}

	return v.sender.Stats(), true
}

// ReceiverStats returns the statistics of the receiver of the data of the transfer. ok is false at the peer that serves the transfer.
func (v *VirtualPacketConn) ReceiverStats() (stats pdt.ReceiverStats, ok bool) {
	if v.receiver == nil {
		return stats, false
	}

	return v.receiver.Stats(), true
}

// transferReader reads the data of a transfer at the peer that requested it.
type transferReader struct {
	v *VirtualPacketConn
}

// Read reads the data of the transfer in order. It returns io.EOF after the last byte, and the error of the transfer if it ended before.
func (reader transferReader) Read(p []byte) (n int, err error) {
	return reader.v.receiver.Read(p)
}

// Close ends the reading. If the data of the transfer is not complete, it ends the transfer.
func (reader transferReader) Close() (err error) {
	reader.v.end(io.ErrClosedPipe)

	return reader.v.receiver.Close()
}

// readEnd reads the end of the data of the transfer. If data follows instead, it ends the transfer and returns an error.
func (reader transferReader) readEnd() (err error) {
	var data [1]byte

	if n, err := reader.Read(data[:]); n > 0 {
		reader.v.end(errTransferDataAfterEnd)
		return errTransferDataAfterEnd
	} else if err != io.EOF {
		return err
	}

	return nil
}
