/*
File Name:  Transfer Virtual Connection.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

This file defines a virtual connection between a transfer protocol and Peernet messages.
If either the downstream transfer protocol or upstream Peernet messages indicate termination, the virtual connection ceases to exist.
*/

package core

import (
	"sync"
	"sync/atomic"

	"github.com/PeernetOfficial/core/protocol"
)

// VirtualPacketConn is a virtual connection.
type VirtualPacketConn struct {
	Peer *PeerInfo

	// Stats are maintained by the caller
	Stats interface{}

	// Sequence that is registered for the transfer. It is nil if none is.
	sequence *protocol.SequenceExpiry

	// Lite ID identifies the lite packets of the transfer. It is valid only for the duration of the transfer.
	liteID protocol.LiteID

	// data channel
	incomingData chan []byte
	outgoingData chan []byte

	// internal data
	closed            bool
	terminationSignal chan struct{} // The termination signal shall be used by the underlying protocol to detect upstream termination.
	reason            int           // Reason why it was closed
	sync.Mutex
}

// newVirtualPacketConn creates a new virtual connection (both incoming and outgoing). The transfer counts as running with the peer until the connection is terminated.
func newVirtualPacketConn(peer *PeerInfo) (v *VirtualPacketConn) {
	v = &VirtualPacketConn{
		Peer:              peer,
		incomingData:      make(chan []byte, 512),
		outgoingData:      make(chan []byte),
		terminationSignal: make(chan struct{}),
	}

	atomic.AddInt32(&peer.transfers, 1)

	go v.writeForward()

	return
}

// writeForward forwards outgoing data in lite packets
func (v *VirtualPacketConn) writeForward() {
	for {
		select {
		case data := <-v.outgoingData:
			v.Peer.sendLiteData(data, v.liteID)

		case <-v.terminationSignal:
			return
		}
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
func (v *VirtualPacketConn) receiveData(data []byte) {
	if v.IsTerminated() {
		return
	}

	// pass the data on
	select {
	case v.incomingData <- data:
	case <-v.terminationSignal:
	default:
		// packet lost
	}
}

// Terminate closes the connection. Do not call this function manually. Use the underlying protocol's function to close the connection.
// Reason: 404 = Remote peer does not store file (upstream), 2 = Remote termination signal (upstream), 3 = Sequence invalidation or expiration (upstream), 1000+ = Transfer protocol indicated closing (downstream)
func (v *VirtualPacketConn) Terminate(reason int) (err error) {
	v.Lock()
	defer v.Unlock()

	if v.closed { // if already closed, take no action
		return
	}

	v.closed = true
	v.reason = reason
	close(v.terminationSignal)

	atomic.AddInt32(&v.Peer.transfers, -1)

	return
}

// IsTerminated checks if the connection is terminated
func (v *VirtualPacketConn) IsTerminated() bool {
	return v.closed
}

// sequenceTerminate is a wrapper for sequenece termination (invalidation or expiration)
func (v *VirtualPacketConn) sequenceTerminate() {
	v.Terminate(3)
}

// Close provides a Close function to be called by the underlying transfer protocol.
// Do not call the function manually; otherwise the underlying transfer protocol may not have time to send a termination message (and the remote peer would subsequently try to reconnect).
// Rather, use the underlying transfer protocol's close function.
func (v *VirtualPacketConn) Close(reason int) (err error) {
	if v.sequence != nil {
		v.Peer.Backend.networks.Sequences.InvalidateSequence(v.Peer.PublicKey, v.sequence.SequenceNumber, true)
	}
	return v.Terminate(reason)
}

// CloseLinger is to be called by the underlying transfer protocol when it will close the socket soon after lingering around.
// Lingering happens to resend packets at the end of transfer, when it is not immediately known whether the remote peer received all packets.
func (v *VirtualPacketConn) CloseLinger(reason int) (err error) {
	v.reason = reason
	return nil
}

// GetTerminateReason returns the termination reason. 0 = Not yet terminated.
func (v *VirtualPacketConn) GetTerminateReason() int {
	return v.reason
}
