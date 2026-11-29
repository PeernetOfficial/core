/*
File Name:  Transfer Virtual Connection_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// testTransfer registers a transfer with the peer under a new random Lite ID.
func testTransfer(t *testing.T, peer *PeerInfo) (virtualConn *VirtualPacketConn, liteID protocol.LiteID) {
	rand.Read(liteID[:])

	virtualConn = newVirtualPacketConn(peer)
	virtualConn.liteID = liteID
	if _, registered := peer.Backend.networks.LiteRouter.RegisterLiteID(liteID, peer.PublicKey, &peer.packetKeys, virtualConn, time.Minute, virtualConn.sequenceTerminate); !registered {
		t.Fatal("Lite ID not registered")
	}
	t.Cleanup(func() { virtualConn.Terminate(3) })

	return virtualConn, liteID
}

// testTransferMessage returns the decoded Transfer message with the control and the Lite ID.
func testTransferMessage(t *testing.T, control uint8, liteID protocol.LiteID) (msg *protocol.MessageTransfer) {
	raw, err := protocol.EncodeTransfer(control, protocol.TransferProtocolUDT, make([]byte, protocol.HashSize), liteID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if msg, err = protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}}); err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestTransferTerminate checks that a Terminate message ends the transfer with the Lite ID it carries if its sender is the other peer of that transfer.
// A Terminate message of another peer, or with another Lite ID, ends no transfer.
func TestTransferTerminate(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)
	other, _, _ := testPeerSocket(t, backend, network)

	transfer1, liteID1 := testTransfer(t, peer)
	transfer2, _ := testTransfer(t, peer)

	var liteIDUnknown protocol.LiteID
	rand.Read(liteIDUnknown[:])

	other.cmdTransfer(testTransferMessage(t, protocol.TransferControlTerminate, liteID1), nil)
	peer.cmdTransfer(testTransferMessage(t, protocol.TransferControlTerminate, liteIDUnknown), nil)

	if transfer1.IsTerminated() || transfer2.IsTerminated() {
		t.Fatalf("Terminate of another peer and with another Lite ID: transfer terminated %t, other transfer %t", transfer1.IsTerminated(), transfer2.IsTerminated())
	}

	peer.cmdTransfer(testTransferMessage(t, protocol.TransferControlTerminate, liteID1), nil)

	if !transfer1.IsTerminated() || transfer1.GetTerminateReason() != 2 {
		t.Errorf("Terminate of the peer of the transfer: terminated %t, reason %d, expected reason 2", transfer1.IsTerminated(), transfer1.GetTerminateReason())
	}
	if transfer2.IsTerminated() {
		t.Errorf("Terminate of the peer of the transfer: its other transfer is terminated")
	}
}

// testGetBlockMessage returns the decoded Get Block message with the control, the transfer protocol and the Lite ID. A request is for block 0 of the blockchain in version 0.
func testGetBlockMessage(t *testing.T, control, transferProtocol uint8, blockchainPublicKey ed25519.PublicKey, liteID protocol.LiteID) (msg *protocol.MessageGetBlock) {
	raw, err := protocol.EncodeGetBlock(control, transferProtocol, blockchainPublicKey, liteID, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if msg, err = protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}}); err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestGetBlockTerminate checks that a Terminate message ends the transfer with the Lite ID it carries if its sender is the other peer of that transfer.
// A Terminate message of another peer, or with another Lite ID, ends no transfer.
func TestGetBlockTerminate(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)
	other, _, _ := testPeerSocket(t, backend, network)

	transfer1, liteID1 := testTransfer(t, peer)
	transfer2, _ := testTransfer(t, peer)

	var liteIDUnknown protocol.LiteID
	rand.Read(liteIDUnknown[:])

	other.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlTerminate, protocol.TransferProtocolUDT, peer.PublicKey, liteID1), nil)
	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlTerminate, protocol.TransferProtocolUDT, peer.PublicKey, liteIDUnknown), nil)

	if transfer1.IsTerminated() || transfer2.IsTerminated() {
		t.Fatalf("Terminate of another peer and with another Lite ID: transfer terminated %t, other transfer %t", transfer1.IsTerminated(), transfer2.IsTerminated())
	}

	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlTerminate, protocol.TransferProtocolUDT, peer.PublicKey, liteID1), nil)

	if !transfer1.IsTerminated() || transfer1.GetTerminateReason() != 2 {
		t.Errorf("Terminate of the peer of the transfer: terminated %t, reason %d, expected reason 2", transfer1.IsTerminated(), transfer1.GetTerminateReason())
	}
	if transfer2.IsTerminated() {
		t.Errorf("Terminate of the peer of the transfer: its other transfer is terminated")
	}
}

// TestGetBlockTransferProtocol checks that a request for blocks with a transfer protocol other than UDT starts no transfer, and that one with UDT does.
func TestGetBlockTransferProtocol(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 3)
	peer, _, _ := testPeerSocket(t, backend, network)

	var liteIDOther, liteIDUDT protocol.LiteID
	rand.Read(liteIDOther[:])
	rand.Read(liteIDUDT[:])

	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlRequestStart, 1, backend.peerPublicKey, liteIDOther), nil)
	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlRequestStart, protocol.TransferProtocolUDT, backend.peerPublicKey, liteIDUDT), nil)

	for deadline := time.Now().Add(5 * time.Second); peer.liteTransfer(liteIDUDT) == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("transfer protocol UDT: no transfer started")
		}
	}
	if peer.liteTransfer(liteIDOther) != nil {
		t.Errorf("transfer protocol 1: transfer started")
	}

	peer.liteTransfer(liteIDUDT).Terminate(3)
}
