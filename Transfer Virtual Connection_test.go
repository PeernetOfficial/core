/*
File Name:  Transfer Virtual Connection_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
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
