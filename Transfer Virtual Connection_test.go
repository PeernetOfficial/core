/*
File Name:  Transfer Virtual Connection_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testTransfer registers a transfer with the peer under a new random Lite ID.
func testTransfer(t *testing.T, peer *PeerInfo) (virtualConn *VirtualPacketConn, liteID protocol.LiteID) {
	rand.Read(liteID[:])

	virtualConn = newVirtualPacketConn(peer, false)
	virtualConn.liteID = liteID
	if _, registered := peer.Backend.networks.LiteRouter.RegisterLiteID(liteID, peer.PublicKey, &peer.packetKeys, virtualConn, time.Minute, virtualConn.sequenceTerminate); !registered {
		t.Fatal("Lite ID not registered")
	}
	t.Cleanup(func() { virtualConn.Terminate(3) })

	return virtualConn, liteID
}

// testTransferMessage returns the decoded Transfer message with the control and the Lite ID.
func testTransferMessage(t *testing.T, control uint8, liteID protocol.LiteID) (msg *protocol.MessageTransfer) {
	raw, err := protocol.EncodeTransfer(control, protocol.TransferProtocolPDT, make([]byte, protocol.HashSize), liteID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if msg, err = protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}}); err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestTransferEnd checks that a Not available and a Terminate message end the transfer with the Lite ID they carry if their sender is the other peer of that transfer.
// Such a message of another peer, or with another Lite ID, ends no transfer.
func TestTransferEnd(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)
	other, _, _ := testPeerSocket(t, backend, network)

	for _, test := range []struct {
		name    string
		control uint8
		reason  int
	}{
		{"Not available", protocol.TransferControlNotAvailable, 404},
		{"Terminate", protocol.TransferControlTerminate, 2},
	} {
		transfer1, liteID1 := testTransfer(t, peer)
		transfer2, _ := testTransfer(t, peer)

		var liteIDUnknown protocol.LiteID
		rand.Read(liteIDUnknown[:])

		other.cmdTransfer(testTransferMessage(t, test.control, liteID1), nil)
		peer.cmdTransfer(testTransferMessage(t, test.control, liteIDUnknown), nil)

		if transfer1.IsTerminated() || transfer2.IsTerminated() {
			t.Fatalf("%s of another peer and with another Lite ID: transfer terminated %t, other transfer %t", test.name, transfer1.IsTerminated(), transfer2.IsTerminated())
		}

		peer.cmdTransfer(testTransferMessage(t, test.control, liteID1), nil)

		if !transfer1.IsTerminated() || transfer1.GetTerminateReason() != test.reason {
			t.Errorf("%s of the peer of the transfer: terminated %t, reason %d, expected reason %d", test.name, transfer1.IsTerminated(), transfer1.GetTerminateReason(), test.reason)
		}
		if transfer2.IsTerminated() {
			t.Errorf("%s of the peer of the transfer: its other transfer is terminated", test.name)
		}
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

// TestGetBlockEnd checks that a Not available and a Terminate message end the transfer with the Lite ID they carry if their sender is the other peer of that transfer.
// Such a message of another peer, or with another Lite ID, ends no transfer.
func TestGetBlockEnd(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)
	other, _, _ := testPeerSocket(t, backend, network)

	for _, test := range []struct {
		name    string
		control uint8
		reason  int
	}{
		{"Not available", protocol.GetBlockControlNotAvailable, 404},
		{"Terminate", protocol.GetBlockControlTerminate, 2},
	} {
		transfer1, liteID1 := testTransfer(t, peer)
		transfer2, _ := testTransfer(t, peer)

		var liteIDUnknown protocol.LiteID
		rand.Read(liteIDUnknown[:])

		other.cmdGetBlock(testGetBlockMessage(t, test.control, protocol.TransferProtocolPDT, peer.PublicKey, liteID1), nil)
		peer.cmdGetBlock(testGetBlockMessage(t, test.control, protocol.TransferProtocolPDT, peer.PublicKey, liteIDUnknown), nil)

		if transfer1.IsTerminated() || transfer2.IsTerminated() {
			t.Fatalf("%s of another peer and with another Lite ID: transfer terminated %t, other transfer %t", test.name, transfer1.IsTerminated(), transfer2.IsTerminated())
		}

		peer.cmdGetBlock(testGetBlockMessage(t, test.control, protocol.TransferProtocolPDT, peer.PublicKey, liteID1), nil)

		if !transfer1.IsTerminated() || transfer1.GetTerminateReason() != test.reason {
			t.Errorf("%s of the peer of the transfer: terminated %t, reason %d, expected reason %d", test.name, transfer1.IsTerminated(), transfer1.GetTerminateReason(), test.reason)
		}
		if transfer2.IsTerminated() {
			t.Errorf("%s of the peer of the transfer: its other transfer is terminated", test.name)
		}
	}
}

// TestGetBlockTransferProtocol checks that a request for blocks with a transfer protocol other than PDT starts no transfer, and that one with PDT does.
func TestGetBlockTransferProtocol(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 3)
	peer, _, _ := testPeerSocket(t, backend, network)

	var liteIDOther, liteIDPDT protocol.LiteID
	rand.Read(liteIDOther[:])
	rand.Read(liteIDPDT[:])

	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlRequestStart, 1, backend.peerPublicKey, liteIDOther), nil)
	peer.cmdGetBlock(testGetBlockMessage(t, protocol.GetBlockControlRequestStart, protocol.TransferProtocolPDT, backend.peerPublicKey, liteIDPDT), nil)

	for deadline := time.Now().Add(5 * time.Second); peer.liteTransfer(liteIDPDT) == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("transfer protocol PDT: no transfer started")
		}
	}
	if peer.liteTransfer(liteIDOther) != nil {
		t.Errorf("transfer protocol 1: transfer started")
	}

	peer.liteTransfer(liteIDPDT).Terminate(3)
}

// TestFileRequestNotAvailable checks that a file request returns with an error when the peer does not store the file: the peer answers Not available with the Lite ID of the request.
// The request returns within a second.
func TestFileRequestNotAvailable(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 0)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	var err error
	if backendB.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	// The Transfer messages that the two peers send.
	var sentA, sentB []*protocol.MessageTransfer
	var sentMutex sync.Mutex
	filter := func(sent *[]*protocol.MessageTransfer) func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		return func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
			if packet.Command == protocol.CommandTransfer {
				msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: *packet})
				if err != nil {
					t.Errorf("Transfer message sent: %v", err)
					return
				}

				sentMutex.Lock()
				*sent = append(*sent, msg)
				sentMutex.Unlock()
			}
		}
	}
	backendA.Filters.PacketOut = filter(&sentA)
	backendB.Filters.PacketOut = filter(&sentB)

	hash := make([]byte, protocol.HashSize)
	rand.Read(hash)

	done := make(chan error)
	go func() {
		_, _, _, _, err := peerB.FileTransferRequest(hash, 0, 100)
		done <- err
	}()

	select {
	case err := <-done:
		if err != errTransferNotAvailable {
			t.Errorf("the file request returned the error %v, expected %v", err, errTransferNotAvailable)
		}
	case <-time.After(time.Second):
		t.Fatalf("the file request did not return within a second")
	}

	sentMutex.Lock()
	defer sentMutex.Unlock()
	if len(sentA) != 1 || len(sentB) != 1 {
		t.Fatalf("%d Transfer messages sent by the requesting peer and %d by the other, expected 1 each", len(sentA), len(sentB))
	}
	if sentB[0].Control != protocol.TransferControlNotAvailable || sentB[0].LiteID != sentA[0].LiteID || !bytes.Equal(sentB[0].Hash, hash) {
		t.Errorf("answer with control %d, Lite ID %s, hash %x, expected control 1, Lite ID %s, hash %x", sentB[0].Control, sentB[0].LiteID, sentB[0].Hash, sentA[0].LiteID, hash)
	}
}

// TestTransferFileDataSize checks the size of the data of a file transfer: the header and the file data. It is not known before it is set, and the highest size if the sum is above it.
func TestTransferFileDataSize(t *testing.T) {
	for _, test := range []struct{ transferSize, expected uint64 }{
		{0, 24},
		{1000, 1024},
		{math.MaxUint64 - 25, math.MaxUint64 - 1},
		{math.MaxUint64 - 24, math.MaxUint64},
		{math.MaxUint64 - 23, math.MaxUint64},
		{math.MaxUint64, math.MaxUint64},
	} {
		v := &VirtualPacketConn{}
		if size, known := v.DataSize(); size != 0 || known {
			t.Fatalf("size of the data %d, known %t, before it is set", size, known)
		}

		v.setFileDataSize(test.transferSize)
		if size, known := v.DataSize(); size != test.expected || !known {
			t.Errorf("file data of %d bytes: size of the data %d, known %t. Expected %d.", test.transferSize, size, known, test.expected)
		}
	}
}
