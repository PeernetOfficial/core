/*
File Name:  Transfer Relay_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testRelayNetwork is a peer A, a relay R and a peer B on the loopback address, each processing packets until the test ends.
// A and B have no connection to each other; each has the relay in its peer list, and the relay has both.
type testRelayNetwork struct {
	backendA, backendR, backendB *Backend
	relayAtA                     *PeerInfo // R in the peer list of A
	peerB                        *PeerInfo // B as A reaches it: a virtual peer via the relay

	sync.Mutex
	relaysAtR []*protocol.MessageRelay // Relay messages received by R
	relaysAtB []*protocol.MessageRelay // Relay messages received by B
	relaysOut int                      // Relay messages sent by A
}

// testRelayPeers returns a peer A, a relay R and a peer B. The blockchain of B has the given height.
func testRelayPeers(t *testing.T, heightB int) (net *testRelayNetwork) {
	testRootPeers(t)

	net = &testRelayNetwork{}

	backendA, networkA := testBackendLive(t, 0)
	backendR, networkR := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, heightB)
	net.backendA, net.backendR, net.backendB = backendA, backendR, backendB

	net.relayAtA = testConnect(backendA, networkA, backendR, networkR)
	testConnect(backendB, networkB, backendR, networkR)
	testConnect(backendR, networkR, backendA, networkA)
	testConnect(backendR, networkR, backendB, networkB)

	net.peerB = &PeerInfo{Backend: backendA, PublicKey: backendB.peerPublicKey, isVirtual: true, relayPeer: net.relayAtA}

	record := func(list *[]*protocol.MessageRelay) func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		return func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
			if relay, ok := message.(*protocol.MessageRelay); ok {
				net.Lock()
				*list = append(*list, relay)
				net.Unlock()
			}
		}
	}
	backendR.Filters.MessageIn = record(&net.relaysAtR)
	backendB.Filters.MessageIn = record(&net.relaysAtB)
	backendA.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		if packet.Command == protocol.CommandRelay {
			net.Lock()
			net.relaysOut++
			net.Unlock()
		}
	}

	return net
}

// counts returns the count of Relay messages that R received, and how many of them have the LITE and the FILE flag. It returns the count of those B received and of those A sent.
func (net *testRelayNetwork) counts() (atR, lite, file, atB, sentA int) {
	net.Lock()
	defer net.Unlock()

	for _, relay := range net.relaysAtR {
		if relay.Lite {
			lite++
		}
		if relay.File {
			file++
		}
	}

	return len(net.relaysAtR), lite, file, len(net.relaysAtB), net.relaysOut
}

// reset forgets the Relay messages counted so far.
func (net *testRelayNetwork) reset() {
	net.Lock()
	defer net.Unlock()

	net.relaysAtR, net.relaysAtB, net.relaysOut = nil, nil, 0
}

// TestRelayBlockDownload requests blocks from a peer that is reached via a relay, through the packet workers of three backends on the loopback address.
// The request and the lite packets of the transfer are sent in Relay messages through the relay, in both directions, without the FILE flag.
// A request for a blockchain that the peer does not store returns with an error: Not available arrives through the relay.
func TestRelayBlockDownload(t *testing.T) {
	net := testRelayPeers(t, 5)

	blocks, err := testBlockDownload(t, "blocks 1 to 3", net.peerB, net.backendB.peerPublicKey, 0, []protocol.BlockRange{{Offset: 1, Limit: 3}}, 10*time.Second)
	if err != nil {
		t.Fatalf("blocks 1 to 3: %v", err)
	} else if len(blocks) != 3 {
		t.Fatalf("blocks 1 to 3: received %d blocks, expected 3", len(blocks))
	}

	for n, block := range blocks {
		if expected, _, _ := net.backendB.UserBlockchain.GetBlockRaw(uint64(1 + n)); !bytes.Equal(block, expected) {
			t.Errorf("block %d differs from the block of the peer", 1+n)
		}
	}

	// The request is one Relay message without the LITE flag; the lite packets go in both directions. The acknowledgment packet of the last data packet is under way when the download returns.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, _, _, atB, _ := net.counts(); atB >= 2 {
			break
		}
	}

	atR, lite, file, atB, _ := net.counts()
	t.Logf("Relay messages at the relay: %d, with LITE %d, with FILE %d; at B: %d", atR, lite, file, atB)
	if file != 0 || atR-lite != 1 || lite < 2 || atB < 2 {
		t.Errorf("Relay messages at the relay: %d, with LITE %d, with FILE %d; at B: %d; expected 1 without LITE, none with FILE", atR, lite, file, atB)
	}

	if net.backendA.PeerlistLookup(net.backendB.peerPublicKey) != nil || net.backendB.PeerlistLookup(net.backendA.peerPublicKey) != nil {
		t.Error("A and B are in the peer list of each other")
	}

	// A blockchain that B does not store.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	start := time.Now()
	if _, err := testBlockDownload(t, "unknown blockchain", net.peerB, unknown, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}, 10*time.Second); err == nil {
		t.Error("unknown blockchain: no error returned")
	} else if elapsed := time.Since(start); elapsed > transferTimeoutFirst/2 {
		t.Errorf("unknown blockchain: returned after %s, expected Not available to end the request", elapsed)
	}
}

// testRelayFileRequest requests the file from the peer and reads it. It fails the test if that does not return within the timeout.
func testRelayFileRequest(t *testing.T, name string, peer *PeerInfo, hash []byte, timeout time.Duration) (data []byte, err error) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		reader, _, _, _, errR := peer.FileTransferRequest(hash, 0, math.MaxUint64)
		if errR != nil {
			err = errR
			return
		}
		defer reader.Close()

		data, err = io.ReadAll(reader)
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("%s: the file request did not return within %s", name, timeout)
	}

	return data, err
}

// TestRelayFileTransfer requests a file from a peer that is reached via a relay, through the packet workers of three backends on the loopback address.
// The request and the lite packets of the transfer are sent in Relay messages with the FILE flag through a relay that sets RELAY_FILE.
// A relay that does not forward them delivers nothing to the peer. If the relay does not set RELAY_FILE, the request fails without a message.
func TestRelayFileTransfer(t *testing.T) {
	previous := transferTimeoutFirst
	transferTimeoutFirst = 500 * time.Millisecond
	t.Cleanup(func() { transferTimeoutFirst = previous })

	net := testRelayPeers(t, 0)

	var err error
	if net.backendB.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	file := make([]byte, 300*1024+123)
	rand.Read(file)
	hash, _, err := net.backendB.UserWarehouse.CreateFile(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}

	// The relay forwards file transfers and A knows its feature bit array.
	net.backendR.Config.RelayFile = true
	net.relayAtA.Features = net.backendR.FeatureSupport()

	data, err := testRelayFileRequest(t, "relay with RELAY_FILE", net.peerB, hash, 30*time.Second)
	if err != nil {
		t.Fatalf("relay with RELAY_FILE: %v", err)
	} else if !bytes.Equal(data, file) {
		t.Fatalf("relay with RELAY_FILE: received %d bytes that differ from the file of %d bytes", len(data), len(file))
	}

	atR, lite, fileFlag, atB, _ := net.counts()
	t.Logf("Relay messages at the relay: %d, with LITE %d, with FILE %d; at B: %d", atR, lite, fileFlag, atB)
	if fileFlag != atR || atR-lite != 1 || lite < 2 {
		t.Errorf("Relay messages at the relay: %d, with LITE %d, with FILE %d; expected all with FILE and 1 without LITE", atR, lite, fileFlag)
	}

	// Let the lite packets that end the transfer pass before the next case counts.
	time.Sleep(time.Second)

	// The relay forwards no file transfer, A assumes it does: the request arrives at the relay and nothing at B.
	net.backendR.Config.RelayFile = false
	net.reset()

	if _, err := testRelayFileRequest(t, "relay that drops the FILE flag", net.peerB, hash, 15*time.Second); err == nil {
		t.Error("relay that drops the FILE flag: no error returned")
	}
	if atR, _, fileFlag, atB, _ := net.counts(); atR == 0 || fileFlag != atR || atB != 0 {
		t.Errorf("relay that drops the FILE flag: %d Relay messages at the relay, %d with FILE, %d at B; expected at least 1, all with FILE, none at B", atR, fileFlag, atB)
	}

	// The relay does not set RELAY_FILE: the request fails and A sends no message.
	net.relayAtA.Features = net.backendR.FeatureSupport()
	net.reset()

	start := time.Now()
	if _, err := testRelayFileRequest(t, "relay without RELAY_FILE", net.peerB, hash, 15*time.Second); err == nil {
		t.Error("relay without RELAY_FILE: no error returned")
	} else if elapsed := time.Since(start); elapsed > transferTimeoutFirst/2 {
		t.Errorf("relay without RELAY_FILE: returned after %s, expected at once", elapsed)
	}
	if _, _, _, _, sentA := net.counts(); sentA != 0 {
		t.Errorf("relay without RELAY_FILE: %d Relay messages sent, expected none", sentA)
	}

	// The relay has no connection: the request fails at once, with the error of sending it.
	relayPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	relay := &PeerInfo{Backend: net.backendA, PublicKey: relayPublicKey, Features: 1 << protocol.FeatureRelayFile}
	peer := &PeerInfo{Backend: net.backendA, PublicKey: net.backendB.peerPublicKey, isVirtual: true, relayPeer: relay}

	start = time.Now()
	if _, err := testRelayFileRequest(t, "relay without a connection", peer, hash, 15*time.Second); err == nil {
		t.Error("relay without a connection: no error returned")
	} else if elapsed := time.Since(start); elapsed > transferTimeoutFirst/2 {
		t.Errorf("relay without a connection: returned after %s, expected at once", elapsed)
	}

	// The same holds for a block request. No transfer is running with the peer after the two requests.
	start = time.Now()
	if _, _, err := peer.BlockTransferRequest(peer.PublicKey, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}); err == nil {
		t.Error("block request, relay without a connection: no error returned")
	} else if elapsed := time.Since(start); elapsed > transferTimeoutFirst/2 {
		t.Errorf("block request, relay without a connection: returned after %s, expected at once", elapsed)
	}
	if count := atomic.LoadInt32(&peer.transfers); count != 0 {
		t.Errorf("relay without a connection: %d transfers are running with the peer", count)
	}

	// A block transfer through the same relay is not affected.
	if _, err := testBlockDownload(t, "blockchain without a block", net.peerB, net.backendB.peerPublicKey, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}, 10*time.Second); err == nil {
		t.Error("blockchain without a block: no error returned")
	}
	if atR, _, fileFlag, atB, _ := net.counts(); atR < 2 || fileFlag != 0 || atB < 1 {
		t.Errorf("block request: %d Relay messages at the relay, %d with FILE, %d at B; expected the request and Not available, none with FILE", atR, fileFlag, atB)
	}
}

// TestRelayReceiveRequest checks the Get Block and the Transfer message embedded in a Relay message: the end receiver answers the request through the relay.
// The FILE flag has to be set for a Transfer message and not set for a Get Block message; the Relay message is dropped otherwise.
// The answer is Not available here, since the peer stores neither the blockchain nor the file. It has the FILE flag if it is a Transfer message.
func TestRelayReceiveRequest(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	var err error
	if backend.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	relay, _, _ := testPeerSocket(t, backend, network)
	self := backend.peerPublicKey

	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	sender := testKeyPair(t, senderPrivateKey)
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)

	var liteID protocol.LiteID
	rand.Read(liteID[:])

	getBlock, err := protocol.EncodeGetBlock(protocol.GetBlockControlRequestStart, protocol.TransferProtocolPDT, unknown, liteID, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}})
	if err != nil {
		t.Fatal(err)
	}
	transfer, err := protocol.EncodeTransfer(protocol.TransferControlRequestStart, protocol.TransferProtocolPDT, make([]byte, protocol.HashSize), liteID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	const sequence = 1234

	for _, test := range []struct {
		name     string
		command  uint8
		payload  []byte
		flags    uint8
		answered bool
	}{
		{"Get Block", protocol.CommandGetBlock, getBlock, protocol.RelayFlagForwarded, true},
		{"Get Block with the FILE flag", protocol.CommandGetBlock, getBlock, protocol.RelayFlagForwarded | protocol.RelayFlagFile, false},
		{"Get Block with the LITE flag", protocol.CommandGetBlock, getBlock, protocol.RelayFlagForwarded | protocol.RelayFlagLite, false},
		{"Transfer with the FILE flag", protocol.CommandTransfer, transfer, protocol.RelayFlagForwarded | protocol.RelayFlagFile, true},
		{"Transfer", protocol.CommandTransfer, transfer, protocol.RelayFlagForwarded, false},
		{"Transfer with the LITE and the FILE flag", protocol.CommandTransfer, transfer, protocol.RelayFlagForwarded | protocol.RelayFlagLite | protocol.RelayFlagFile, false},
	} {
		msg := testRelay(t, sender, self, relay.PublicKey, senderPublicKey, relay.PublicKey, test.command, sequence, test.payload)

		out.reset()
		relay.cmdRelay(testRelayFlags(t, msg.EmbeddedPacketRaw, senderPublicKey, relay.PublicKey, test.flags))

		if !test.answered {
			if len(out.relays) != 0 {
				t.Errorf("%s: %d Relay messages sent, expected none", test.name, len(out.relays))
			}
			continue
		}

		if len(out.relays) != 1 {
			t.Errorf("%s: %d Relay messages sent, expected 1", test.name, len(out.relays))
			continue
		}

		// The answer goes to the relay, names the original sender and has the FILE flag as the request.
		answer := out.relays[0]
		if !out.receivers[0].Equal(relay.PublicKey) || !answer.Peer.Equal(senderPublicKey) || answer.Flags != test.flags&^protocol.RelayFlagForwarded {
			t.Errorf("%s: the answer is not sent to the relay, does not name the original sender or has the flags %#x", test.name, answer.Flags)
		}

		decoded, err := protocol.PacketDecryptRelay(answer.EmbeddedPacketRaw, sender, self, relay.PublicKey, nil)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		} else if decoded.Command != test.command || decoded.Sequence != sequence {
			t.Errorf("%s: answer with command %d and sequence %d", test.name, decoded.Command, decoded.Sequence)
			continue
		}

		raw := &protocol.MessageRaw{PacketRaw: *decoded}
		if test.command == protocol.CommandGetBlock {
			if answerMsg, err := protocol.DecodeGetBlock(raw); err != nil || answerMsg.Control != protocol.GetBlockControlNotAvailable || answerMsg.LiteID != liteID {
				t.Errorf("%s: the answer is not Not available with the Lite ID of the request: %v", test.name, err)
			}
		} else if answerMsg, err := protocol.DecodeTransfer(raw); err != nil || answerMsg.Control != protocol.TransferControlNotAvailable || answerMsg.LiteID != liteID {
			t.Errorf("%s: the answer is not Not available with the Lite ID of the request: %v", test.name, err)
		}
	}
}

// TestRelayFindNode looks up a peer that answers via a relay only, through the packet workers of three backends on the loopback address.
// The relay reports the peer with an address at which it does not answer. The Announcement is then sent in a Relay message, and the Response arrives through the relay.
// FindNode returns the peer as it is reached via the relay, with the blockchain version and height of the Response. Blocks are downloaded from that peer.
func TestRelayFindNode(t *testing.T) {
	net := testRelayPeers(t, 3)
	backendA, keyB := net.backendA, net.backendB.peerPublicKey

	previous := recentContacts
	recentContacts = make(map[[ed25519.PublicKeySize]byte]*recentContactInfo)
	t.Cleanup(func() { recentContacts = previous })

	// B as the relay reports it: at the address of a socket that nobody reads.
	_, silent := testSocket(t)
	reported := &PeerInfo{Backend: backendA, PublicKey: keyB, isVirtual: true, targetAddresses: []*peerAddress{{IP: silent.IP, Port: uint16(silent.Port), PortInternal: uint16(silent.Port)}}, traversePeer: net.relayAtA}

	// The answer of the relay is set here: a peer does not report a peer that it is connected to via the loopback address. The request to B is sent as a peer sends it.
	backendA.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			if bytes.Equal(node.ID, net.relayAtA.PublicKey) {
				request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: net.relayAtA, Closest: []*dht.Node{{ID: keyB, Info: reported}}})
				request.Done()
			} else {
				node.Info.(*PeerInfo).sendAnnouncementFindPeer(request)
			}
		}
	}

	var peer *PeerInfo
	done := make(chan struct{})
	go func() {
		_, peer, _ = backendA.FindNode(keyB, 10*time.Second)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the lookup did not return within 15s")
	}

	if peer == nil {
		t.Fatal("peer not found")
	} else if peer == reported || !peer.IsVirtual() || peer.relayPeer != net.relayAtA {
		t.Fatalf("the peer returned is not the peer as it is reached via the relay: as reported %t, virtual %t", peer == reported, peer.IsVirtual())
	} else if _, height, version := net.backendB.UserBlockchain.Header(); peer.BlockchainHeight != height || height != 3 || peer.BlockchainVersion != version {
		t.Errorf("blockchain of the peer returned: version %d, height %d, expected version %d, height %d", peer.BlockchainVersion, peer.BlockchainHeight, version, height)
	}
	if backendA.PeerlistLookup(keyB) != nil {
		t.Error("B is in the peer list of A")
	}

	// The peer returned is the one of the relayed peer list of A. B has A in its relayed peer list, via the relay.
	if relays := backendA.PeerlistRelayedLookup(keyB); len(relays) != 1 || relays[0] != peer {
		t.Errorf("the entry of B in the relayed peer list of A lists %d relays, expected the peer returned", len(relays))
	}
	if relays := net.backendB.PeerlistRelayedLookup(backendA.peerPublicKey); len(relays) != 1 || relays[0].Relay() != net.backendB.PeerlistLookup(net.backendR.peerPublicKey) {
		t.Errorf("the entry of A in the relayed peer list of B lists %d relays, expected the relay", len(relays))
	}

	// The blockchain of the peer, in the version and up to the height that the peer returned reports.
	blocks, err := testBlockDownload(t, "blocks of the peer", peer, peer.PublicKey, peer.BlockchainVersion, []protocol.BlockRange{{Offset: 0, Limit: peer.BlockchainHeight}}, 10*time.Second)
	if err != nil || len(blocks) != 3 {
		t.Fatalf("blocks of the peer: received %d blocks, expected 3: %v", len(blocks), err)
	}
	for n, block := range blocks {
		if expected, _, _ := net.backendB.UserBlockchain.GetBlockRaw(uint64(n)); !bytes.Equal(block, expected) {
			t.Errorf("block %d differs from the block of the peer", n)
		}
	}
}

// TestRelaySwarmStored requests stored data from a peer that is reached via a relay, through the packet workers of three backends on the loopback address.
// The requests and the answers are sent in Relay messages through the relay, without the FILE flag, and none exceeds a packet of 1232 bytes.
func TestRelaySwarmStored(t *testing.T) {
	net := testRelayPeers(t, 200)
	file := testFile(t, net.backendB, 2000)

	// 100 single blocks. A request through a relay names 66 block ranges, and its answer lists 65: two requests.
	var blocks []protocol.BlockRange
	for n := uint64(0); n < 200; n += 2 {
		blocks = append(blocks, protocol.BlockRange{Offset: n, Limit: 1})
	}

	var version uint64
	var blocksStored []protocol.BlockRange
	var filesStored [][]protocol.ByteRange
	var err error

	testWait(t, "blocks and file", 30*time.Second, func() {
		version, blocksStored, filesStored, err = net.peerB.SwarmRequestStored(net.backendB.peerPublicKey, blocks, testWholeFiles(file))
	})
	if err != nil {
		t.Fatalf("blocks and file: %v", err)
	}
	if version != 0 || !slices.Equal(blocksStored, blocks) || !testFilesEqual(filesStored, [][]protocol.ByteRange{{{Offset: 0, Size: 2000}}}) {
		t.Fatalf("blocks and file: version %d, %d block ranges, files %v", version, len(blocksStored), filesStored)
	}

	if atR, lite, fileFlag, atB, sentA := net.counts(); atR != 4 || lite != 0 || fileFlag != 0 || atB != 2 || sentA != 2 {
		t.Fatalf("blocks and file: %d Relay messages at the relay, %d with LITE, %d with FILE, %d at the peer, %d sent, expected 4, 0, 0, 2 and 2", atR, lite, fileFlag, atB, sentA)
	}

	// The largest Relay message is the first request: packet (68), Peer ID and flags (33), embedded packet (36) with the request of 66 block ranges (35 + 66 * 16).
	net.Lock()
	largest := 0
	for _, relay := range net.relaysAtR {
		largest = max(largest, protocol.PacketLengthMin+33+len(relay.EmbeddedPacketRaw))
	}
	net.Unlock()
	if largest != 1228 {
		t.Fatalf("blocks and file: the largest Relay message is %d bytes, expected 1228", largest)
	}

	// A blockchain that the peer stores no data of.
	net.reset()
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	testWait(t, "other blockchain", 30*time.Second, func() {
		_, _, _, err = net.peerB.SwarmRequestStored(other, blocks[:1], nil)
	})
	if err != ErrSwarmNotAvailable {
		t.Fatalf("other blockchain: %v, expected %v", err, ErrSwarmNotAvailable)
	}
	if atR, _, fileFlag, atB, sentA := net.counts(); atR != 2 || fileFlag != 0 || atB != 1 || sentA != 1 {
		t.Fatalf("other blockchain: %d Relay messages at the relay, %d at the peer, %d sent, expected 2, 1 and 1", atR, atB, sentA)
	}
}
