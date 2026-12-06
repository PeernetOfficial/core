/*
File Name:  Swarm Join_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// testAnnounceOut is an Announcement sent in a test.
type testAnnounceOut struct {
	receiver ed25519.PublicKey
	requests *protocol.Requests
}

// testAnnounceBackend returns a backend with a blockchain of the given height and the count of peers in the peer list and the routing table.
// Each Announcement that is sent is appended to out.
func testAnnounceBackend(t *testing.T, height, peers int) (backend *Backend, out *[]testAnnounceOut) {
	backend, network := testBackendLoopback(t)
	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, height)

	for n := 0; n < peers; n++ {
		peer, _, _ := testPeerSocket(t, backend, network)
		backend.nodesDHT.AddNode(&dht.Node{ID: peer.PublicKey, Info: peer})
	}
	if count := backend.nodesDHT.NumNodes(); count != peers {
		t.Fatalf("the routing table holds %d peers, expected %d", count, peers)
	}

	out = &[]testAnnounceOut{}
	backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		*out = append(*out, testAnnounceOut{receiverPublicKey, requests})
	}

	return backend, out
}

// testSwarmOut is a Swarm message sent in a test.
type testSwarmOut struct {
	receiver ed25519.PublicKey
	packet   *protocol.PacketRaw
	msg      *protocol.MessageSwarm
}

// testSwarmCollect appends each Swarm message that the backend sends to out, decoded from the payload of its packet.
func testSwarmCollect(t *testing.T, backend *Backend) (out *[]testSwarmOut) {
	out = &[]testSwarmOut{}

	backend.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		if packet.Command != 9 {
			t.Errorf("Swarm message sent with command %d", packet.Command)
		}

		msg, err := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: *packet})
		if err != nil {
			t.Errorf("Swarm message sent is not decoded: %v", err)
			return
		}

		*out = append(*out, testSwarmOut{peer.PublicKey, packet, msg})
	}

	return out
}

// testSwarmJoined returns the swarm of the blockchain as the backend joined it, nil if it is not joined.
func testSwarmJoined(backend *Backend, blockchainPublicKey ed25519.PublicKey) *swarmJoined {
	backend.swarms.Lock()
	defer backend.swarms.Unlock()

	return backend.swarms.joined[publicKey2Array(blockchainPublicKey)]
}

// TestSwarmJoinOwn checks the Join for the own blockchain: one Join with a valid blockchain record of the own blockchain
// to each of the 20 closest peers to the own Peer ID in the routing table, to all peers if there are fewer. The swarm of a blockchain of height 0 is not joined.
func TestSwarmJoinOwn(t *testing.T) {
	for _, test := range []struct {
		height, peers, expected int
	}{
		{0, 25, 0},
		{1, 0, 0},
		{1, 3, 3},
		{1, 20, 20},
		{3, 25, 20},
	} {
		backend, announcements := testAnnounceBackend(t, test.height, test.peers)
		out := testSwarmCollect(t, backend)
		self := backend.peerPublicKey
		now := time.Now()

		backend.swarmOwnDue(now)

		if len(*out) != test.expected || len(*announcements) != 0 {
			t.Fatalf("height %d, %d peers: %d Swarm messages and %d Announcements, expected %d and none", test.height, test.peers, len(*out), len(*announcements), test.expected)
		}
		if joined := testSwarmJoined(backend, self); (joined != nil) != (test.expected > 0) || joined != nil && len(joined.peers) != test.expected {
			t.Fatalf("height %d, %d peers: swarm joined %t, expected %t", test.height, test.peers, joined != nil, test.expected > 0)
		}

		// The receivers are the closest peers by XOR distance to the own Peer ID, each once.
		nodes := backend.nodesDHT.Nodes()
		sort.Slice(nodes, func(i, j int) bool {
			for n := range self {
				if a, b := nodes[i].ID[n]^self[n], nodes[j].ID[n]^self[n]; a != b {
					return a < b
				}
			}
			return false
		})

		for n, message := range *out {
			if !bytes.Equal(message.receiver, nodes[n].ID) {
				t.Fatalf("height %d, %d peers: Join %d is not sent to the peer of rank %d", test.height, test.peers, n, n)
			}

			// A Join is 118 bytes: control 0, the Peer ID of the blockchain and the blockchain record. It has no sequence.
			if len(message.packet.Payload) != 118 || message.packet.Payload[0] != 0 || message.packet.Sequence != 0 || message.msg.Control != protocol.SwarmControlJoin {
				t.Fatalf("height %d, %d peers: Swarm message %d of %d bytes with control %d", test.height, test.peers, n, len(message.packet.Payload), message.packet.Payload[0])
			}

			record := message.msg.Record
			if !record.PublicKey.Equal(self) || record.Version != 0 || record.Count != uint64(test.height) || record.Flags != protocol.BlockchainFlagCompleteBlocks {
				t.Fatalf("height %d, %d peers: blockchain record of version %d, count %d, flags %#x", test.height, test.peers, record.Version, record.Count, record.Flags)
			}
			if !protocol.BlockchainRecordValid(self, &record, now) || record.Time != uint32(now.Unix()) {
				t.Fatalf("height %d, %d peers: blockchain record is not valid, or its time is not the time of the Join", test.height, test.peers)
			}
		}
	}
}

// TestSwarmJoinDue checks when the swarm of the own blockchain is joined: the first time once it has a block and a peer to send to, then every 12 hours,
// and after a change of its version or height once the last Join is 10 minutes ago. It is left once the blockchain has no block.
func TestSwarmJoinDue(t *testing.T) {
	backend, _ := testAnnounceBackend(t, 0, 2)
	out := testSwarmCollect(t, backend)
	start := time.Now()

	// step checks the count of Swarm messages sent up to now and the last Join. An expectedLast below 0 means that the swarm is not joined.
	step := func(name string, after time.Duration, expectedMessages int, expectedLast time.Duration, expectedVersion, expectedHeight uint64) {
		t.Helper()

		backend.swarmOwnDue(start.Add(after))

		if len(*out) != expectedMessages {
			t.Fatalf("%s: %d Swarm messages sent, expected %d", name, len(*out), expectedMessages)
		}

		joined := testSwarmJoined(backend, backend.peerPublicKey)
		if expectedLast < 0 {
			if joined != nil {
				t.Fatalf("%s: the swarm is joined", name)
			}
			return
		}

		if joined == nil || !joined.time.Equal(start.Add(expectedLast)) {
			t.Fatalf("%s: unexpected time of the last Join", name)
		}
		if joined.version != expectedVersion || joined.count != expectedHeight || joined.flags != protocol.BlockchainFlagCompleteBlocks {
			t.Fatalf("%s: last Join of version %d, count %d, expected version %d, count %d", name, joined.version, joined.count, expectedVersion, expectedHeight)
		}
		if last := (*out)[len(*out)-1].msg; last.Control != protocol.SwarmControlJoin || last.Record.Version != expectedVersion || last.Record.Count != expectedHeight {
			t.Fatalf("%s: last Swarm message with control %d, version %d, count %d, expected a Join of version %d, count %d", name, last.Control, last.Record.Version, last.Record.Count, expectedVersion, expectedHeight)
		}
	}

	step("height 0", 0, 0, -1, 0, 0)
	step("height 0, a minute later", time.Minute, 0, -1, 0, 0)

	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, 1)

	first := 2 * time.Minute
	step("first block", first, 2, first, 0, 1)
	step("a minute after the Join", first+time.Minute, 2, first, 0, 1)
	step("a second before 12 hours after the Join", first+12*time.Hour-time.Second, 2, first, 0, 1)
	step("12 hours after the Join", first+12*time.Hour, 4, first+12*time.Hour, 0, 1)
	step("a minute after the second Join", first+12*time.Hour+time.Minute, 4, first+12*time.Hour, 0, 1)
	step("24 hours after the first Join", first+24*time.Hour, 6, first+24*time.Hour, 0, 1)

	// A block written less than 10 minutes after a Join is stated 10 minutes after it. Blocks written in between are stated together.
	third := first + 24*time.Hour
	testBlockchainAppend(t, backend, 1)
	step("block written, a minute after the Join", third+time.Minute, 6, third, 0, 1)
	testBlockchainAppend(t, backend, 2)
	step("blocks written, a second before 10 minutes after the Join", third+10*time.Minute-time.Second, 6, third, 0, 1)
	step("blocks written, 10 minutes after the Join", third+10*time.Minute, 8, third+10*time.Minute, 0, 4)
	step("a minute after the Join for the blocks", third+11*time.Minute, 8, third+10*time.Minute, 0, 4)

	// A block written 10 minutes or more after a Join is stated at the next check.
	fourth := third + 10*time.Minute
	step("an hour after the Join for the blocks", fourth+time.Hour, 8, fourth, 0, 4)
	testBlockchainAppend(t, backend, 1)
	step("block written an hour after the Join", fourth+time.Hour+time.Minute, 10, fourth+time.Hour+time.Minute, 0, 5)

	// The 12 hours count from the last Join.
	fifth := fourth + time.Hour + time.Minute
	step("12 hours after the Join before the last", fourth+12*time.Hour, 10, fifth, 0, 5)
	step("a second before 12 hours after the last Join", fifth+12*time.Hour-time.Second, 10, fifth, 0, 5)
	step("12 hours after the last Join", fifth+12*time.Hour, 12, fifth+12*time.Hour, 0, 5)

	// A change of the version alone is stated: a profile field is deleted, which removes its block, and another one is written.
	sixth := fifth + 12*time.Hour
	if _, _, status := backend.UserBlockchain.ProfileWrite([]blockchain.BlockRecordProfile{{Type: 100, Data: []byte{1}}}); status != blockchain.StatusOK {
		t.Fatalf("writing profile field: status %d", status)
	}
	step("profile field written", sixth+time.Hour, 14, sixth+time.Hour, 0, 6)

	if _, _, status := backend.UserBlockchain.ProfileDelete([]uint16{100}); status != blockchain.StatusOK {
		t.Fatalf("deleting profile field: status %d", status)
	}
	if _, _, status := backend.UserBlockchain.ProfileWrite([]blockchain.BlockRecordProfile{{Type: 101, Data: []byte{1}}}); status != blockchain.StatusOK {
		t.Fatalf("writing profile field: status %d", status)
	}
	step("version changed, a minute after the Join", sixth+time.Hour+time.Minute, 14, sixth+time.Hour, 0, 6)
	step("version changed, 10 minutes after the Join", sixth+time.Hour+10*time.Minute, 16, sixth+time.Hour+10*time.Minute, 1, 6)

	// The blockchain is deleted: the swarm is left with a Leave to the 2 peers, at the next check. The Leave carries the time of that check and has no sequence.
	seventh := sixth + time.Hour + 10*time.Minute
	if status, _ := backend.UserBlockchain.DeleteBlockchain(); status != blockchain.StatusOK {
		t.Fatalf("deleting the blockchain: status %d", status)
	}
	step("blockchain deleted", seventh+time.Minute, 18, -1, 0, 0)

	receivers := map[[32]byte]bool{}
	for _, message := range (*out)[16:] {
		receivers[publicKey2Array(message.receiver)] = true

		if len(message.packet.Payload) != 37 || message.packet.Payload[0] != 1 || message.packet.Sequence != 0 || message.msg.Control != protocol.SwarmControlLeave {
			t.Fatalf("blockchain deleted: Swarm message of %d bytes with control %d, expected a Leave", len(message.packet.Payload), message.packet.Payload[0])
		}
		if !message.msg.BlockchainPublicKey.Equal(backend.peerPublicKey) || message.msg.LeaveTime != uint32(start.Add(seventh+time.Minute).Unix()) {
			t.Fatalf("blockchain deleted: Leave for blockchain %x with the time %d", message.msg.BlockchainPublicKey, message.msg.LeaveTime)
		}
	}
	if len(receivers) != 2 || !receivers[publicKey2Array((*out)[0].receiver)] || !receivers[publicKey2Array((*out)[1].receiver)] {
		t.Fatalf("blockchain deleted: the Leave was not sent to the 2 peers of the Join")
	}

	step("a minute after the Leave", seventh+2*time.Minute, 18, -1, 0, 0)

	// A block is written: the swarm is joined at the next check, not 10 minutes after the last Join.
	testBlockchainAppend(t, backend, 1)
	_, _, version := backend.UserBlockchain.Header()
	step("block written after the Leave", seventh+3*time.Minute, 20, seventh+3*time.Minute, version, 1)

	// Without a peer in the routing table nothing is sent, and the Join stays due.
	backend, _ = testAnnounceBackend(t, 1, 0)
	out = testSwarmCollect(t, backend)

	step("no peer", 0, 0, -1, 0, 0)
}

// TestSwarmLeavePeers checks the peers a Leave is sent to: those that a Join was sent to in the last 24 hours and that are in the peer list.
// A Join is not sent to a peer that is reached via a relay, and one that is sent to no peer does not count.
func TestSwarmLeavePeers(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testSwarmCollect(t, backend)
	start := time.Now()

	blockchainPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	var peers []*PeerInfo
	for n := 0; n < 4; n++ {
		peer, _, _ := testPeerSocket(t, backend, network)
		peers = append(peers, peer)
	}

	// A peer that is reached via a relay, and a peer without a connection.
	relayedKey, _, _ := ed25519.GenerateKey(rand.Reader)
	unconnectedKey, _, _ := ed25519.GenerateKey(rand.Reader)
	relayed := &PeerInfo{Backend: backend, PublicKey: relayedKey, isVirtual: true, relayPeer: peers[0]}
	unconnected := &PeerInfo{Backend: backend, PublicKey: unconnectedKey}

	// receivers returns the receivers of the Swarm messages sent since the last call, and checks their control.
	// The message to the peer without a connection is left out: the filter is called with it, and sending it fails.
	sent := 0
	receivers := func(name string, control uint8) (keys map[[32]byte]int) {
		t.Helper()

		keys = map[[32]byte]int{}
		for _, message := range (*out)[sent:] {
			if message.msg.Control != control || !message.msg.BlockchainPublicKey.Equal(blockchainPublicKey) {
				t.Fatalf("%s: Swarm message with control %d for blockchain %x", name, message.msg.Control, message.msg.BlockchainPublicKey)
			}
			if !message.receiver.Equal(unconnected.PublicKey) {
				keys[publicKey2Array(message.receiver)]++
			}
		}
		sent = len(*out)

		return keys
	}
	expect := func(name string, keys map[[32]byte]int, expected ...*PeerInfo) {
		t.Helper()

		if len(keys) != len(expected) {
			t.Fatalf("%s: sent to %d peers, expected %d", name, len(keys), len(expected))
		}
		for _, peer := range expected {
			if keys[publicKey2Array(peer.PublicKey)] != 1 {
				t.Fatalf("%s: %d messages sent to peer %x, expected 1", name, keys[publicKey2Array(peer.PublicKey)], peer.PublicKey)
			}
		}
	}

	// A Leave for a swarm that is not joined sends nothing.
	if count := backend.swarmLeave(blockchainPublicKey, start); count != 0 || len(*out) != 0 {
		t.Fatalf("Leave without a Join: %d sent", count)
	}

	// A Join that reaches no peer does not join the swarm.
	if count := backend.swarmJoin(blockchainPublicKey, 1, 2, 0, []*PeerInfo{relayed, unconnected}, start); count != 0 || testSwarmJoined(backend, blockchainPublicKey) != nil {
		t.Fatalf("Join to a relayed peer and a peer without a connection: %d sent", count)
	}
	sent = len(*out)

	// The first Join goes to peers 0 and 1, the second one 12 hours later to peers 1 and 2, the third one 13 hours after the first to peer 3.
	if count := backend.swarmJoin(blockchainPublicKey, 1, 2, 0, []*PeerInfo{peers[0], relayed, peers[1], unconnected}, start); count != 2 {
		t.Fatalf("first Join: %d sent, expected 2", count)
	}
	expect("first Join", receivers("first Join", protocol.SwarmControlJoin), peers[0], peers[1])

	if count := backend.swarmJoin(blockchainPublicKey, 1, 2, 0, []*PeerInfo{peers[1], peers[2]}, start.Add(12*time.Hour)); count != 2 {
		t.Fatalf("second Join: %d sent, expected 2", count)
	}
	expect("second Join", receivers("second Join", protocol.SwarmControlJoin), peers[1], peers[2])

	if count := backend.swarmJoin(blockchainPublicKey, 1, 2, 0, []*PeerInfo{peers[3]}, start.Add(13*time.Hour)); count != 1 {
		t.Fatalf("third Join: %d sent, expected 1", count)
	}
	expect("third Join", receivers("third Join", protocol.SwarmControlJoin), peers[3])

	if joined := testSwarmJoined(backend, blockchainPublicKey); joined == nil || len(joined.peers) != 4 {
		t.Fatalf("after three Joins: the swarm does not hold the 4 peers")
	}

	// The same Joins in a second swarm, to compare a Leave at another time.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	backend.swarmJoin(other, 1, 2, 0, []*PeerInfo{peers[0], peers[1]}, start)
	backend.swarmJoin(other, 1, 2, 0, []*PeerInfo{peers[1], peers[2]}, start.Add(12*time.Hour))
	backend.swarmJoin(other, 1, 2, 0, []*PeerInfo{peers[3]}, start.Add(13*time.Hour))
	sent = len(*out)

	// 24 hours after the first Join, every peer may hold a record: the Leave goes to all 4.
	if count := backend.swarmLeave(blockchainPublicKey, start.Add(24*time.Hour)); count != 4 {
		t.Fatalf("Leave 24 hours after the first Join: %d sent, expected 4", count)
	}
	expect("Leave 24 hours after the first Join", receivers("Leave 24 hours after the first Join", protocol.SwarmControlLeave), peers...)

	if testSwarmJoined(backend, blockchainPublicKey) != nil {
		t.Fatalf("after the Leave: the swarm is joined")
	}
	if count := backend.swarmLeave(blockchainPublicKey, start.Add(24*time.Hour)); count != 0 || len(*out) != sent {
		t.Fatalf("second Leave: %d sent", count)
	}

	// A second after 24 hours, peer 0 no longer holds the record of the first Join. Peer 2 left the peer list.
	blockchainPublicKey = other
	backend.PeerlistRemove(peers[2])

	if count := backend.swarmLeave(other, start.Add(24*time.Hour+time.Second)); count != 2 {
		t.Fatalf("Leave a second after 24 hours: %d sent, expected 2", count)
	}
	expect("Leave a second after 24 hours", receivers("Leave a second after 24 hours", protocol.SwarmControlLeave), peers[1], peers[3])

	// A Join more than 24 hours after an earlier one forgets the peers of the earlier one.
	third, _, _ := ed25519.GenerateKey(rand.Reader)
	backend.swarmJoin(third, 1, 2, 0, []*PeerInfo{peers[0]}, start)
	backend.swarmJoin(third, 1, 2, 0, []*PeerInfo{peers[1]}, start.Add(24*time.Hour+time.Second))
	if joined := testSwarmJoined(backend, third); joined == nil || len(joined.peers) != 1 {
		t.Fatalf("Join a second after 24 hours: the swarm does not hold 1 peer")
	}
}

// TestSwarmJoinListed checks that the peer that receives the Join reports the sender as storing peer of the blockchain, and no longer after its Leave.
func TestSwarmJoinListed(t *testing.T) {
	sender, _ := testAnnounceBackend(t, 2, 1)
	out := testSwarmCollect(t, sender)

	if sender.swarmOwnDue(time.Now()); len(*out) != 1 {
		t.Fatalf("%d Swarm messages, expected 1", len(*out))
	}

	// The receiver knows the sender by a public address.
	receiver := testListingBackend(t, 0)
	peer := testPeerConnections(t, receiver, "203.0.113.1")
	peer.PublicKey = sender.peerPublicKey

	var records []protocol.ResponseRecord
	responses := 0
	receiver.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, recordsOut []protocol.ResponseRecord) {
		records = recordsOut
		responses++
	}
	answers := testSwarmCollect(t, receiver)

	// receive lets the receiver handle the Swarm message as it is decoded from the payload sent.
	receive := func(message testSwarmOut) {
		msg, err := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: *message.packet})
		if err != nil {
			t.Fatal(err)
		}
		peer.cmdSwarm(msg, nil)
	}

	// find returns the storing peers that the receiver reports for the blockchain of the sender.
	requester := testPeerConnections(t, receiver)
	find := func() []protocol.StoringPeer {
		message := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Features: 1 << protocol.FeatureIPv4Listen}
		message.FindBlockchain = testFindKeys(5, sender.peerPublicKey)

		responses, records = 0, nil
		requester.cmdAnouncement(message, nil)

		if responses != 1 || len(records) != 1 {
			t.Fatalf("%d Responses with %d records, expected 1 record", responses, len(records))
		}
		return records[0].Storing
	}

	receive((*out)[0])

	if responses != 0 || len(*answers) != 0 {
		t.Fatalf("%d Responses and %d Swarm messages to the Join, expected none", responses, len(*answers))
	}

	storingPeers := find()
	if len(storingPeers) != 1 {
		t.Fatalf("%d storing peers after the Join, expected 1", len(storingPeers))
	}

	storing := storingPeers[0]
	if !storing.PublicKey.Equal(sender.peerPublicKey) || storing.Record.Version != 0 || storing.Record.Count != 2 || storing.Record.Flags != protocol.BlockchainFlagCompleteBlocks || len(storing.IPv4) != 1 || storing.IPv4[0].IP.String() != "203.0.113.1" {
		t.Fatalf("unexpected storing peer: version %d, count %d, %d IPv4 addresses", storing.Record.Version, storing.Record.Count, len(storing.IPv4))
	}
	if !testRecordValid(storing.PublicKey, sender.peerPublicKey, &storing.Record, time.Now()) {
		t.Fatal("blockchain record of the storing peer is not valid")
	}

	// The sender deletes its blockchain and leaves the swarm.
	if status, _ := sender.UserBlockchain.DeleteBlockchain(); status != blockchain.StatusOK {
		t.Fatalf("deleting the blockchain: status %d", status)
	}
	if sender.swarmOwnDue(time.Now()); len(*out) != 2 {
		t.Fatalf("%d Swarm messages, expected 2", len(*out))
	}

	responses = 0
	receive((*out)[1])

	if responses != 0 || len(*answers) != 0 {
		t.Fatalf("%d Responses and %d Swarm messages to the Leave, expected none", responses, len(*answers))
	}
	if storingPeers := find(); len(storingPeers) != 0 {
		t.Fatalf("%d storing peers after the Leave, expected none", len(storingPeers))
	}
}

// TestSwarmJoinLive sends a Join and a Leave from one backend to another through the packet workers on the loopback address:
// the receiver decodes both as Swarm messages of the sender, keeps the blockchain record of the Join as listing, and removes it at the Leave.
func TestSwarmJoinLive(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 3)
	backendB, networkB := testBackendLive(t, 0)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	// The receiver knows the sender by a public address as well: a peer is listed with an address that may be shared, which a loopback address is not.
	peerA := testConnect(backendB, networkB, backendA, networkA)
	peerA.connectionActive = append(peerA.connectionActive, &Connection{Address: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 112}, PortInternal: 112})
	peerA.Features = 1 << protocol.FeatureIPv4Listen

	// listed waits until the receiver holds the count of listings.
	listed := func(name string, count int) {
		t.Helper()

		for deadline := time.Now().Add(5 * time.Second); len(testListingCounts(backendB)) != count; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the receiver holds %d listings, expected %d", name, len(testListingCounts(backendB)), count)
			}
		}
	}

	received := make(chan *protocol.MessageSwarm, 10)
	backendB.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if msg, ok := message.(*protocol.MessageSwarm); ok && peer.PublicKey.Equal(backendA.peerPublicKey) && raw.Command == 9 {
			received <- msg
		}
	}

	receive := func(name string) (msg *protocol.MessageSwarm) {
		t.Helper()

		select {
		case msg = <-received:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: not received within 5 seconds", name)
		}
		return msg
	}

	now := time.Now()

	if sent := backendA.swarmJoin(backendA.peerPublicKey, 0, 3, protocol.BlockchainFlagCompleteBlocks, []*PeerInfo{peerB}, now); sent != 1 {
		t.Fatalf("Join: %d sent, expected 1", sent)
	}

	msg := receive("Join")
	if msg.Control != protocol.SwarmControlJoin || !msg.BlockchainPublicKey.Equal(backendA.peerPublicKey) || msg.Record.Count != 3 || msg.Record.Flags != protocol.BlockchainFlagCompleteBlocks {
		t.Fatalf("Join received with control %d, count %d, flags %#x", msg.Control, msg.Record.Count, msg.Record.Flags)
	}
	if !protocol.BlockchainRecordValid(backendA.peerPublicKey, &msg.Record, now) {
		t.Fatalf("the blockchain record of the Join received is not valid")
	}
	listed("Join", 1)

	if sent := backendA.swarmLeave(backendA.peerPublicKey, now.Add(time.Minute)); sent != 1 {
		t.Fatalf("Leave: %d sent, expected 1", sent)
	}

	msg = receive("Leave")
	if msg.Control != protocol.SwarmControlLeave || !msg.BlockchainPublicKey.Equal(backendA.peerPublicKey) || msg.LeaveTime != uint32(now.Add(time.Minute).Unix()) {
		t.Fatalf("Leave received with control %d and the time %d", msg.Control, msg.LeaveTime)
	}
	listed("Leave", 0)
}

// TestSwarmJoinDueChange checks when a Join is due for a swarm that is joined: 12 hours after the last Join,
// and 10 minutes after it if the version, the count of blocks or the flags of the blockchain record differ from the last Join.
func TestSwarmJoinDueChange(t *testing.T) {
	backend, network := testBackendLoopback(t)
	peer, _, _ := testPeerSocket(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	start := time.Now()

	if !backend.swarmJoinDue(key, 4, 7, protocol.BlockchainFlagCompleteBlocks, start) {
		t.Fatalf("swarm not joined: no Join due")
	}
	if sent := backend.swarmJoin(key, 4, 7, protocol.BlockchainFlagCompleteBlocks, []*PeerInfo{peer}, start); sent != 1 {
		t.Fatalf("Join: %d sent, expected 1", sent)
	}

	for _, test := range []struct {
		name           string
		version, count uint64
		flags          uint8
		interval       time.Duration
	}{
		{"no change", 4, 7, protocol.BlockchainFlagCompleteBlocks, 12 * time.Hour},
		{"version", 5, 7, protocol.BlockchainFlagCompleteBlocks, 10 * time.Minute},
		{"count", 4, 8, protocol.BlockchainFlagCompleteBlocks, 10 * time.Minute},
		{"count below", 4, 6, protocol.BlockchainFlagCompleteBlocks, 10 * time.Minute},
		{"COMPLETE_FILES added", 4, 7, protocol.BlockchainFlagCompleteBlocks | protocol.BlockchainFlagCompleteFiles, 10 * time.Minute},
		{"COMPLETE_BLOCKS removed", 4, 7, 0, 10 * time.Minute},
	} {
		if backend.swarmJoinDue(key, test.version, test.count, test.flags, start.Add(test.interval-time.Second)) {
			t.Errorf("%s: Join due a second before %s after the last Join", test.name, test.interval)
		}
		if !backend.swarmJoinDue(key, test.version, test.count, test.flags, start.Add(test.interval)) {
			t.Errorf("%s: no Join due %s after the last Join", test.name, test.interval)
		}
	}

	// Another swarm is not joined.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if !backend.swarmJoinDue(other, 4, 7, protocol.BlockchainFlagCompleteBlocks, start) {
		t.Errorf("other swarm: no Join due")
	}
}
