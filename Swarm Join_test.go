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
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testAnnounceOut is an Announcement sent in a test.
type testAnnounceOut struct {
	receiver ed25519.PublicKey
	requests *protocol.Requests
}

// testAnnounceBackend returns a backend with a blockchain of the given height and the count of peers in the peer list and the routing table.
// Each peer answers a lookup at once and reports the 20 closest peers of the routing table to the key. Each Announcement that is sent is appended to out.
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

	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = time.Second, 50*time.Millisecond
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			request.QueueResult(&dht.NodeMessage{SenderID: node.ID, Closest: backend.nodesDHT.GetClosestContacts(20, request.Key)})
			request.Done()
		}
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
// to each of the 20 closest peers to the own Peer ID that answer a lookup for it, to all peers if there are fewer. The swarm of a blockchain of height 0 is not joined.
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

		// lookups counts the peers that are sent a request of a lookup, which is for the peers that store the own blockchain.
		lookups, send := 0, backend.nodesDHT.SendRequest
		backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
			if request.Action != dht.ActionFindBlockchain || !bytes.Equal(request.Key, self) {
				t.Errorf("height %d, %d peers: request of a lookup with the action %d for the key %x", test.height, test.peers, request.Action, request.Key)
			}
			lookups += len(request.Nodes)
			send(request)
		}

		backend.swarmOwnDue(now)

		if len(*out) != test.expected || len(*announcements) != 0 {
			t.Fatalf("height %d, %d peers: %d Swarm messages and %d Announcements, expected %d and none", test.height, test.peers, len(*out), len(*announcements), test.expected)
		}
		if expected := min(test.height, 1) * min(test.peers, 20); lookups != expected {
			t.Fatalf("height %d, %d peers: %d peers were sent a request of the lookup, expected %d", test.height, test.peers, lookups, expected)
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

// testSwarmSorted returns the Peer IDs of the peers in the routing table, the closest to the key first.
func testSwarmSorted(backend *Backend, key []byte) (sorted [][]byte) {
	nodes := backend.nodesDHT.Nodes()
	sort.Slice(nodes, func(i, j int) bool {
		for n := range key {
			if a, b := nodes[i].ID[n]^key[n], nodes[j].ID[n]^key[n]; a != b {
				return a < b
			}
		}
		return false
	})

	for _, node := range nodes {
		sorted = append(sorted, node.ID)
	}

	return sorted
}

// testSwarmSent fails the test unless the Swarm messages sent are one message with the control for the blockchain to each of the receivers, in any order. It returns the messages and empties out.
func testSwarmSent(t *testing.T, name string, out *[]testSwarmOut, control uint8, blockchainPublicKey ed25519.PublicKey, receivers ...[]byte) (sent []testSwarmOut) {
	t.Helper()

	sent, *out = *out, nil

	expected := make(map[string]int)
	for _, receiver := range receivers {
		expected[string(receiver)]++
	}
	for _, message := range sent {
		if message.msg.Control != control || !message.msg.BlockchainPublicKey.Equal(blockchainPublicKey) {
			t.Fatalf("%s: message with the control %d for blockchain %x sent, expected the control %d", name, message.msg.Control, message.msg.BlockchainPublicKey, control)
		}
		expected[string(message.receiver)]--
	}
	for receiver, count := range expected {
		if count != 0 {
			t.Fatalf("%s: %d messages sent, expected one to each of %d peers; the count for peer %x is off by %d", name, len(sent), len(receivers), receiver, -count)
		}
	}

	return sent
}

// TestSwarmJoinOther checks the swarm of another blockchain that the client joins with SwarmJoin: one Join to each of the 20 closest peers to the Peer ID of the blockchain
// that answered the lookup for it, and to each participant that is in the peer list. The Join is repeated after 12 hours. A participant that is added later is sent the Join at once,
// which leaves the time of the next Join. SwarmLeave sends the Leave to the peers the Join was sent to.
func TestSwarmJoinOther(t *testing.T) {
	backend, _, silent := testKeywordAnnounceBackend(t, 25)
	backend.nodesDHT.TimeoutIR = 20 * time.Millisecond
	backend.swarms.wake = make(chan struct{}, 1)
	out := testSwarmCollect(t, backend)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	// Every peer answers the lookup: the Join goes to the 20 closest of the 25.
	sorted := testSwarmSorted(backend, key)
	closest := sorted[:20:20]

	// Participants: two peers that are not among the 22 closest, one that is not in the peer list, and one of the closest peers.
	participant1, participant2 := backend.PeerlistLookup(sorted[22]), backend.PeerlistLookup(sorted[23])
	notListedKey, _, _ := ed25519.GenerateKey(rand.Reader)
	notListed := &PeerInfo{Backend: backend, PublicKey: notListedKey}
	amongClosest := backend.PeerlistLookup(sorted[2])

	if err := backend.SwarmJoin(backend.peerPublicKey); err == nil {
		t.Fatalf("SwarmJoin for the own blockchain returned no error")
	}
	if err := backend.SwarmJoin(key[:31]); err == nil {
		t.Fatalf("SwarmJoin with a Peer ID of 31 bytes returned no error")
	}
	if backend.swarmsWait(10 * time.Millisecond) {
		t.Fatalf("a swarm counts as requested after SwarmJoin returned an error")
	}

	start := time.Now()

	backend.swarmsDue(start)
	testSwarmSent(t, "no swarm requested", out, protocol.SwarmControlJoin, key)

	// The request wakes the check for Joins that are due, once.
	if err := backend.SwarmJoin(key, participant1, notListed, amongClosest); err != nil {
		t.Fatal(err)
	}
	if !backend.swarmsWait(5 * time.Second) {
		t.Fatalf("SwarmJoin did not end the wait for the next check")
	}
	if backend.swarmsWait(10 * time.Millisecond) {
		t.Fatalf("a swarm counts as requested a second time")
	}

	// lookups counts the requests of lookups, which are all for the blockchain.
	lookups, send := 0, backend.nodesDHT.SendRequest
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		if request.Action != dht.ActionFindBlockchain || !bytes.Equal(request.Key, key) {
			t.Errorf("request of a lookup with the action %d for the key %x", request.Action, request.Key)
		}
		lookups++
		send(request)
	}

	backend.swarmsDue(start)
	sent := testSwarmSent(t, "first Join", out, protocol.SwarmControlJoin, key, append(closest, participant1.PublicKey)...)
	if lookups == 0 {
		t.Fatalf("first Join: no lookup for the blockchain")
	}

	// The peer stores no block of the blockchain: the record states the version 0 and the count 0 without a flag.
	for _, message := range sent {
		if record := message.msg.Record; record.Version != 0 || record.Count != 0 || record.Flags != 0 || record.Time != uint32(start.Unix()) {
			t.Fatalf("first Join: record with the version %d, the count %d, the flags %#x and the time %d", record.Version, record.Count, record.Flags, record.Time)
		} else if !protocol.BlockchainRecordValid(backend.peerPublicKey, &record, start) {
			t.Fatalf("first Join: the blockchain record is not valid")
		}
	}

	lookups = 0
	backend.swarmsDue(start.Add(time.Minute))
	testSwarmSent(t, "a minute after the first Join", out, protocol.SwarmControlJoin, key)

	// A further participant, and the ones given before: the Join goes to the new one. It does not count as the last Join.
	if err := backend.SwarmJoin(key, participant2, participant1, amongClosest); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(2 * time.Minute))
	sent = testSwarmSent(t, "further participant", out, protocol.SwarmControlJoin, key, participant2.PublicKey)
	if record := sent[0].msg.Record; record.Time != uint32(start.Add(2*time.Minute).Unix()) || !protocol.BlockchainRecordValid(backend.peerPublicKey, &record, start) {
		t.Fatalf("further participant: record with the time %d, or it is not valid", record.Time)
	}
	if joined := testSwarmJoined(backend, key); joined == nil || !joined.time.Equal(start) || len(joined.peers) != 22 {
		t.Fatalf("further participant: the last Join is not the first one, or the Join was not sent to 22 peers: %+v", joined)
	}
	if lookups != 0 {
		t.Fatalf("further participant: %d requests of a lookup, expected none", lookups)
	}

	backend.swarmsDue(start.Add(3 * time.Minute))
	backend.swarmsDue(start.Add(12*time.Hour - time.Second))
	testSwarmSent(t, "before 12 hours", out, protocol.SwarmControlJoin, key)

	// 12 hours after the first Join it is repeated, to the participants as well. The two closest peers no longer answer the lookup:
	// the Join goes to the 20 closest that answered, which are the next ones, and to the two participants that follow them.
	silent[string(sorted[0])], silent[string(sorted[1])] = true, true

	backend.swarmsDue(start.Add(12 * time.Hour))
	testSwarmSent(t, "after 12 hours", out, protocol.SwarmControlJoin, key, sorted[2:24]...)
	if lookups == 0 {
		t.Fatalf("after 12 hours: no lookup for the blockchain")
	}
	*out = nil

	// A second blockchain is requested and left: the first one stays joined.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := backend.SwarmJoin(other); err != nil {
		t.Fatal(err)
	}
	if sent := backend.SwarmLeave(other); sent != 0 || len(*out) != 0 {
		t.Fatalf("Leave for a swarm that no Join was sent for: %d sent", sent)
	}
	if sent := backend.SwarmLeave(backend.peerPublicKey); sent != 0 || len(*out) != 0 {
		t.Fatalf("SwarmLeave for the own blockchain: %d sent", sent)
	}

	// The Leave goes to the peers that a Join was sent to in the last 24 hours: those of both Joins.
	if sent := backend.SwarmLeave(key); sent != 24 {
		t.Fatalf("Leave: %d sent, expected 24", sent)
	}
	testSwarmSent(t, "Leave", out, protocol.SwarmControlLeave, key, sorted[:24]...)
	if testSwarmJoined(backend, key) != nil {
		t.Fatalf("the swarm is joined after the Leave")
	}

	backend.swarmsDue(start.Add(24 * time.Hour))
	if len(*out) != 0 {
		t.Fatalf("%d messages sent after the Leave", len(*out))
	}
}

// TestSwarmJoinCache checks the swarm of a blockchain that the blockchain cache stores blocks of: it is joined on request of the client, whatever reason the blocks are kept for.
// The blockchain record states the version and the count of the blocks stored, with COMPLETE_BLOCKS if they are the blocks 0 to count-1.
func TestSwarmJoinCache(t *testing.T) {
	backend, _, _ := testKeywordAnnounceBackend(t, 5)
	backend.swarms.wake = make(chan struct{}, 1)
	out := testSwarmCollect(t, backend)
	cache := testBlockchainCache(t, backend)
	peers := testSwarmSorted(backend, backend.peerPublicKey)

	// A copy of a blockchain with 3 blocks, and one without a block.
	ownerKey, ownerPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testBlockchain(t, ownerPrivateKey, 3)
	_, _, version := chain.Header()
	header := blockchain.NewBlockchainHeader(ownerKey, version)
	for number := uint64(0); number < 3; number++ {
		raw, status, err := chain.GetBlockRaw(number)
		if status != blockchain.StatusOK {
			t.Fatalf("reading block %d: status %d: %v", number, status, err)
		}
		if _, err = cache.Store.IngestBlock(header, raw); err != nil {
			t.Fatal(err)
		}
	}

	// A reason asks for the copy of the one without a block.
	emptyKey, _, _ := ed25519.GenerateKey(rand.Reader)
	testCacheKeep(t, cache, emptyKey)

	// joins fails the test unless the Joins sent are one to each peer with a record of the copy.
	joins := func(name string, now time.Time) {
		t.Helper()

		for _, message := range testSwarmSent(t, name, out, protocol.SwarmControlJoin, ownerKey, peers...) {
			if record := message.msg.Record; record.Version != version || record.Count != 3 || record.Flags != protocol.BlockchainFlagCompleteBlocks || !protocol.BlockchainRecordValid(backend.peerPublicKey, &record, now) {
				t.Fatalf("%s: record with the version %d, the count %d and the flags %#x, or it is not valid", name, record.Version, record.Count, record.Flags)
			}
		}
	}

	start := time.Now()

	// Without a request of the client the swarm is not joined: without a reason, and with reasons of both kinds.
	backend.swarmsDue(start)
	testSwarmSent(t, "no reason", out, protocol.SwarmControlJoin, ownerKey)

	testCacheKeepBlocks(t, cache, ownerKey)
	for _, number := range []uint8{cacheReasonNeighbour, cacheReasonMet} {
		if err := cache.set(ownerKey, number, true); err != nil {
			t.Fatal(err)
		}
	}

	backend.swarmsDue(start)
	testSwarmSent(t, "reasons set", out, protocol.SwarmControlJoin, ownerKey)

	// The client requests the swarm and leaves it.
	if err := backend.SwarmJoin(ownerKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start)
	joins("requested", start)

	backend.swarmsDue(start.Add(time.Minute))
	if len(*out) != 0 || testSwarmJoined(backend, ownerKey) == nil {
		t.Fatalf("requested: %d messages sent a minute after the Join", len(*out))
	}

	if sent := backend.SwarmLeave(ownerKey); sent != 5 {
		t.Fatalf("left: %d Leaves sent, expected 5", sent)
	}
	testSwarmSent(t, "left", out, protocol.SwarmControlLeave, ownerKey, peers...)

	backend.swarmsDue(start.Add(6 * time.Minute))
	if len(*out) != 0 || testSwarmJoined(backend, ownerKey) != nil {
		t.Fatalf("left: %d messages sent after the Leave", len(*out))
	}

	// The client requests and leaves the swarm of the blockchain whose copy has no block: the record states the version 0 and the count 0.
	// The client requests and leaves the swarm of the blockchain whose copy has no block, with the setting on: the Leave is sent.
	if err := backend.SwarmJoin(emptyKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(7 * time.Minute))
	for _, message := range testSwarmSent(t, "copy without a block", out, protocol.SwarmControlJoin, emptyKey, peers...) {
		if record := message.msg.Record; record.Version != 0 || record.Count != 0 || record.Flags != 0 {
			t.Fatalf("copy without a block: record with the version %d, the count %d and the flags %#x", record.Version, record.Count, record.Flags)
		}
	}
	if sent := backend.SwarmLeave(emptyKey); sent != 5 {
		t.Fatalf("copy without a block: %d Leaves sent, expected 5", sent)
	}
	testSwarmSent(t, "copy without a block, left", out, protocol.SwarmControlLeave, emptyKey, peers...)

	// The client requests the swarm of a blockchain of which the blocks 0 and 2 are stored: the record states the count 2, without COMPLETE_BLOCKS.
	gapKey, gapPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	chainGap := testBlockchain(t, gapPrivateKey, 3)
	headerGap := blockchain.NewBlockchainHeader(gapKey, 0)
	for _, number := range []uint64{2, 0} {
		raw, status, err := chainGap.GetBlockRaw(number)
		if status != blockchain.StatusOK {
			t.Fatalf("reading block %d: status %d: %v", number, status, err)
		}
		if _, err = cache.Store.IngestBlock(headerGap, raw); err != nil {
			t.Fatal(err)
		}
	}

	if err := backend.SwarmJoin(gapKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(8 * time.Minute))
	for _, message := range testSwarmSent(t, "blocks with a gap", out, protocol.SwarmControlJoin, gapKey, peers...) {
		if record := message.msg.Record; record.Version != 0 || record.Count != 2 || record.Flags != 0 {
			t.Fatalf("blocks with a gap: record with the version %d, the count %d and the flags %#x", record.Version, record.Count, record.Flags)
		}
	}
	if sent := backend.SwarmLeave(gapKey); sent != 5 {
		t.Fatalf("blocks with a gap: %d Leaves sent, expected 5", sent)
	}
	testSwarmSent(t, "blocks with a gap, left", out, protocol.SwarmControlLeave, gapKey, peers...)
}

// TestSwarmsDueOwn checks that the swarm of the own blockchain stays joined when the Joins and Leaves that are due are sent: it is joined without a request of the client.
func TestSwarmsDueOwn(t *testing.T) {
	backend, _ := testAnnounceBackend(t, 2, 5)
	out := testSwarmCollect(t, backend)
	peers := testSwarmSorted(backend, backend.peerPublicKey)
	start := time.Now()

	backend.swarmsDue(start)
	testSwarmSent(t, "first check", out, protocol.SwarmControlJoin, backend.peerPublicKey, peers...)

	backend.swarmsDue(start.Add(time.Minute))
	if len(*out) != 0 || testSwarmJoined(backend, backend.peerPublicKey) == nil {
		t.Fatalf("second check: %d messages sent, expected none and the swarm joined", len(*out))
	}
}

// TestSwarmJoinOtherLive joins and leaves the swarm of another blockchain between live backends: the lookup for the blockchain is answered by two peers, and both receive the Join and the Leave.
func TestSwarmJoinOtherLive(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendA.initKademlia()
	backendA.swarms.wake = make(chan struct{}, 1)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	received := make(chan *protocol.MessageSwarm, 10)
	for n := 0; n < 2; n++ {
		backendN, networkN := testBackendLive(t, 0)
		testConnect(backendN, networkN, backendA, networkA)

		peer := testConnect(backendA, networkA, backendN, networkN)
		backendA.nodesDHT.AddNode(&dht.Node{ID: peer.PublicKey, Info: peer})

		backendN.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
			if msg, ok := message.(*protocol.MessageSwarm); ok && peer.PublicKey.Equal(backendA.peerPublicKey) && raw.Command == 9 {
				received <- msg
			}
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
	if err := backendA.SwarmJoin(key); err != nil {
		t.Fatal(err)
	}
	if !backendA.swarmsWait(5 * time.Second) {
		t.Fatalf("SwarmJoin did not end the wait for the next check")
	}
	backendA.swarmsDue(now)

	for n := 0; n < 2; n++ {
		msg := receive("Join")
		if msg.Control != protocol.SwarmControlJoin || !msg.BlockchainPublicKey.Equal(key) || msg.Record.Count != 0 || msg.Record.Flags != 0 {
			t.Fatalf("Join received with control %d for blockchain %x, count %d, flags %#x", msg.Control, msg.BlockchainPublicKey, msg.Record.Count, msg.Record.Flags)
		}
		if !protocol.BlockchainRecordValid(backendA.peerPublicKey, &msg.Record, now) {
			t.Fatalf("the blockchain record of the Join received is not valid")
		}
	}

	if sent := backendA.SwarmLeave(key); sent != 2 {
		t.Fatalf("Leave: %d sent, expected 2", sent)
	}
	for n := 0; n < 2; n++ {
		if msg := receive("Leave"); msg.Control != protocol.SwarmControlLeave || !msg.BlockchainPublicKey.Equal(key) {
			t.Fatalf("Leave received with control %d for blockchain %x", msg.Control, msg.BlockchainPublicKey)
		}
	}
}

// TestSwarmJoinSecondPath checks the Join with a lookup that has a second path, see testSecondPath, for the own blockchain and for another one: one Join to each of the 20 closest peers
// that answered on the first path and to each of the 5 closest peers that answered on the second path, to a peer on both paths once. The Leave goes to the same peers.
func TestSwarmJoinSecondPath(t *testing.T) {
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	for _, test := range []string{"own blockchain", "other blockchain"} {
		backend, _ := testAnnounceBackend(t, 2, 25)
		backend.swarms.wake = make(chan struct{}, 1)
		out := testSwarmCollect(t, backend)
		now := time.Now()

		key := backend.peerPublicKey
		if test == "other blockchain" {
			key = other
			if err := backend.SwarmJoin(key); err != nil {
				t.Fatal(err)
			}
		}

		expected, trust := testSecondPath(t, backend, key)

		backend.swarmsDue(now)

		var sent []testSwarmOut
		for _, message := range *out {
			if message.msg.BlockchainPublicKey.Equal(key) {
				sent = append(sent, message)
			}
		}

		if len(sent) != 24 || len(expected) != 24 {
			t.Fatalf("%s: %d Joins sent, expected 24", test, len(sent))
		}
		for n, message := range sent {
			if !bytes.Equal(message.receiver, expected[n]) || message.receiver.Equal(trust.PublicKey) || message.msg.Control != protocol.SwarmControlJoin {
				t.Fatalf("%s: message %d with the control %d is sent to peer %x, expected a Join to %x", test, n, message.msg.Control, message.receiver, expected[n])
			}
			if !protocol.BlockchainRecordValid(backend.peerPublicKey, &message.msg.Record, now) {
				t.Fatalf("%s: the blockchain record of Join %d is not valid", test, n)
			}
		}

		*out = nil
		if left := backend.swarmLeave(key, now.Add(time.Minute)); left != 24 {
			t.Fatalf("%s: %d Leaves sent, expected 24", test, left)
		}
		testSwarmSent(t, test+", Leave", out, protocol.SwarmControlLeave, key, expected...)
	}
}

// TestSwarmClosest checks the peers that a Join for another blockchain goes to when more than 20 peers answer the lookup: the 20 closest of them.
// The routing table holds the 5 peers that are farthest from the Peer ID of the blockchain; the lookup starts with them and they report the 20 closer ones.
func TestSwarmClosest(t *testing.T) {
	backend, _, _ := testKeywordAnnounceBackend(t, 25)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	sorted, closest := testSwarmSorted(backend, key), backend.nodesDHT.GetClosestContacts(20, key)
	for _, peerKey := range sorted[:20] {
		backend.nodesDHT.RemoveNode(peerKey)
	}
	if count := backend.nodesDHT.NumNodes(); count != 5 {
		t.Fatalf("the routing table holds %d peers, expected 5", count)
	}

	answered := make(map[string]bool)
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			answered[string(node.ID)] = true
			request.QueueResult(&dht.NodeMessage{SenderID: node.ID, Closest: closest})
			request.Done()
		}
	}

	peers := backend.swarmClosest(key)
	if len(answered) <= 20 {
		t.Fatalf("%d peers answered the lookup, expected more than 20", len(answered))
	}
	if len(peers) != 20 {
		t.Fatalf("%d peers, expected 20", len(peers))
	}
	for n, peer := range peers {
		if !bytes.Equal(peer.PublicKey, sorted[n]) {
			t.Fatalf("peer %d is not the peer that is number %d by distance", n, n)
		}
	}
}

// TestSwarmJoinRequested checks the swarm of a blockchain that the user asked for, see BlockchainCache.Keep. It is joined once the blockchain cache stores a block of the blockchain:
// the Join goes to the closest peers and to the owner of the blockchain. It is joined again after a start, once the reasons were checked.
// The swarm is left once the blockchain is no longer kept as asked for, or no block of it is stored.
func TestSwarmJoinRequested(t *testing.T) {
	backend, _, _ := testKeywordAnnounceBackend(t, 5)
	backend.swarms.wake = make(chan struct{}, 1)
	out := testSwarmCollect(t, backend)
	cache := testBlockchainCache(t, backend)
	backend.Config.CacheRequested = true
	peers := testSwarmSorted(backend, backend.peerPublicKey)

	ownerKey, ownerPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	start := time.Now()

	// joins fails the test unless the Joins sent are one to each of the receivers, with a record of the 3 blocks stored.
	joins := func(name string, now time.Time, receivers ...[]byte) {
		t.Helper()

		for _, message := range testSwarmSent(t, name, out, protocol.SwarmControlJoin, ownerKey, receivers...) {
			if record := message.msg.Record; record.Version != 0 || record.Count != 3 || record.Flags != protocol.BlockchainFlagCompleteBlocks || !protocol.BlockchainRecordValid(backend.peerPublicKey, &record, now) {
				t.Fatalf("%s: record with the version %d, the count %d and the flags %#x, or it is not valid", name, record.Version, record.Count, record.Flags)
			}
		}
	}

	// The user asks for the blockchain. Without a block of it, the swarm is not joined. A blockchain that is kept for another reason is not one that the user asked for.
	otherKey, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	testCacheStore(t, cache, otherPrivateKey, 0, testRanges(0, 2)...)

	if err := cache.set(otherKey, cacheReasonMet, true); err != nil {
		t.Fatal(err)
	} else if err = cache.Keep(ownerKey); err != nil {
		t.Fatal(err)
	} else if requested := cache.requestedBlockchains(); len(requested) != 1 || !requested[0].Equal(ownerKey) {
		t.Fatalf("asked for: %d blockchains asked for", len(requested))
	}
	backend.swarmsDue(start)
	testSwarmSent(t, "asked for, no block", out, protocol.SwarmControlJoin, ownerKey)

	// Blocks are stored: the swarm is joined at the closest peers.
	testCacheStore(t, cache, ownerPrivateKey, 0, testRanges(0, 3)...)

	backend.swarmsDue(start)
	joins("asked for", start, peers...)

	// The owner is in the peer list, and not in the routing table: the Join is sent to it.
	_, address := testSocket(t)
	network := backend.networks.networks4[0]
	backend.PeerlistAdd(ownerKey, &Connection{backend: backend, Network: network, Address: address, PortInternal: uint16(address.Port)})
	backend.nodesDHT.RemoveNode(ownerKey)
	receivers := append(slices.Clone(peers), ownerKey)

	backend.swarmsDue(start.Add(time.Minute))
	joins("owner in the peer list", start.Add(time.Minute), ownerKey)

	// The client requests the swarm as well and leaves it: the swarm stays joined for the blockchain that the user asked for.
	if err := backend.SwarmJoin(ownerKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(2 * time.Minute))
	if sent := backend.SwarmLeave(ownerKey); sent != 0 || len(*out) != 0 || testSwarmJoined(backend, ownerKey) == nil {
		t.Fatalf("left by the client: %d Leaves sent, %d messages", sent, len(*out))
	}
	backend.swarmsDue(start.Add(3 * time.Minute))
	if len(*out) != 0 || testSwarmJoined(backend, ownerKey) == nil {
		t.Fatalf("after the client left: %d messages sent", len(*out))
	}

	// A file is downloaded for the blockchain, from a peer that is in the peer list and not in the routing table: the Join is sent to that peer.
	// Once the file is deleted, the swarm stays joined for the blockchain that the user asked for.
	hash := testSwarmDownloaded(t, backend, ownerKey)
	senderKey, _, _ := ed25519.GenerateKey(rand.Reader)
	_, addressSender := testSocket(t)
	sender, _ := backend.PeerlistAdd(senderKey, &Connection{backend: backend, Network: network, Address: addressSender, PortInternal: uint16(addressSender.Port)})
	backend.nodesDHT.RemoveNode(senderKey)
	backend.swarmParticipant(ownerKey, sender)

	backend.swarmsDue(start.Add(3*time.Minute + 10*time.Second))
	joins("file downloaded", start.Add(3*time.Minute+10*time.Second), senderKey)

	if status, err := backend.UserWarehouse.DeleteFile(hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the file: status %d: %v", status, err)
	}
	backend.swarmsDue(start.Add(3*time.Minute + 20*time.Second))
	if _, noted := testSwarmParticipants(backend, ownerKey); noted || len(*out) != 0 || testSwarmJoined(backend, ownerKey) == nil {
		t.Fatalf("file deleted: %d messages sent, participants are kept, or the swarm is left", len(*out))
	}

	// After a start the swarms joined are not known, and the blockchains asked for are known once the reasons were checked: the swarm is joined again.
	cache.Store.Close()
	cache = testBlockchainCacheDirectory(t, backend, cache.BlockchainDirectory)

	backend.swarms.Lock()
	backend.swarms.joined = nil
	backend.swarms.Unlock()

	backend.swarmsDue(start.Add(4 * time.Minute))
	testSwarmSent(t, "start, reasons not checked", out, protocol.SwarmControlJoin, ownerKey)

	cache.expire(time.Now())
	if requested := cache.requestedBlockchains(); len(requested) != 1 || !requested[0].Equal(ownerKey) {
		t.Fatalf("start, reasons checked: %d blockchains asked for", len(requested))
	}

	backend.swarmsDue(start.Add(4 * time.Minute))
	joins("start, reasons checked", start.Add(4*time.Minute), receivers...)

	// The blockchain is no longer kept as asked for: the swarm is left. Another reason keeps the blocks.
	testCacheKeepBlocks(t, cache, ownerKey)
	if err := cache.set(ownerKey, cacheReasonMet, true); err != nil {
		t.Fatal(err)
	} else if err = cache.Drop(ownerKey); err != nil {
		t.Fatal(err)
	}

	backend.swarmsDue(start.Add(5 * time.Minute))
	testSwarmSent(t, "no longer asked for", out, protocol.SwarmControlLeave, ownerKey, receivers...)

	if testSwarmJoined(backend, ownerKey) != nil || len(cache.requestedBlockchains()) != 0 {
		t.Fatalf("no longer asked for: the swarm is joined, or %d blockchains asked for", len(cache.requestedBlockchains()))
	} else if _, _, _, found := backend.storedBlockchain(ownerKey); !found {
		t.Fatalf("no longer asked for: the blocks are not stored")
	}

	// Asked for again, and the reason ends by its time: the swarm is left before the reasons are checked.
	if err := cache.Keep(ownerKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(6 * time.Minute))
	joins("asked for again", start.Add(6*time.Minute), receivers...)

	reasons := testCacheReasons(t, cache, ownerKey)
	reasons[cacheReasonRequested] = blockchain.MultiReason{Since: start.Add(-3 * time.Hour), Last: start.Add(-2 * time.Hour), Copy: true}
	if err := cache.Store.WriteReasons(ownerKey, reasons); err != nil {
		t.Fatal(err)
	}

	backend.swarmsDue(start.Add(7 * time.Minute))
	testSwarmSent(t, "reason ended", out, protocol.SwarmControlLeave, ownerKey, receivers...)

	if requested := cache.requestedBlockchains(); len(requested) != 1 {
		t.Fatalf("reason ended, reasons not checked: %d blockchains with the reason stored, expected 1", len(requested))
	}
	cache.expire(time.Now())
	if requested := cache.requestedBlockchains(); len(requested) != 0 {
		t.Fatalf("reason ended, reasons checked: %d blockchains with the reason stored", len(requested))
	}

	// Asked for again, and the blocks are deleted: the swarm is left.
	if err := cache.Keep(ownerKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(8 * time.Minute))
	joins("asked for a third time", start.Add(8*time.Minute), receivers...)

	if err := cache.Store.DeleteBlocks(ownerKey); err != nil {
		t.Fatal(err)
	}
	backend.swarmsDue(start.Add(9 * time.Minute))
	testSwarmSent(t, "blocks deleted", out, protocol.SwarmControlLeave, ownerKey, receivers...)

	backend.swarmsDue(start.Add(10 * time.Minute))
	if len(*out) != 0 {
		t.Fatalf("%d messages sent after the blocks were deleted", len(*out))
	}
}

// testSwarmDownloaded stores a file of random data in the warehouse of the backend as one that was downloaded for the blockchains. A backend without a warehouse gets one in a new directory.
// It returns the hash of the file.
func testSwarmDownloaded(t *testing.T, backend *Backend, blockchains ...ed25519.PublicKey) (hash []byte) {
	t.Helper()

	if backend.UserWarehouse == nil {
		var err error
		if backend.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}

	data := make([]byte, 1000)
	rand.Read(data)

	hash, status, err := backend.UserWarehouse.CreateFile(bytes.NewReader(data))
	if status != warehouse.StatusOK {
		t.Fatalf("storing a file: status %d: %v", status, err)
	}

	for _, blockchainPublicKey := range blockchains {
		if added, status, err := backend.UserWarehouse.AddBlockchain(hash, blockchainPublicKey); !added || status != warehouse.StatusOK {
			t.Fatalf("storing the blockchain of a file: added %t, status %d: %v", added, status, err)
		}
	}

	return hash
}

// testSwarmTake returns the Swarm messages sent for the blockchain, and removes them from out.
func testSwarmTake(out *[]testSwarmOut, blockchainPublicKey ed25519.PublicKey) (taken *[]testSwarmOut) {
	taken = &[]testSwarmOut{}

	*out = slices.DeleteFunc(*out, func(message testSwarmOut) bool {
		if !message.msg.BlockchainPublicKey.Equal(blockchainPublicKey) {
			return false
		}

		*taken = append(*taken, message)
		return true
	})

	return taken
}

// testSwarmParticipants returns the count of peers that are noted as participants of the swarm of the blockchain. noted is false if none is noted for the blockchain.
func testSwarmParticipants(backend *Backend, blockchainPublicKey ed25519.PublicKey) (count int, noted bool) {
	backend.swarms.Lock()
	defer backend.swarms.Unlock()

	participants, noted := backend.swarms.participants[publicKey2Array(blockchainPublicKey)]

	return len(participants), noted
}

// TestSwarmJoinFiles checks the swarm of a blockchain that a file in the warehouse was downloaded for. It is joined while the warehouse stores a file that was downloaded for the blockchain:
// one Join to each of the 20 closest peers to the Peer ID of the blockchain that answered the lookup for it, and to each peer that is noted as one that sent data of a file and that is in the peer list.
// A peer that is noted later is sent the Join at once, which leaves the time of the next Join. After a start the swarm is joined again, for the files that the warehouse stores.
// The swarm is left once the last file that was downloaded for the blockchain is deleted: the Leave goes to the peers the Join was sent to.
func TestSwarmJoinFiles(t *testing.T) {
	backend, _, _ := testKeywordAnnounceBackend(t, 25)
	backend.nodesDHT.TimeoutIR = 20 * time.Millisecond
	out := testSwarmCollect(t, backend)

	keyA, _, _ := ed25519.GenerateKey(rand.Reader)
	keyB, _, _ := ed25519.GenerateKey(rand.Reader)
	keyNone, _, _ := ed25519.GenerateKey(rand.Reader)
	sortedA, sortedB := testSwarmSorted(backend, keyA), testSwarmSorted(backend, keyB)
	start := time.Now()

	// A backend without a warehouse, and a warehouse without a file: no swarm is joined.
	backend.swarmsDue(start)

	testSwarmDownloaded(t, backend)
	backend.swarmsDue(start)
	if len(*out) != 0 {
		t.Fatalf("no file downloaded: %d messages sent", len(*out))
	}

	// File 1 was downloaded for blockchain A, file 2 for the blockchains A and B, and file 3 for the own blockchain, whose swarm is not joined for it: the blockchain has no block.
	hash1 := testSwarmDownloaded(t, backend, keyA)
	hash2 := testSwarmDownloaded(t, backend, keyA, keyB)
	testSwarmDownloaded(t, backend, backend.peerPublicKey)

	// Peers that sent data of a file of blockchain A: one that is not among the 22 closest, one of the closest peers, and one that is not in the peer list.
	// A peer is noted for a blockchain that no file was downloaded for as well.
	participant, further := backend.PeerlistLookup(sortedA[22]), backend.PeerlistLookup(sortedA[23])
	notListedKey, _, _ := ed25519.GenerateKey(rand.Reader)

	for _, peer := range []*PeerInfo{participant, backend.PeerlistLookup(sortedA[2]), {Backend: backend, PublicKey: notListedKey}} {
		if !backend.swarmParticipant(keyA, peer) {
			t.Fatalf("a peer is not noted as participant")
		}
	}
	if backend.swarmParticipant(keyA, participant) || !backend.swarmParticipant(keyNone, participant) {
		t.Fatalf("a peer is noted twice for a blockchain, or is not noted for a second blockchain")
	}

	// A peer that is new for a blockchain ends the wait for the next check of the swarms, and a peer that is noted already leaves it.
	backend.swarms.wake = make(chan struct{}, 1)
	if !backend.swarmParticipant(keyNone, further) || !backend.swarmsWait(5*time.Second) {
		t.Fatalf("a peer that is new did not end the wait for the next check of the swarms")
	}
	if backend.swarmParticipant(keyNone, further) || backend.swarmsWait(50*time.Millisecond) {
		t.Fatalf("a peer that is noted already ended the wait for the next check of the swarms")
	}

	// The peer stores no block of the blockchains: each record states the version 0 and the count 0 without a flag.
	joins := func(name string, now time.Time, blockchainPublicKey ed25519.PublicKey, receivers ...[]byte) {
		t.Helper()

		for _, message := range testSwarmSent(t, name, testSwarmTake(out, blockchainPublicKey), protocol.SwarmControlJoin, blockchainPublicKey, receivers...) {
			if record := message.msg.Record; record.Version != 0 || record.Count != 0 || record.Flags != 0 || !protocol.BlockchainRecordValid(backend.peerPublicKey, &record, now) {
				t.Fatalf("%s: record with the version %d, the count %d and the flags %#x, or it is not valid", name, record.Version, record.Count, record.Flags)
			}
		}
	}

	backend.swarmsDue(start)
	joins("blockchain A", start, keyA, append(sortedA[:20:20], participant.PublicKey)...)
	joins("blockchain B", start, keyB, sortedB[:20]...)
	if len(*out) != 0 {
		t.Fatalf("%d messages sent for a blockchain other than A and B", len(*out))
	}

	if _, noted := testSwarmParticipants(backend, keyNone); noted {
		t.Fatalf("participants are kept for a blockchain that no file was downloaded for")
	} else if count, _ := testSwarmParticipants(backend, keyA); count != 3 {
		t.Fatalf("%d participants of blockchain A, expected 3", count)
	}

	backend.swarmsDue(start.Add(time.Minute))
	if len(*out) != 0 {
		t.Fatalf("%d messages sent a minute after the first Join", len(*out))
	}

	// A further peer sent data of a file of blockchain A: the Join goes to it. It does not count as the last Join.
	if !backend.swarmParticipant(keyA, further) {
		t.Fatalf("a further peer is not noted as participant")
	}
	backend.swarmsDue(start.Add(2 * time.Minute))
	joins("further participant", start.Add(2*time.Minute), keyA, further.PublicKey)
	if joined := testSwarmJoined(backend, keyA); joined == nil || !joined.time.Equal(start) || len(joined.peers) != 22 || len(*out) != 0 {
		t.Fatalf("further participant: the last Join is not the first one, or the Join was not sent to 22 peers: %+v", joined)
	}

	// After a start the swarms joined and the participants are not known, and the warehouse reads the blockchains of its files: both swarms are joined again, at the closest peers.
	backend.swarms.Lock()
	backend.swarms.joined, backend.swarms.participants = nil, nil
	backend.swarms.Unlock()

	var err error
	if backend.UserWarehouse, err = warehouse.Init(backend.UserWarehouse.Directory); err != nil {
		t.Fatal(err)
	}

	backend.swarmsDue(start.Add(3 * time.Minute))
	joins("blockchain A after a start", start.Add(3*time.Minute), keyA, sortedA[:20]...)
	joins("blockchain B after a start", start.Add(3*time.Minute), keyB, sortedB[:20]...)
	if len(*out) != 0 {
		t.Fatalf("after a start: %d messages sent for a blockchain other than A and B", len(*out))
	}

	// File 1 is deleted: file 2 was downloaded for blockchain A as well, and the swarm stays joined.
	if status, err := backend.UserWarehouse.DeleteFile(hash1); status != warehouse.StatusOK {
		t.Fatalf("deleting file 1: status %d: %v", status, err)
	}
	backend.swarmsDue(start.Add(4 * time.Minute))
	if len(*out) != 0 || testSwarmJoined(backend, keyA) == nil {
		t.Fatalf("file 1 deleted: %d messages sent, or the swarm of blockchain A is left", len(*out))
	}

	// A peer sends data of file 2, and file 2 is deleted: both swarms are left, and the participants are no longer kept.
	backend.swarmParticipant(keyA, participant)
	backend.swarmsDue(start.Add(5 * time.Minute))
	joins("participant after a start", start.Add(5*time.Minute), keyA, participant.PublicKey)

	if status, err := backend.UserWarehouse.DeleteFile(hash2); status != warehouse.StatusOK {
		t.Fatalf("deleting file 2: status %d: %v", status, err)
	}
	backend.swarmsDue(start.Add(6 * time.Minute))
	testSwarmSent(t, "file 2 deleted, blockchain A", testSwarmTake(out, keyA), protocol.SwarmControlLeave, keyA, append(sortedA[:20:20], participant.PublicKey)...)
	testSwarmSent(t, "file 2 deleted, blockchain B", testSwarmTake(out, keyB), protocol.SwarmControlLeave, keyB, sortedB[:20]...)

	if _, noted := testSwarmParticipants(backend, keyA); noted || testSwarmJoined(backend, keyA) != nil || testSwarmJoined(backend, keyB) != nil || len(*out) != 0 {
		t.Fatalf("file 2 deleted: a swarm is joined, participants are kept, or %d further messages were sent", len(*out))
	}

	backend.swarmsDue(start.Add(7 * time.Minute))
	backend.swarmsDue(start.Add(13 * time.Hour))
	if len(*out) != 0 {
		t.Fatalf("%d messages sent after the swarms were left", len(*out))
	}
}
