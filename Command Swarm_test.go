/*
File Name:  Command Swarm_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// testListingCounts returns the counts of blocks of the blockchain records that the backend keeps as listings, in ascending order.
func testListingCounts(backend *Backend) (counts []uint64) {
	backend.listings.RLock()
	defer backend.listings.RUnlock()

	for _, storing := range backend.listings.blockchains {
		for _, listing := range storing {
			counts = append(counts, listing.record.Count)
		}
	}

	slices.Sort(counts)
	return counts
}

// TestSwarmJoinValid checks which blockchain records of Joins are kept as listing: those signed by the sender with a time that is valid.
func TestSwarmJoinValid(t *testing.T) {
	backend := testListingBackend(t, 0)
	sender := testStoringPeerNew(t, backend, "203.0.113.1")
	_, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)

	now := time.Now().Unix()

	// record returns a blockchain record with a time relative to now, signed by the key.
	record := func(privateKey ed25519.PrivateKey, version, count uint64, timeOffset int64) (record protocol.BlockchainRecord) {
		blockchainPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)
		return protocol.BlockchainRecordSign(privateKey, blockchainPublicKey, version, count, 0, uint32(now+timeOffset))
	}

	changedCount := record(sender.privateKey, 1, 4, 0)
	changedCount.Count++

	changedFlags := record(sender.privateKey, 1, 9, 0)
	changedFlags.Flags |= protocol.BlockchainFlagCompleteFiles

	otherBlockchain := record(sender.privateKey, 1, 10, 0)
	otherBlockchain.PublicKey, _, _ = ed25519.GenerateKey(rand.Reader)

	for _, join := range []protocol.BlockchainRecord{
		record(sender.privateKey, 1, 1, 0),                       // valid
		record(otherPrivateKey, 1, 2, 0),                         // signed by another peer
		{PublicKey: backend.peerPublicKey, Version: 1, Count: 3}, // without signature and time
		changedCount, // count changed after signing
		record(sender.privateKey, 1, 5, -25*3600), // 25 hours in the past
		record(sender.privateKey, 1, 6, 2*3600),   // 2 hours in the future
		record(sender.privateKey, 1, 7, -23*3600), // valid, 23 hours in the past
		record(sender.privateKey, 1, 8, 1800),     // valid, 30 minutes in the future
		changedFlags,                              // flags changed after signing
		otherBlockchain,                           // signed for another blockchain
	} {
		testSwarmReceive(sender.peer, &join)
	}

	if counts := testListingCounts(backend); !slices.Equal(counts, []uint64{1, 7, 8}) {
		t.Fatalf("blockchain records kept: counts %v, expected 1, 7 and 8", counts)
	}
}

// TestSwarmLeave checks which listing a Leave removes: the one of the sender for the blockchain, unless the time of the Leave is earlier than the time of its blockchain record.
func TestSwarmLeave(t *testing.T) {
	backend := testListingBackend(t, 0)
	peerA := testStoringPeerNew(t, backend, "203.0.113.1")
	peerB := testStoringPeerNew(t, backend, "203.0.113.2")

	key1, _, _ := ed25519.GenerateKey(rand.Reader)
	key2, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()

	expect := func(name string, expected ...uint64) {
		t.Helper()

		if counts := testListingCounts(backend); !slices.Equal(counts, expected) {
			t.Fatalf("%s: listings with the counts %v, expected %v", name, counts, expected)
		}
	}

	// The counts tell the listings apart.
	peerA.store(key1, 1, 11, now)
	peerA.store(key2, 1, 12, now)
	peerB.store(key1, 1, 21, now)
	peerB.store(key2, 1, 22, now)
	expect("four listings", 11, 12, 21, 22)

	// A Leave with a time earlier than the time of the record is ignored.
	peerA.leave(key1, now.Add(-time.Second))
	peerA.leave(key1, now.Add(-24*time.Hour))
	peerA.leave(key1, time.Unix(0, 0))
	expect("Leave earlier than the record", 11, 12, 21, 22)

	// A Leave with the time of the record removes the listing of the sender for that blockchain, and no other.
	peerA.leave(key1, now)
	expect("Leave at the time of the record", 12, 21, 22)

	// A Leave with a later time.
	peerB.leave(key2, now.Add(time.Hour))
	expect("Leave later than the record", 12, 21)

	// A Leave without a listing, and for a blockchain without listings.
	peerA.leave(key1, now)
	peerB.leave(key2, now)
	key3, _, _ := ed25519.GenerateKey(rand.Reader)
	peerA.leave(key3, now)
	expect("Leave without a listing", 12, 21)

	// A Join after the Leave is kept again, also with the time of the Leave.
	peerA.store(key1, 1, 13, now)
	expect("Join after the Leave", 12, 13, 21)

	// A record in the future is removed only by a Leave that is not earlier.
	peerB.store(key1, 1, 23, now.Add(30*time.Minute))
	expect("record 30 minutes in the future", 12, 13, 23)
	peerB.leave(key1, now)
	expect("Leave earlier than the record in the future", 12, 13, 23)
	peerB.leave(key1, now.Add(30*time.Minute))
	expect("Leave at the time of the record in the future", 12, 13)

	// The last listing of a blockchain removes the blockchain.
	peerA.leave(key1, now)
	peerA.leave(key2, now)
	if blockchains, listings := testListingsCount(backend); blockchains != 0 || listings != 0 {
		t.Fatalf("%d blockchains with %d listings after the last Leave, expected none", blockchains, listings)
	}
}

// TestSwarmRelay checks a Swarm message that arrives in a Relay message: a request for stored data is answered in a Relay message to the relay,
// and a Join or a Leave is ignored. A Relay message with the FILE flag that carries a Swarm message is dropped.
func TestSwarmRelay(t *testing.T) {
	backend, network := testBackendLoopback(t)
	testRootPeers(t)
	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, 3)
	out := testWatchRelay(t, backend)

	// The filter receives each Swarm message of a Relay message, with the sender as virtual peer.
	received := 0
	backend.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if _, ok := message.(*protocol.MessageSwarm); ok && peer.IsVirtual() && raw.Command == 9 {
			received++
		}
	}

	// The relay is in the peer list. The sender is known with a connection as well, and is listed with a Join that it sent directly.
	relay, _, _ := testPeerSocket(t, backend, network)

	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	senderKeyPair := testKeyPair(t, senderPrivateKey)
	sender := testPeerConnections(t, backend, "203.0.113.1")
	sender.PublicKey = senderPublicKey

	blockchainKey, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()

	record := protocol.BlockchainRecordSign(senderPrivateKey, blockchainKey, 1, 5, 0, uint32(now.Unix()))
	testSwarmReceive(sender, &record)

	// relayed lets the backend handle the Swarm message of the sender as it arrives in a Relay message with the flags that the relay forwarded.
	relayed := func(payload []byte, sequence uint32, flags uint8) {
		msg := testRelay(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, senderPublicKey, relay.PublicKey, protocol.CommandSwarm, sequence, payload)
		relay.cmdRelay(testForwarded(testRelayFlags(t, msg.EmbeddedPacketRaw, senderPublicKey, relay.PublicKey, flags)))
	}

	expect := func(name string, expected ...uint64) {
		t.Helper()

		if counts := testListingCounts(backend); !slices.Equal(counts, expected) {
			t.Fatalf("%s: listings with the counts %v, expected %v", name, counts, expected)
		}
		if len(out.relays) != 0 {
			t.Fatalf("%s: %d Relay messages sent, expected none", name, len(out.relays))
		}
	}
	expect("Join sent directly", 5)

	// A Leave and a Join in a Relay message are ignored: the listing stays as it is.
	leave, _ := protocol.EncodeSwarmLeave(blockchainKey, uint32(now.Unix())+10)
	relayed(leave, 0, 0)
	expect("Leave in a Relay message", 5)

	newer := protocol.BlockchainRecordSign(senderPrivateKey, blockchainKey, 1, 6, 0, uint32(now.Unix())+5)
	join, _ := protocol.EncodeSwarmJoin(&newer)
	relayed(join, 0, 0)
	expect("Join in a Relay message", 5)

	// The same Leave sent directly removes the listing.
	msg, _ := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Command: protocol.CommandSwarm, Payload: leave}})
	sender.cmdSwarm(msg, nil)
	expect("Leave sent directly")

	// answer returns the Swarm message that the backend sent in a single Relay message to the relay, for the sender.
	answer := func(name string, sequence uint32) *protocol.MessageSwarm {
		t.Helper()

		if len(out.relays) != 1 || !out.receivers[0].Equal(relay.PublicKey) || !out.relays[0].Peer.Equal(senderPublicKey) || out.relays[0].Flags != 0 {
			t.Fatalf("%s: %d Relay messages sent, expected 1 without a flag to the relay that names the sender", name, len(out.relays))
		}

		decoded, err := protocol.PacketDecryptRelay(out.relays[0].EmbeddedPacketRaw, senderKeyPair, backend.peerPublicKey, relay.PublicKey, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if decoded.Command != 9 || decoded.Sequence != sequence || protocol.PacketLengthMin+len(out.relays[0].Payload) > 1232 {
			t.Fatalf("%s: embedded packet with command %d and sequence %d in a Relay message of %d bytes", name, decoded.Command, decoded.Sequence, len(out.relays[0].Payload))
		}

		msg, err := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: *decoded})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		out.reset()
		return msg
	}

	// A request for stored data in a Relay message is answered in a Relay message with the sequence of the request.
	request, _, _, _ := protocol.EncodeSwarmRequestStored(backend.peerPublicKey, testRanges(1, 10), nil, protocol.SwarmPayloadMaxRelay)
	relayed(request, 4711, 0)
	if msg := answer("request", 4711); msg.Control != protocol.SwarmControlStored || !msg.BlockchainPublicKey.Equal(backend.peerPublicKey) || !slices.Equal(msg.Stored.Blocks, testRanges(1, 2)) {
		t.Fatalf("request: answer with control %d and the blocks %v", msg.Control, msg.Stored.Blocks)
	}

	requestOther, _, _, _ := protocol.EncodeSwarmRequestStored(blockchainKey, testRanges(1, 10), nil, protocol.SwarmPayloadMaxRelay)
	relayed(requestOther, 4712, 0)
	if msg := answer("request for another blockchain", 4712); msg.Control != protocol.SwarmControlNotAvailable || !msg.BlockchainPublicKey.Equal(blockchainKey) {
		t.Fatalf("request for another blockchain: answer with control %d", msg.Control)
	}

	// An answer through a relay lists what fits into the Relay message: 65 of the 70 block ranges of single blocks, and MORE.
	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, 200)
	var blocks []protocol.BlockRange
	for n := uint64(0); n < 140; n += 2 {
		blocks = append(blocks, protocol.BlockRange{Offset: n, Limit: 1})
	}
	requestMany, countBlocks, _, _ := protocol.EncodeSwarmRequestStored(backend.peerPublicKey, blocks, nil, protocol.SwarmPayloadMax)
	relayed(requestMany, 4713, 0)
	if msg := answer("request for 70 blocks", 4713); countBlocks != 70 || !msg.Stored.More || !slices.Equal(msg.Stored.Blocks, blocks[:65]) {
		t.Fatalf("request for 70 blocks: answer with %d block ranges, MORE %t", len(msg.Stored.Blocks), msg.Stored.More)
	}

	// With the FILE flag the Relay message is dropped.
	relayed(request, 4714, protocol.RelayFlagFile)
	if len(out.relays) != 0 {
		t.Fatalf("request with the FILE flag: %d Relay messages sent, expected none", len(out.relays))
	}

	if received != 5 {
		t.Fatalf("%d Swarm messages of Relay messages passed to the filter, expected the 5 without the FILE flag", received)
	}
}
