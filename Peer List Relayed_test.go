/*
File Name:  Peer List Relayed_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// testRelayedSender is a peer whose packets the backend receives in Relay messages.
type testRelayedSender struct {
	t          *testing.T
	backend    *Backend
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	keyPair    *protocol.KeyPair
	sequence   uint32
}

// testRelayedSenderNew returns a peer with a new key.
func testRelayedSenderNew(t *testing.T, backend *Backend) (sender *testRelayedSender) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)

	return &testRelayedSender{t: t, backend: backend, publicKey: publicKey, privateKey: privateKey, keyPair: testKeyPair(t, privateKey)}
}

// embedded returns a packet of the sender for the backend, embedded for the relay with the public key.
func (sender *testRelayedSender) embedded(relay ed25519.PublicKey, command uint8, payload []byte) (raw []byte) {
	sender.sequence++

	raw, err := protocol.PacketEncryptRelay(sender.keyPair, sender.backend.peerPublicKey, relay, &protocol.PacketRaw{Protocol: protocol.ProtocolVersion, Command: command, Sequence: sender.sequence, Payload: payload}, nil)
	if err != nil {
		sender.t.Fatal(err)
	}

	return raw
}

// announce lets the backend receive an Announcement of the sender with an A_FIND_SELF request, in a Relay message that the relay forwarded. It carries the User Agent if that is not empty.
func (sender *testRelayedSender) announce(relay *PeerInfo, userAgent string, features uint8, height, version uint64) {
	announcement := protocol.EncodeAnnouncement(userAgent != "", &protocol.Requests{FindSelf: 5}, features, height, version, userAgent)[0]

	relay.cmdRelay(testRelayFlags(sender.t, sender.embedded(relay.PublicKey, protocol.CommandAnnouncement, announcement), sender.publicKey, relay.PublicKey, protocol.RelayFlagForwarded))
}

// testRelayedAge sets the time of the last packet from the peer through its relay to the given time ago.
func testRelayedAge(backend *Backend, peer *PeerInfo, age time.Duration) {
	backend.peerlistMutex.Lock()
	defer backend.peerlistMutex.Unlock()

	peer.relayLastPacketIn = time.Now().Add(-age)
}

// testRelayedRequester returns the peer that the last request was processed for, as a pointer that is set with each request.
func testRelayedRequester(backend *Backend) (requester **PeerInfo) {
	requester = new(*PeerInfo)
	backend.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {
		*requester = peer
	}

	return requester
}

// testKeysCached returns whether the cache holds packet keys.
func testKeysCached(keys *protocol.PacketKeys) bool {
	return reflect.ValueOf(keys).Elem().FieldByName("publicKey").Len() > 0
}

// testPacketNow sets the time of the last packet on the connections of the peers to now: a pass of pingAll keeps them in the peer list and sends them no ping.
func testPacketNow(peers ...*PeerInfo) {
	for _, peer := range peers {
		for _, connection := range peer.GetConnections(true) {
			connection.LastPacketIn = time.Now()
		}
	}
}

// TestPeerlistRelayedEnter checks that a peer enters the relayed peer list with the first packet from it that arrives in a Relay message and is decrypted with its packet key.
// The request of the packet is processed for the peer of the list, which is reached via the relay and holds what the Announcement reports. A second packet is processed for the same peer.
// A Relay message that the end receiver drops, and one that this peer receives as the relay, adds no peer.
func TestPeerlistRelayedEnter(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)
	requester := testRelayedRequester(backend)

	relay, _, _ := testPeerSocket(t, backend, network)
	sender, other := testRelayedSenderNew(t, backend), testRelayedSenderNew(t, backend)

	announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, 1<<protocol.FeatureIPv4Listen, 7, 5, "test")[0]
	const forwarded = protocol.RelayFlagForwarded

	for _, test := range []struct {
		name string
		msg  *protocol.MessageRelay
	}{
		{"embedded packet of another peer", testRelayFlags(t, other.embedded(relay.PublicKey, protocol.CommandAnnouncement, announcement), sender.publicKey, relay.PublicKey, forwarded)},
		{"embedded packet for another relay", testRelayFlags(t, sender.embedded(other.publicKey, protocol.CommandAnnouncement, announcement), sender.publicKey, relay.PublicKey, forwarded)},
		{"Announcement with the FILE flag", testRelayFlags(t, sender.embedded(relay.PublicKey, protocol.CommandAnnouncement, announcement), sender.publicKey, relay.PublicKey, forwarded|protocol.RelayFlagFile)},
		{"Ping", testRelayFlags(t, sender.embedded(relay.PublicKey, protocol.CommandPing, nil), sender.publicKey, relay.PublicKey, forwarded)},
		{"without the FORWARDED flag", testRelayFlags(t, sender.embedded(relay.PublicKey, protocol.CommandAnnouncement, announcement), sender.publicKey, relay.PublicKey, 0)},
	} {
		relay.cmdRelay(test.msg)

		if count := len(backend.PeerlistRelayedGet()); count != 0 || *requester != nil {
			t.Fatalf("%s: %d peers in the relayed peer list, request processed %t, expected none", test.name, count, *requester != nil)
		}
	}

	// The first packet that is decrypted with the packet key of the peer.
	before := time.Now()
	sender.announce(relay, "test", 1<<protocol.FeatureIPv4Listen, 7, 5)

	relays := backend.PeerlistRelayedLookup(sender.publicKey)
	if len(relays) != 1 {
		t.Fatalf("the entry of the peer lists %d relays, expected 1", len(relays))
	}
	peer := relays[0]

	if peer != *requester {
		t.Error("the request is not processed for the peer of the relayed peer list")
	}
	if !peer.PublicKey.Equal(sender.publicKey) || !peer.IsVirtual() || peer.Relay() != relay {
		t.Errorf("peer of the relayed peer list: virtual %t, via the relay %t", peer.IsVirtual(), peer.Relay() == relay)
	}
	if peer.UserAgent != "test" || peer.Features != 1<<protocol.FeatureIPv4Listen || peer.BlockchainHeight != 7 || peer.BlockchainVersion != 5 {
		t.Errorf("peer of the relayed peer list: User Agent %q, features %d, height %d, version %d, expected those of its Announcement", peer.UserAgent, peer.Features, peer.BlockchainHeight, peer.BlockchainVersion)
	}
	if peer.StatsPacketReceived != 1 || peer.StatsPacketSent != 1 {
		t.Errorf("packets received %d, sent %d, expected 1 and 1", peer.StatsPacketReceived, peer.StatsPacketSent)
	}
	if last := peer.RelayLastPacketIn(); last.Before(before) || last.After(time.Now()) {
		t.Errorf("time of the last packet %s, expected the time of the packet", last)
	}
	if out.responses != 1 || len(out.relays) != 1 || !out.receivers[0].Equal(relay.PublicKey) || !out.relays[0].Peer.Equal(sender.publicKey) {
		t.Errorf("%d Responses and %d Relay messages sent, expected 1 Response in a Relay message to the relay", out.responses, len(out.relays))
	}

	if list := backend.PeerlistRelayedGet(); len(list) != 1 || len(list[0]) != 1 || list[0][0] != peer {
		t.Errorf("relayed peer list %v, expected the one peer", list)
	}
	if backend.PeerlistLookup(sender.publicKey) != nil || backend.PeerlistCount() != 1 {
		t.Errorf("the peer is in the peer list %t, which holds %d peers, expected the relay only", backend.PeerlistLookup(sender.publicKey) != nil, backend.PeerlistCount())
	}

	// The packet keys are those of the peer as it is reached via the relay, and those of a peer of the peer list. The Response was sent with the cache of the peer, which holds the keys since.
	if backend.packetKeysRelayed(sender.publicKey, relay) != &peer.packetKeys || backend.packetKeysRelayed(relay.PublicKey, relay) != &relay.packetKeys || backend.packetKeysRelayed(other.publicKey, relay) != nil {
		t.Error("packet keys are not those of the peer of the list, of the peer of the peer list, and none for an unknown peer")
	}
	if !testKeysCached(&peer.packetKeys) {
		t.Error("the packet keys of the peer are not cached after the Response to it")
	}

	// A second packet is processed for the same peer, and sets the time of the last packet.
	testRelayedAge(backend, peer, time.Minute)
	sender.announce(relay, "", 1<<protocol.FeatureIPv4Listen, 8, 5)

	if relays = backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 1 || relays[0] != peer || *requester != peer {
		t.Fatalf("second packet: the entry lists %d relays, the request is processed for the same peer %t", len(relays), *requester == peer)
	}
	if peer.StatsPacketReceived != 2 || peer.StatsPacketSent != 2 || peer.UserAgent != "test" || peer.BlockchainHeight != 8 {
		t.Errorf("second packet: packets received %d, sent %d, User Agent %q, height %d, expected 2, 2, the User Agent as before and height 8", peer.StatsPacketReceived, peer.StatsPacketSent, peer.UserAgent, peer.BlockchainHeight)
	}
	if age := time.Since(peer.RelayLastPacketIn()); age > 30*time.Second {
		t.Errorf("second packet: the last packet is %s ago", age)
	}

	// A message that is sent to the peer in a Relay message via the relay counts as sent to it, whichever peer sends it. One to a peer that is not in the list adds no peer.
	getBlock, err := protocol.EncodeGetBlock(protocol.GetBlockControlRequestStart, protocol.TransferProtocolPDT, sender.publicKey, protocol.LiteID{}, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, receiver := range []ed25519.PublicKey{sender.publicKey, other.publicKey} {
		if err := (&PeerInfo{Backend: backend, PublicKey: receiver, isVirtual: true, relayPeer: relay}).send(&protocol.PacketRaw{Command: protocol.CommandGetBlock, Payload: getBlock}); err != nil {
			t.Fatal(err)
		}
	}
	if peer.StatsPacketSent != 3 || len(backend.PeerlistRelayedGet()) != 1 {
		t.Errorf("message sent by another peer structure: packets sent %d, %d entries in the list, expected 3 and 1", peer.StatsPacketSent, len(backend.PeerlistRelayedGet()))
	}
}

// TestPeerlistRelayedRelays checks that the entry of a peer lists every relay that a packet from the peer arrived through, the relay of the last packet first.
// A packet is processed for the peer as it is reached via the relay of that packet, and answered through that relay. What is known of the peer via a new relay starts
// with what arrived through the relay of the last packet.
func TestPeerlistRelayedRelays(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)
	requester := testRelayedRequester(backend)

	relay1, _, _ := testPeerSocket(t, backend, network)
	relay2, _, _ := testPeerSocket(t, backend, network)
	relay3, _, _ := testPeerSocket(t, backend, network)
	sender := testRelayedSenderNew(t, backend)

	const ipv4, ipv6 = 1 << protocol.FeatureIPv4Listen, 1 << protocol.FeatureIPv6Listen

	sender.announce(relay1, "test", ipv4, 7, 5)
	first := *requester
	testRelayedAge(backend, first, 3*time.Second)

	// A packet through a second relay.
	out.reset()
	sender.announce(relay2, "", ipv6, 9, 6)
	second := *requester

	relays := backend.PeerlistRelayedLookup(sender.publicKey)
	if len(relays) != 2 || relays[0] != second || relays[1] != first || first == second {
		t.Fatalf("the entry lists %d relays, expected the second relay and the first one", len(relays))
	}
	if first.Relay() != relay1 || second.Relay() != relay2 {
		t.Fatal("the relays of the entry are not the two relays")
	}
	if backend.packetKeysRelayed(sender.publicKey, relay1) != &first.packetKeys || backend.packetKeysRelayed(sender.publicKey, relay2) != &second.packetKeys || backend.packetKeysRelayed(sender.publicKey, relay3) != nil {
		t.Fatal("the packet keys for a packet through a relay are not those of the peer as it is reached via that relay")
	}
	if second.UserAgent != "test" || second.Features != ipv6 || second.BlockchainHeight != 9 || second.BlockchainVersion != 6 {
		t.Errorf("via the second relay: User Agent %q, features %d, height %d, version %d, expected the User Agent known via the first relay and what the Announcement reports", second.UserAgent, second.Features, second.BlockchainHeight, second.BlockchainVersion)
	}
	if first.Features != ipv4 || first.BlockchainHeight != 7 || first.BlockchainVersion != 5 {
		t.Errorf("via the first relay: features %d, height %d, version %d, expected those as before", first.Features, first.BlockchainHeight, first.BlockchainVersion)
	}
	if len(out.relays) != 1 || !out.receivers[0].Equal(relay2.PublicKey) {
		t.Fatalf("%d Relay messages sent, expected the Response in one to the second relay", len(out.relays))
	}
	if first.StatsPacketReceived != 1 || first.StatsPacketSent != 1 || second.StatsPacketReceived != 1 || second.StatsPacketSent != 1 {
		t.Errorf("packets via the first relay %d and %d, via the second relay %d and %d, expected 1 each", first.StatsPacketReceived, first.StatsPacketSent, second.StatsPacketReceived, second.StatsPacketSent)
	}

	// A packet through the first relay is answered through the first relay, which is the relay of the last packet again.
	testRelayedAge(backend, second, 2*time.Second)
	out.reset()
	sender.announce(relay1, "", ipv4, 8, 5)

	if *requester != first || len(out.relays) != 1 || !out.receivers[0].Equal(relay1.PublicKey) {
		t.Fatalf("packet through the first relay: processed for the peer via the first relay %t, %d Relay messages sent, expected the Response in one to the first relay", *requester == first, len(out.relays))
	}
	if relays = backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 2 || relays[0] != first || relays[1] != second {
		t.Fatalf("packet through the first relay: the entry lists %d relays, expected the first relay and the second one", len(relays))
	}
	if first.BlockchainHeight != 8 || second.BlockchainHeight != 9 || first.StatsPacketReceived != 2 || second.StatsPacketReceived != 1 {
		t.Errorf("packet through the first relay: height %d and %d packets via the first relay, height %d and %d packets via the second, expected 8, 2, 9, 1", first.BlockchainHeight, first.StatsPacketReceived, second.BlockchainHeight, second.StatsPacketReceived)
	}

	// A Response that was not requested arrives through a third relay. It is dropped: what is known of the peer via the third relay is what arrived through the relay of the last packet.
	testRelayedAge(backend, first, 3*time.Second)
	testRelayedAge(backend, second, time.Second)
	response, err := protocol.EncodeResponse(true, nil, ipv4, 20, 21, "other")
	if err != nil {
		t.Fatal(err)
	}
	relay3.cmdRelay(testRelayFlags(t, sender.embedded(relay3.PublicKey, protocol.CommandResponse, response[0]), sender.publicKey, relay3.PublicKey, protocol.RelayFlagForwarded))

	if relays = backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 3 || relays[0].Relay() != relay3 || relays[1] != second || relays[2] != first {
		t.Fatalf("packet through the third relay: the entry lists %d relays, expected the third, the second and the first one", len(relays))
	}
	if third := relays[0]; third.UserAgent != "test" || third.Features != ipv6 || third.BlockchainHeight != 9 || third.BlockchainVersion != 6 {
		t.Errorf("via the third relay: User Agent %q, features %d, height %d, version %d, expected what is known via the second relay", third.UserAgent, third.Features, third.BlockchainHeight, third.BlockchainVersion)
	} else if third.StatsPacketReceived != 1 || third.StatsPacketSent != 0 {
		t.Errorf("via the third relay: packets received %d, sent %d, expected 1 and 0", third.StatsPacketReceived, third.StatsPacketSent)
	}

	// The first packet through the third relay was decrypted before the peer was known via that relay. The second one is decrypted with the cache of the peer, which holds the keys since.
	third := relays[0]
	if testKeysCached(&third.packetKeys) {
		t.Fatal("the packet keys are cached after the first packet through the third relay")
	}
	relay3.cmdRelay(testRelayFlags(t, sender.embedded(relay3.PublicKey, protocol.CommandResponse, response[0]), sender.publicKey, relay3.PublicKey, protocol.RelayFlagForwarded))
	if !testKeysCached(&third.packetKeys) || third.StatsPacketReceived != 2 {
		t.Errorf("second packet through the third relay: packet keys cached %t, packets received %d, expected the keys cached and 2", testKeysCached(&third.packetKeys), third.StatsPacketReceived)
	}

	if list := backend.PeerlistRelayedGet(); len(list) != 1 || len(list[0]) != 3 {
		t.Errorf("relayed peer list has %d entries, expected one entry with 3 relays", len(list))
	}
}

// TestPeerlistRelayedExpire checks that a relay is removed from an entry once no packet from the peer arrived through it for the time relayedRemove, and that the entry is removed with its last relay.
// The next packet of the peer adds it again.
func TestPeerlistRelayedExpire(t *testing.T) {
	backend, network := testBackendLoopback(t)
	requester := testRelayedRequester(backend)

	relay1, _, _ := testPeerSocket(t, backend, network)
	relay2, _, _ := testPeerSocket(t, backend, network)
	sender := testRelayedSenderNew(t, backend)

	if relayedRemove != 142*time.Second {
		t.Fatalf("relayedRemove is %s, expected 142s", relayedRemove)
	}

	sender.announce(relay1, "test", 0, 7, 5)
	first := *requester
	sender.announce(relay2, "test", 0, 7, 5)
	second := *requester

	testRelayedAge(backend, first, relayedRemove-2*time.Second)
	testRelayedAge(backend, second, relayedRemove+time.Second)
	testPacketNow(relay1, relay2)
	backend.pingAll()

	if relays := backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 1 || relays[0] != first {
		t.Fatalf("the entry lists %d relays, expected the first relay only", len(relays))
	}

	testRelayedAge(backend, first, relayedRemove+time.Second)
	testPacketNow(relay1, relay2)
	backend.pingAll()

	if relays := backend.PeerlistRelayedLookup(sender.publicKey); relays != nil || len(backend.PeerlistRelayedGet()) != 0 {
		t.Fatalf("the entry lists %d relays and the list has %d entries, expected none", len(relays), len(backend.PeerlistRelayedGet()))
	}
	if backend.PeerlistCount() != 2 {
		t.Fatalf("the peer list holds %d peers, expected the 2 relays", backend.PeerlistCount())
	}

	sender.announce(relay1, "test", 0, 7, 5)

	if relays := backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 1 || relays[0] == first || relays[0] != *requester || relays[0].Relay() != relay1 {
		t.Fatalf("packet after the removal: the entry lists %d relays, expected the peer anew via the first relay", len(relays))
	}
}

// TestPeerlistRelayedDirect checks that a peer leaves the relayed peer list when a packet from it arrives directly, by which it enters the peer list.
// A packet from a peer of the peer list that arrives in a Relay message is processed for a peer of that one message and answered through the relay.
func TestPeerlistRelayedDirect(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)
	requester := testRelayedRequester(backend)

	relay1, _, _ := testPeerSocket(t, backend, network)
	relay2, _, _ := testPeerSocket(t, backend, network)
	sender, other := testRelayedSenderNew(t, backend), testRelayedSenderNew(t, backend)

	sender.announce(relay1, "test", 0, 7, 5)
	sender.announce(relay2, "test", 0, 7, 5)
	other.announce(relay1, "test", 0, 7, 5)

	if len(backend.PeerlistRelayedLookup(sender.publicKey)) != 2 || len(backend.PeerlistRelayedLookup(other.publicKey)) != 1 {
		t.Fatal("the two peers are not in the relayed peer list")
	}

	// A Ping of the peer arrives directly.
	_, address := testSocket(t)
	testPacketWorker(backend, networkWire{network: network, sender: address, receiverKeyPair: backend.peerKeyPair, raw: testPacket(t, sender.privateKey, backend.peerPublicKey, protocol.CommandPing, nil), unicast: true})

	direct := backend.PeerlistLookup(sender.publicKey)
	if direct == nil {
		t.Fatal("the peer is not in the peer list")
	}
	if relays := backend.PeerlistRelayedLookup(sender.publicKey); relays != nil {
		t.Fatalf("the entry of the peer lists %d relays, expected no entry", len(relays))
	}
	if list := backend.PeerlistRelayedGet(); len(list) != 1 || !list[0][0].PublicKey.Equal(other.publicKey) {
		t.Fatalf("relayed peer list has %d entries, expected the other peer only", len(list))
	}

	// A packet from the peer in a Relay message.
	*requester = nil
	out.reset()
	sender.announce(relay1, "test", 0, 7, 5)

	if *requester == nil || *requester == direct || (*requester).Relay() != relay1 {
		t.Fatal("the request is not processed for the peer as it is reached via the relay")
	}
	if len(out.relays) != 1 || !out.receivers[0].Equal(relay1.PublicKey) {
		t.Fatalf("%d Relay messages sent, expected the Response in one to the relay", len(out.relays))
	}
	if backend.PeerlistRelayedLookup(sender.publicKey) != nil || !(*requester).RelayLastPacketIn().IsZero() {
		t.Fatal("the peer of the peer list is in the relayed peer list")
	}
}

// TestPeerlistRelayedRelayRemoved checks that a relay that leaves the peer list is removed from every entry, and that an entry is removed with its last relay.
// A Relay message from a peer that is not in the peer list is processed and adds no relay.
func TestPeerlistRelayedRelayRemoved(t *testing.T) {
	backend, network := testBackendLoopback(t)
	requester := testRelayedRequester(backend)

	relay1, _, _ := testPeerSocket(t, backend, network)
	relay2, _, _ := testPeerSocket(t, backend, network)
	sender, other := testRelayedSenderNew(t, backend), testRelayedSenderNew(t, backend)

	sender.announce(relay1, "test", 0, 7, 5)
	sender.announce(relay2, "test", 0, 7, 5)
	other.announce(relay1, "test", 0, 7, 5)

	backend.PeerlistRemove(relay1)

	if relays := backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 1 || relays[0].Relay() != relay2 {
		t.Fatalf("the entry of the first peer lists %d relays, expected the second relay only", len(relays))
	}
	if relays := backend.PeerlistRelayedLookup(other.publicKey); relays != nil || len(backend.PeerlistRelayedGet()) != 1 {
		t.Fatalf("the entry of the second peer lists %d relays and the list has %d entries, expected no entry and 1", len(relays), len(backend.PeerlistRelayedGet()))
	}

	*requester = nil
	other.announce(relay1, "test", 0, 7, 5)

	if *requester == nil || (*requester).Relay() != relay1 {
		t.Fatal("the request is not processed for the peer as it is reached via the relay")
	}
	if backend.PeerlistRelayedLookup(other.publicKey) != nil {
		t.Fatal("a relay that is not in the peer list is added to the entry")
	}
}

// testRelayedCount returns the count of relays over all entries of the relayed peer list. It fails the test if the count that the backend keeps is another one.
func testRelayedCount(t *testing.T, backend *Backend) (count int) {
	t.Helper()

	for _, relays := range backend.PeerlistRelayedGet() {
		count += len(relays)
	}

	backend.peerlistMutex.RLock()
	defer backend.peerlistMutex.RUnlock()

	if backend.peerListRelayedCount != count {
		t.Fatalf("the backend counts %d relays, the entries list %d", backend.peerListRelayedCount, count)
	}

	return count
}

// TestPeerlistRelayedFull checks the highest count of relays over all entries of the relayed peer list. A full list takes no new relay: a packet from a peer that is not in the list,
// and one of a listed peer through a relay that its entry does not list, is processed for a peer of that one message and answered through the relay. A packet through a listed relay is recorded.
// For each relay that is removed, after the removal time, with a direct packet or with the relay leaving the peer list, the list takes one new relay.
func TestPeerlistRelayedFull(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)
	requester := testRelayedRequester(backend)

	relay1, _, _ := testPeerSocket(t, backend, network)
	relay2, _, _ := testPeerSocket(t, backend, network)
	relay3, _, _ := testPeerSocket(t, backend, network)

	if relayedMax != 1000 {
		t.Fatalf("relayedMax is %d, expected 1000", relayedMax)
	}

	// enters lets the backend receive a packet from a new peer through the relay and returns whether the peer is in the list afterwards. The request of the packet is processed and answered in both cases.
	enters := func(relay *PeerInfo) bool {
		t.Helper()
		*requester = nil
		out.reset()

		peer := testRelayedSenderNew(t, backend)
		peer.announce(relay, "test", 0, 7, 5)

		if *requester == nil || (*requester).Relay() != relay || len(out.relays) != 1 || !out.receivers[0].Equal(relay.PublicKey) {
			t.Fatalf("packet from a new peer: %d Relay messages sent, expected the request processed for the peer via the relay and the Response in one to the relay", len(out.relays))
		}

		relays := backend.PeerlistRelayedLookup(peer.publicKey)
		if (len(relays) == 1) != !(*requester).RelayLastPacketIn().IsZero() || len(relays) > 1 || (len(relays) == 1 && relays[0] != *requester) {
			t.Fatalf("packet from a new peer: the entry lists %d relays, the request is processed for a peer with the last packet at %s", len(relays), (*requester).RelayLastPacketIn())
		}

		return len(relays) == 1
	}

	// The list is filled up to 4 relays below the highest count, with peers via the first relay.
	for n := 0; n < relayedMax-4; n++ {
		publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
		if backend.peerlistRelayedPacket(publicKey, relay1) == nil {
			t.Fatalf("peer %d does not enter the list", n)
		}
	}

	sender, other := testRelayedSenderNew(t, backend), testRelayedSenderNew(t, backend)

	sender.announce(relay1, "test", 0, 7, 5)
	first := *requester
	sender.announce(relay2, "test", 0, 7, 5)
	other.announce(relay1, "test", 0, 7, 5)
	otherFirst := *requester
	other.announce(relay2, "test", 0, 7, 5)
	otherSecond := *requester

	if count := testRelayedCount(t, backend); count != relayedMax || len(backend.PeerlistRelayedLookup(sender.publicKey)) != 2 || len(backend.PeerlistRelayedLookup(other.publicKey)) != 2 {
		t.Fatalf("the list holds %d relays, expected %d with the 2 relays of each of the two peers", count, relayedMax)
	}

	// The list is full. A new peer does not enter, and the entry of a listed peer takes no further relay.
	if enters(relay1) {
		t.Fatal("full list: a new peer enters")
	}

	*requester = nil
	out.reset()
	sender.announce(relay3, "test", 0, 7, 5)

	if *requester == nil || (*requester).Relay() != relay3 || len(out.relays) != 1 || !out.receivers[0].Equal(relay3.PublicKey) {
		t.Fatalf("full list, listed peer through a new relay: %d Relay messages sent, expected the request processed for the peer via the relay and the Response in one to the relay", len(out.relays))
	}
	if relays := backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 2 || relays[0].Relay() == relay3 || relays[1].Relay() == relay3 || testRelayedCount(t, backend) != relayedMax {
		t.Fatalf("full list, listed peer through a new relay: the entry lists %d relays, expected the 2 relays as before", len(relays))
	}

	// A packet through a listed relay is recorded.
	testRelayedAge(backend, first, 100*time.Second)
	sender.announce(relay1, "test", 0, 7, 5)

	if *requester != first || time.Since(first.RelayLastPacketIn()) > 30*time.Second {
		t.Fatalf("full list, packet through a listed relay: the last packet is %s ago, expected it recorded for the peer of the list", time.Since(first.RelayLastPacketIn()))
	}

	// The 2 relays of the second peer are removed after the removal time, in one pass: the list takes 2 new relays.
	testRelayedAge(backend, otherFirst, relayedRemove+time.Second)
	testRelayedAge(backend, otherSecond, relayedRemove+time.Second)
	testPacketNow(relay1, relay2, relay3)
	backend.pingAll()

	if count := testRelayedCount(t, backend); count != relayedMax-2 || backend.PeerlistRelayedLookup(other.publicKey) != nil {
		t.Fatalf("after the removal time of 2 relays: the list holds %d relays, expected %d without the second peer", count, relayedMax-2)
	}
	if !enters(relay2) || !enters(relay2) || enters(relay2) || testRelayedCount(t, backend) != relayedMax {
		t.Fatal("after the removal time of 2 relays: the list does not take exactly 2 new relays")
	}

	// A packet from the first peer arrives directly, which removes its entry with 2 relays: the list takes 2 new relays.
	_, address := testSocket(t)
	testPacketWorker(backend, networkWire{network: network, sender: address, receiverKeyPair: backend.peerKeyPair, raw: testPacket(t, sender.privateKey, backend.peerPublicKey, protocol.CommandPing, nil), unicast: true})

	if count := testRelayedCount(t, backend); count != relayedMax-2 {
		t.Fatalf("after the direct packet: the list holds %d relays, expected %d", count, relayedMax-2)
	}
	if !enters(relay2) || !enters(relay2) || enters(relay2) || testRelayedCount(t, backend) != relayedMax {
		t.Fatal("after the direct packet: the list does not take exactly 2 new relays")
	}

	// The second relay leaves the peer list, which removes it from the 4 entries that list it: the list takes 4 new relays.
	backend.PeerlistRemove(relay2)

	if count := testRelayedCount(t, backend); count != relayedMax-4 {
		t.Fatalf("after the relay left the peer list: the list holds %d relays, expected %d", count, relayedMax-4)
	}
	if !enters(relay3) || !enters(relay3) || !enters(relay3) || !enters(relay3) || enters(relay3) || testRelayedCount(t, backend) != relayedMax {
		t.Fatal("after the relay left the peer list: the list does not take exactly 4 new relays")
	}
}

// TestPeerlistRelayedLite checks that a lite packet of a transfer that arrives in a Relay message is a packet from the peer for the relayed peer list:
// the peer enters the list with it, and it sets the time of the last packet through the relay. A lite packet that is dropped is none.
func TestPeerlistRelayedLite(t *testing.T) {
	backend, network := testBackendLoopback(t)

	relay, _, _ := testPeerSocket(t, backend, network)
	sender := testRelayedSenderNew(t, backend)

	// A block transfer with the sender, which is reached via the relay. This peer requested it.
	transfer, liteID := testTransfer(t, &PeerInfo{Backend: backend, PublicKey: sender.publicKey, isVirtual: true, relayPeer: relay})
	transfer.receiver = pdt.NewReceiver(func(raw []byte) {})

	var liteIDUnknown protocol.LiteID
	rand.Read(liteIDUnknown[:])

	lite := func(id protocol.LiteID, flags uint8) *protocol.MessageRelay {
		raw, err := protocol.PacketLiteEncryptRelay(sender.keyPair, backend.peerPublicKey, relay.PublicKey, id, pdt.EncodeData(false, 0, 0, []byte("data of the transfer protocol")), nil)
		if err != nil {
			t.Fatal(err)
		}
		return testRelayFlags(t, raw, sender.publicKey, relay.PublicKey, flags)
	}

	const flagsBlock = protocol.RelayFlagForwarded | protocol.RelayFlagLite

	relay.cmdRelay(lite(liteIDUnknown, flagsBlock))
	relay.cmdRelay(lite(liteID, flagsBlock|protocol.RelayFlagFile))

	if count := len(backend.PeerlistRelayedGet()); count != 0 {
		t.Fatalf("%d peers in the relayed peer list after lite packets that are dropped, expected none", count)
	}

	relay.cmdRelay(lite(liteID, flagsBlock))

	relays := backend.PeerlistRelayedLookup(sender.publicKey)
	if len(relays) != 1 || relays[0].Relay() != relay || !relays[0].PublicKey.Equal(sender.publicKey) {
		t.Fatalf("the entry of the peer lists %d relays, expected the relay of the lite packet", len(relays))
	}
	peer := relays[0]

	// A lite packet that is dropped leaves the time of the last packet: the relay is removed.
	testRelayedAge(backend, peer, relayedRemove+time.Second)
	relay.cmdRelay(lite(liteID, flagsBlock|protocol.RelayFlagFile))
	if age := time.Since(peer.RelayLastPacketIn()); age < relayedRemove {
		t.Fatalf("lite packet that is dropped: the last packet is %s ago", age)
	}

	// A lite packet of the transfer sets it: the relay stays.
	relay.cmdRelay(lite(liteID, flagsBlock))
	testPacketNow(relay)
	backend.pingAll()

	if relays = backend.PeerlistRelayedLookup(sender.publicKey); len(relays) != 1 || relays[0] != peer {
		t.Fatalf("lite packet of the transfer: the entry lists %d relays, expected the relay as before", len(relays))
	}
	if peer.StatsPacketReceived != 0 {
		t.Errorf("packets received %d, expected 0: a lite packet is not counted", peer.StatsPacketReceived)
	}
}
