/*
File Name:  Message Send_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// TestAnnouncementUserAgentUnknown checks which Announcements to a peer in the peer list carry the User Agent.
// While the User Agent of the peer is unknown, every Announcement carries it, including the one that refreshes the blockchain info.
// The Response of the peer that carries its User Agent sets it in the peer list. From then on an Announcement carries the User Agent only if the caller asks for it.
func TestAnnouncementUserAgentUnknown(t *testing.T) {
	backend, network := testBackendLoopback(t)
	backend.userAgent = "test/1.0"

	peer, privateKey, socket := testPeerSocket(t, backend, network)
	connection := peer.connectionActive[0]
	requests := &protocol.Requests{FindPeer: testFindKeys(5, peer.PublicKey)}

	// check sends an Announcement and compares the User Agent of the one that arrives at the peer. It returns the sequence of the Announcement.
	check := func(name string, send func(), expected string) (sequence uint32) {
		t.Helper()
		send()

		packet := testReadPacket(t, name, backend, socket, privateKey, 2*time.Second)
		if packet == nil || packet.Command != protocol.CommandAnnouncement {
			t.Fatalf("%s: no Announcement received", name)
		}
		announce, err := protocol.DecodeAnnouncement(&protocol.MessageRaw{PacketRaw: *packet})
		if err != nil {
			t.Fatalf("%s: decoding the Announcement: %v", name, err)
		} else if announce.UserAgent != expected {
			t.Fatalf("%s: Announcement carries the User Agent %q, expected %q", name, announce.UserAgent, expected)
		}

		return packet.Sequence
	}

	requested := func() { peer.sendAnnouncement(false, requests, nil) }
	refresh := func() { peer.pingConnectionAnnouncement(connection) }

	check("User Agent unknown, Announcement with a request", requested, "test/1.0")
	sequence := check("User Agent unknown, blockchain info refresh", refresh, "test/1.0")

	// The peer answers the last Announcement. Its Response carries its User Agent.
	response, err := protocol.EncodeResponse(true, nil, 1<<protocol.FeatureIPv4Listen, 0, 0, "other/2.0")
	if err != nil || len(response) != 1 {
		t.Fatalf("encoding the Response: %d messages: %v", len(response), err)
	}
	raw, err := protocol.PacketEncrypt(testKeyPair(t, privateKey), backend.peerPublicKey, &protocol.PacketRaw{Protocol: protocol.ProtocolVersion, Command: protocol.CommandResponse, Sequence: sequence, Payload: response[0]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	testPacketWorker(backend, networkWire{network: network, sender: connection.Address, raw: raw, receiverKeyPair: backend.peerKeyPair, unicast: true})

	if peer.UserAgent != "other/2.0" {
		t.Fatalf("Response with User Agent: the peer has the User Agent %q", peer.UserAgent)
	}

	check("User Agent known, Announcement with a request", requested, "")
	check("User Agent known, blockchain info refresh", refresh, "")
	check("User Agent known, caller asks for it", func() { peer.sendAnnouncement(true, requests, nil) }, "test/1.0")
}

// TestChat checks the Chat message to a peer in the peer list: it arrives at the peer with the text as payload.
// If the peer has no active connection, Chat returns an error and no packet is sent.
func TestChat(t *testing.T) {
	backend, network := testBackendLoopback(t)
	peer, privateKey, socket := testPeerSocket(t, backend, network)

	if err := peer.Chat("Hello  World"); err != nil {
		t.Fatalf("peer with an active connection: %v", err)
	}
	if packet := testReadPacket(t, "peer with an active connection", backend, socket, privateKey, 2*time.Second); packet == nil || packet.Command != protocol.CommandChat || string(packet.Payload) != "Hello  World" {
		t.Fatalf("peer with an active connection: received %+v, expected a Chat message with the text", packet)
	}

	peer.invalidateActiveConnection(peer.connectionActive[0])

	if err := peer.Chat("Hello"); err == nil {
		t.Error("peer without an active connection: Chat returns no error")
	}
	if packet := testReadPacket(t, "peer without an active connection", backend, socket, privateKey, 200*time.Millisecond); packet != nil {
		t.Errorf("peer without an active connection: command %d sent", packet.Command)
	}
}
