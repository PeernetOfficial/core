/*
File Name:  Command Relay_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// testRelay returns the decoded Relay message as the peer with the public key relaySender sends it. It names the peer. The FORWARDED flag is not set.
// The embedded packet is the one of the original sender for the end receiver, embedded for the relay.
func testRelay(t *testing.T, sender *protocol.KeyPair, receiverEnd, relay, peer, relaySender ed25519.PublicKey, command uint8, sequence uint32, payload []byte) (msg *protocol.MessageRelay) {
	embedded, err := protocol.PacketEncryptRelay(sender, receiverEnd, relay, &protocol.PacketRaw{Protocol: protocol.ProtocolVersion, Command: command, Sequence: sequence, Payload: payload}, nil)
	if err != nil {
		t.Fatal(err)
	}

	return testRelayEmbedded(t, embedded, peer, relaySender)
}

// testRelayEmbedded returns the decoded Relay message with the embedded packet as the peer with the public key relaySender sends it. It names the peer. The FORWARDED flag is not set.
func testRelayEmbedded(t *testing.T, embedded []byte, peer, relaySender ed25519.PublicKey) (msg *protocol.MessageRelay) {
	return testRelayFlags(t, embedded, peer, relaySender, 0)
}

// testRelayFlags returns the decoded Relay message with the embedded packet and the flags as the peer with the public key relaySender sends it. It names the peer.
func testRelayFlags(t *testing.T, embedded []byte, peer, relaySender ed25519.PublicKey, flags uint8) (msg *protocol.MessageRelay) {
	payload, err := protocol.EncodeRelay(embedded, peer, flags)
	if err != nil {
		t.Fatal(err)
	}
	msg, err = protocol.DecodeRelay(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Command: protocol.CommandRelay, Payload: payload}, SenderPublicKey: relaySender})
	if err != nil {
		t.Fatal(err)
	}

	return msg
}

// testRelayOut records the Relay messages and the Responses a backend sends.
type testRelayOut struct {
	relays    []*protocol.MessageRelay // Relay messages sent
	receivers []ed25519.PublicKey      // Peers the Relay messages were sent to
	responses int                      // Count of Responses, sent directly or in a Relay message
}

// testWatchRelay records the Relay messages and the Responses the backend sends.
func testWatchRelay(t *testing.T, backend *Backend) (out *testRelayOut) {
	out = &testRelayOut{}
	backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		if packet.Command != protocol.CommandRelay {
			return
		}
		msg, err := protocol.DecodeRelay(&protocol.MessageRaw{PacketRaw: *packet})
		if err != nil {
			t.Fatal(err)
		}
		out.relays = append(out.relays, msg)
		out.receivers = append(out.receivers, receiverPublicKey)
	}
	backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, records []protocol.ResponseRecord) {
		out.responses++
	}

	return out
}

// testForwarded returns the Relay message with the FORWARDED flag set, as a relay forwards it.
func testForwarded(msg *protocol.MessageRelay) *protocol.MessageRelay {
	msg.Forwarded = true
	return msg
}

func (out *testRelayOut) reset() {
	out.relays, out.receivers, out.responses = nil, nil, 0
}

// testPeerSocket adds a peer with a new key to the peer list of the backend. It is connected via a socket on the loopback address.
func testPeerSocket(t *testing.T, backend *Backend, network *Network) (peer *PeerInfo, privateKey ed25519.PrivateKey, socket *net.UDPConn) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	socket, address := testSocket(t)
	peer, _ = backend.PeerlistAdd(publicKey, &Connection{backend: backend, Network: network, Address: address, PortInternal: uint16(address.Port)})

	return peer, privateKey, socket
}

// TestRelayForward checks that the relay forwards a Relay message without the FORWARDED flag to the peer named in it if that peer is in the peer list.
// The forwarded message has the FORWARDED flag set, names the original sender and carries the other flags and the embedded packet unchanged. The relay cannot read the embedded packet: one that is not an Announcement or a Response is forwarded.
// A message with the FILE flag is forwarded only if file relay is enabled.
func TestRelayForward(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	sender, senderPrivateKey, _ := testPeerSocket(t, backend, network)
	target, targetPrivateKey, socketTarget := testPeerSocket(t, backend, network)
	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	senderKeyPair := testKeyPair(t, senderPrivateKey)
	announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, 1<<protocol.FeatureIPv4Listen, 0, 0, "test")[0]

	random := make([]byte, protocol.PacketLengthMinRelay)
	rand.Read(random)

	tests := []struct {
		name      string
		msg       *protocol.MessageRelay
		forwarded bool
		relayFile bool // whether file relay is enabled at the relay
	}{
		{"LITE flag", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagLite), true, false},
		{"FILE flag", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagFile), false, false},
		{"LITE and FILE flag", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagLite|protocol.RelayFlagFile), false, false},
		{"bits 3 to 7 of the flags", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, 0xF8), true, false},
		{"no flag, file relay enabled", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, 0), true, true},
		{"LITE flag, file relay enabled", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagLite), true, true},
		{"FILE flag, file relay enabled", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagFile), true, true},
		{"LITE and FILE flag, file relay enabled", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagLite|protocol.RelayFlagFile), true, true},
		{"FILE flag and FORWARDED flag, file relay enabled", testRelayFlags(t, random, target.PublicKey, sender.PublicKey, protocol.RelayFlagFile|protocol.RelayFlagForwarded), false, true},
		{"FILE flag, named peer is not in the peer list, file relay enabled", testRelayFlags(t, random, otherPublicKey, sender.PublicKey, protocol.RelayFlagFile), false, true},
		{"embedded Announcement", testRelay(t, senderKeyPair, target.PublicKey, backend.peerPublicKey, target.PublicKey, sender.PublicKey, protocol.CommandAnnouncement, 1, announcement), true, false},
		{"embedded Ping", testRelay(t, senderKeyPair, target.PublicKey, backend.peerPublicKey, target.PublicKey, sender.PublicKey, protocol.CommandPing, 1, nil), true, false},
		{"random embedded packet", testRelayEmbedded(t, random, target.PublicKey, sender.PublicKey), true, false},
		{"named peer is not in the peer list", testRelay(t, senderKeyPair, otherPublicKey, backend.peerPublicKey, otherPublicKey, sender.PublicKey, protocol.CommandAnnouncement, 1, announcement), false, false},
		{"named peer is the relay", testRelayEmbedded(t, random, backend.peerPublicKey, sender.PublicKey), false, false},
		{"named peer is the sender", testRelayEmbedded(t, random, sender.PublicKey, sender.PublicKey), false, false},
		{"FORWARDED flag set", testForwarded(testRelay(t, senderKeyPair, target.PublicKey, backend.peerPublicKey, target.PublicKey, sender.PublicKey, protocol.CommandAnnouncement, 1, announcement)), false, false},
		{"FORWARDED flag set, random embedded packet", testForwarded(testRelayEmbedded(t, random, target.PublicKey, sender.PublicKey)), false, false},
	}

	for _, test := range tests {
		backend.Config.RelayFile = test.relayFile

		out.reset()
		sender.cmdRelay(test.msg)

		if out.responses != 0 {
			t.Errorf("%s: %d Responses sent by the relay, expected none", test.name, out.responses)
		}
		if !test.forwarded {
			if len(out.relays) != 0 {
				t.Errorf("%s: %d Relay messages forwarded, expected none", test.name, len(out.relays))
			}
			continue
		}

		if len(out.relays) != 1 {
			t.Errorf("%s: %d Relay messages forwarded, expected 1", test.name, len(out.relays))
			continue
		} else if !out.receivers[0].Equal(target.PublicKey) || !out.relays[0].Forwarded || !out.relays[0].Peer.Equal(sender.PublicKey) || !bytes.Equal(out.relays[0].EmbeddedPacketRaw, test.msg.EmbeddedPacketRaw) {
			t.Errorf("%s: forwarded Relay message mismatch", test.name)
		} else if out.relays[0].Flags != test.msg.Flags|protocol.RelayFlagForwarded {
			t.Errorf("%s: flags of the forwarded Relay message are %#x, expected %#x", test.name, out.relays[0].Flags, test.msg.Flags|protocol.RelayFlagForwarded)
		}

		// The forwarded message arrives at the named peer as a packet of the relay.
		packet := testReadPacket(t, test.name, backend, socketTarget, targetPrivateKey, 2*time.Second)
		if packet == nil || packet.Command != protocol.CommandRelay {
			t.Errorf("%s: no Relay message received by the named peer", test.name)
		}
	}
}

// TestFeatureRelayFile checks that the peer sets RELAY_FILE in its feature bit array if file relay is enabled.
func TestFeatureRelayFile(t *testing.T) {
	backend, _ := testBackendLoopback(t)

	if features := backend.FeatureSupport(); features&(1<<protocol.FeatureRelayFile) != 0 {
		t.Errorf("features %#x with file relay disabled, expected RELAY_FILE not set", features)
	}

	backend.Config.RelayFile = true

	if features := backend.FeatureSupport(); features&(1<<protocol.FeatureRelayFile) == 0 || protocol.FeatureRelayFile != 2 {
		t.Errorf("features %#x with file relay enabled, expected RELAY_FILE set as bit 2", features)
	}
}

// TestRelayReceiveAnnouncement checks that the end receiver answers an Announcement embedded in a Relay message with a Response to the original sender, sent in a Relay message to the relay.
// The original sender decrypts the embedded Response with the Peer ID of the relay.
func TestRelayReceiveAnnouncement(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	relay, relayPrivateKey, socketRelay := testPeerSocket(t, backend, network)
	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	senderKeyPair := testKeyPair(t, senderPrivateKey)

	// The original sender as the request is processed for it.
	var requester *PeerInfo
	backend.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {
		requester = peer
	}

	// The Relay message as the relay forwards it.
	announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, 1<<protocol.FeatureIPv4Listen, 7, 5, "test")[0]
	msg := testRelay(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, senderPublicKey, relay.PublicKey, protocol.CommandAnnouncement, 777, announcement)

	relay.cmdRelay(testForwarded(msg))

	// The original sender is a peer that is reached via the relay, with the blockchain height and version of its Announcement.
	if requester == nil || !requester.PublicKey.Equal(senderPublicKey) || requester.relayPeer != relay {
		t.Fatal("the request is not processed for the original sender as it is reached via the relay")
	} else if requester.BlockchainHeight != 7 || requester.BlockchainVersion != 5 {
		t.Errorf("blockchain of the original sender: height %d, version %d, expected 7 and 5", requester.BlockchainHeight, requester.BlockchainVersion)
	}

	if out.responses != 1 || len(out.relays) != 1 {
		t.Fatalf("%d Responses and %d Relay messages sent, expected 1 and 1", out.responses, len(out.relays))
	} else if !out.receivers[0].Equal(relay.PublicKey) || !out.relays[0].Peer.Equal(senderPublicKey) || out.relays[0].Forwarded {
		t.Fatal("the Relay message is not sent to the relay, does not name the original sender or has the FORWARDED flag set")
	}

	// The Relay message arrives at the relay, which forwards the embedded packet to the original sender.
	packet := testReadPacket(t, "relay", backend, socketRelay, relayPrivateKey, 2*time.Second)
	if packet == nil || packet.Command != protocol.CommandRelay {
		t.Fatal("no Relay message received by the relay")
	}
	answer, err := protocol.DecodeRelay(&protocol.MessageRaw{PacketRaw: *packet})
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := protocol.PacketDecryptRelay(answer.EmbeddedPacketRaw, senderKeyPair, backend.peerPublicKey, relay.PublicKey, nil)
	if err != nil {
		t.Fatalf("embedded packet of the answer: %v", err)
	} else if decoded.Command != protocol.CommandResponse || decoded.Sequence != 777 {
		t.Fatalf("embedded packet of the answer has command %d sequence %d, expected a Response with sequence 777", decoded.Command, decoded.Sequence)
	}

	response, err := protocol.DecodeResponse(&protocol.MessageRaw{PacketRaw: *decoded})
	if err != nil {
		t.Fatal(err)
	} else if len(response.Records) != 1 || response.Records[0].Type != protocol.ResponseASelf {
		t.Fatalf("response records %+v, expected A_RESPONSE_SELF", response.Records)
	}

	// The original sender is not added to the peer list.
	if backend.PeerlistLookup(senderPublicKey) != nil {
		t.Error("the original sender is in the peer list")
	}
}

// TestRelayReceiveInvalid checks that the end receiver drops a Relay message whose embedded packet is not an Announcement or a Response,
// or is not a valid packet from the named peer to this peer, or that has the LITE or the FILE flag. A Relay message with the FORWARDED flag is not forwarded.
// The same messages without the FORWARDED flag are not answered: this peer is then the relay, and forwards the message only if the named peer is in the peer list.
func TestRelayReceiveInvalid(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	relay, _, _ := testPeerSocket(t, backend, network)
	known, knownPrivateKey, _ := testPeerSocket(t, backend, network)
	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, 1<<protocol.FeatureIPv4Listen, 0, 0, "test")[0]
	self := backend.peerPublicKey

	// withoutSender returns a packet without the sender's public key.
	withoutSender := func(raw []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return append(append([]byte{}, raw[:12]...), raw[12+ed25519.PublicKeySize:]...)
	}

	tests := []struct {
		name      string
		responses int // Responses to the message with the FORWARDED flag
		forwarded int // Relay messages forwarded for the message without the FORWARDED flag
		msg       func(sender *protocol.KeyPair) *protocol.MessageRelay // the Relay message as the relay delivers it, without the FORWARDED flag
	}{
		{"embedded Announcement", 1, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
		{"embedded Announcement, bits 3 to 7 of the flags", 1, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			msg := testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
			return testRelayFlags(t, msg.EmbeddedPacketRaw, sender.PublicKey, relay.PublicKey, 0xF8)
		}},
		{"embedded Announcement, LITE flag", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			msg := testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
			return testRelayFlags(t, msg.EmbeddedPacketRaw, sender.PublicKey, relay.PublicKey, protocol.RelayFlagLite)
		}},
		{"embedded Announcement, FILE flag", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			msg := testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
			return testRelayFlags(t, msg.EmbeddedPacketRaw, sender.PublicKey, relay.PublicKey, protocol.RelayFlagFile)
		}},
		{"embedded Ping", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandPing, 1, nil)
		}},
		{"embedded Chat with the payload of an Announcement", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandChat, 1, announcement)
		}},
		{"embedded Relay message", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			inner := testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
			return testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandRelay, 1, inner.Payload)
		}},
		{"embedded Response without a request", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandResponse, 1, announcement)
		}},
		{"embedded Announcement built for another relay", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, otherPublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
		{"embedded Announcement built for another end receiver", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, otherPublicKey, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
		{"embedded Announcement of another peer than the named one", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, sender, self, relay.PublicKey, otherPublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
		{"embedded Announcement with a changed byte", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			msg := testRelay(t, sender, self, relay.PublicKey, sender.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
			msg.EmbeddedPacketRaw[len(msg.EmbeddedPacketRaw)-1] ^= 1
			return msg
		}},
		{"Announcement embedded for a Traverse message", 0, 0, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			embedded := withoutSender(protocol.PacketEncryptEmbedded(sender, self, relay.PublicKey, &protocol.PacketRaw{Protocol: protocol.ProtocolVersion, Command: protocol.CommandAnnouncement, Payload: announcement}))
			return testRelayEmbedded(t, embedded, sender.PublicKey, relay.PublicKey)
		}},
		{"embedded Announcement of a peer in the peer list for another end receiver", 0, 1, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, testKeyPair(t, knownPrivateKey), otherPublicKey, relay.PublicKey, known.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
		{"embedded Announcement of a peer in the peer list", 1, 1, func(sender *protocol.KeyPair) *protocol.MessageRelay {
			return testRelay(t, testKeyPair(t, knownPrivateKey), self, relay.PublicKey, known.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, 1, announcement)
		}},
	}

	for _, test := range tests {
		// Each case has its own original sender.
		_, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)

		msg := test.msg(testKeyPair(t, senderPrivateKey))

		// With the FORWARDED flag this peer is the end receiver. A Response is sent in a Relay message to the relay.
		out.reset()
		relay.cmdRelay(testForwarded(msg))

		if out.responses != test.responses || len(out.relays) != test.responses {
			t.Errorf("%s: %d Responses and %d Relay messages sent, expected %d and %d", test.name, out.responses, len(out.relays), test.responses, test.responses)
		} else if test.responses == 1 && (!out.receivers[0].Equal(relay.PublicKey) || out.relays[0].Forwarded) {
			t.Errorf("%s: the Response is not sent in a Relay message to the relay", test.name)
		}

		// Without the FORWARDED flag this peer is the relay. The message is forwarded to the named peer if it is in the peer list.
		msg.Forwarded = false
		out.reset()
		relay.cmdRelay(msg)

		if out.responses != 0 || len(out.relays) != test.forwarded {
			t.Errorf("%s, without FORWARDED flag: %d Responses and %d Relay messages sent, expected 0 and %d", test.name, out.responses, len(out.relays), test.forwarded)
		} else if test.forwarded == 1 && (!out.receivers[0].Equal(known.PublicKey) || !out.relays[0].Peer.Equal(relay.PublicKey) || !out.relays[0].Forwarded) {
			t.Errorf("%s, without FORWARDED flag: forwarded Relay message mismatch", test.name)
		}
	}
}

// TestRelayReceiveResponse checks that a Response embedded in a Relay message is processed as the response to the Announcement with its sequence, once.
// The peers it reports are not sent Traverse messages via the peer that is reached via the relay.
func TestRelayReceiveResponse(t *testing.T) {
	backend, network := testBackendLoopback(t)

	relay, _, _ := testPeerSocket(t, backend, network)
	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	senderKeyPair := testKeyPair(t, senderPrivateKey)

	key, _, _ := ed25519.GenerateKey(rand.Reader)
	reportedPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	reported := protocol.PeerRecord{PublicKey: reportedPublicKey, Features: 1 << protocol.FeatureIPv4Listen, IPv4: []protocol.PeerRecordAddress{{IP: net.ParseIP("203.0.113.7").To4(), Port: 1001, PortReportedInternal: 1001}}}

	payloads, err := protocol.EncodeResponse(true, []protocol.ResponseRecord{{Type: protocol.ResponseAPeer, Key: key, Closest: []protocol.PeerRecord{reported}, IsLast: true}}, 1<<protocol.FeatureIPv4Listen, 7, 5, "test")
	if err != nil || len(payloads) != 1 {
		t.Fatalf("encoding response: %d messages, %v", len(payloads), err)
	}

	// The information request of the Announcement that was sent to the peer.
	info := backend.nodesDHT.NewInformationRequest(dht.ActionFindNode, key, []*dht.Node{{ID: senderPublicKey}})
	var messageSequence uint32
	sequence := backend.networks.Sequences.NewSequence(senderPublicKey, &messageSequence, info).SequenceNumber

	result := func() *dht.NodeMessage {
		select {
		case message := <-info.ResultChan:
			return message
		default:
			return nil
		}
	}

	// A Response with another sequence is dropped.
	relay.cmdRelay(testForwarded(testRelay(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, senderPublicKey, relay.PublicKey, protocol.CommandResponse, sequence+1, payloads[0])))
	if result() != nil {
		t.Fatal("Response with an unknown sequence processed")
	}

	msg := testForwarded(testRelay(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, senderPublicKey, relay.PublicKey, protocol.CommandResponse, sequence, payloads[0]))
	relay.cmdRelay(msg)

	message := result()
	if message == nil {
		t.Fatal("Response not processed")
	} else if !bytes.Equal(message.SenderID, senderPublicKey) || len(message.Closest) != 1 || !bytes.Equal(message.Closest[0].ID, reportedPublicKey) {
		t.Fatalf("result %+v, expected the reported peer from the original sender", message)
	}
	if virtual := message.Closest[0].Info.(*PeerInfo); !virtual.isVirtual || virtual.traversePeer != nil || virtual.relayPeer != nil {
		t.Error("the reported peer is not a virtual peer that is contacted directly, without Traverse message")
	}

	// The sender of the result is the original sender as it is reached via the relay, with the blockchain height and version of its Response.
	if sender, ok := message.SenderInfo.(*PeerInfo); !ok || !sender.PublicKey.Equal(senderPublicKey) || !sender.isVirtual || sender.relayPeer != relay {
		t.Error("the sender of the result is not the original sender as it is reached via the relay")
	} else if sender.BlockchainHeight != 7 || sender.BlockchainVersion != 5 {
		t.Errorf("blockchain of the sender of the result: height %d, version %d, expected 7 and 5", sender.BlockchainHeight, sender.BlockchainVersion)
	}

	// The same Relay message a second time: the sequence is no longer valid.
	relay.cmdRelay(msg)
	if result() != nil {
		t.Fatal("Response processed a second time")
	}

	if backend.PeerlistLookup(senderPublicKey) != nil {
		t.Error("the original sender is in the peer list")
	}
}

// TestSendRelay checks the packets to a virtual peer that is reached via a relay: an Announcement, a Response, a Get Block and a Transfer message are sent in a Relay message to the relay, which names the end receiver.
// The Relay message with a Transfer message has the FILE flag. Other messages are not sent.
func TestSendRelay(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	relay, _, _ := testPeerSocket(t, backend, network)
	targetPublicKey, targetPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	targetKeyPair := testKeyPair(t, targetPrivateKey)
	backend.userAgent = "test/1.0"

	virtual := &PeerInfo{Backend: backend, PublicKey: targetPublicKey, isVirtual: true, relayPeer: relay}

	// embedded returns the packet embedded in the single Relay message that was sent, as the end receiver decrypts it.
	embedded := func(name string) *protocol.PacketRaw {
		if len(out.relays) != 1 {
			t.Fatalf("%s: %d Relay messages sent, expected 1", name, len(out.relays))
		} else if !out.receivers[0].Equal(relay.PublicKey) || !out.relays[0].Peer.Equal(targetPublicKey) || out.relays[0].Forwarded {
			t.Fatalf("%s: the Relay message is not sent to the relay, does not name the end receiver or has the FORWARDED flag set", name)
		}
		decoded, err := protocol.PacketDecryptRelay(out.relays[0].EmbeddedPacketRaw, targetKeyPair, backend.peerPublicKey, relay.PublicKey, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out.reset()
		return decoded
	}

	keyPeer, _, _ := ed25519.GenerateKey(rand.Reader)

	for _, test := range []struct {
		name     string
		requests *protocol.Requests
	}{
		{"Announcement with A_FIND_PEER", &protocol.Requests{FindPeer: testFindKeys(5, keyPeer)}},
		{"Announcement with A_FIND_SELF and A_FIND_PEER", &protocol.Requests{FindSelf: 5, FindPeer: testFindKeys(5, keyPeer)}},
	} {
		info := &dht.InformationRequest{}
		virtual.sendAnnouncement(true, test.requests, info)

		decoded := embedded(test.name)
		announce, err := protocol.DecodeAnnouncement(&protocol.MessageRaw{PacketRaw: *decoded})
		if err != nil || decoded.Command != protocol.CommandAnnouncement {
			t.Fatalf("%s: embedded packet has command %d: %v", test.name, decoded.Command, err)
		}
		if announce.FindSelf != test.requests.FindSelf || len(announce.FindPeer) != 1 || !bytes.Equal(announce.FindPeer[0].Key, keyPeer) {
			t.Errorf("%s: requests %+v", test.name, announce.Requests)
		}
		if announce.UserAgent != "test/1.0" || announce.Features != backend.FeatureSupport() {
			t.Errorf("%s: User Agent %q features %d", test.name, announce.UserAgent, announce.Features)
		}

		// The sequence of the embedded Announcement is the one registered for the request.
		if sequenceInfo, valid, _ := backend.networks.Sequences.ValidateSequence(targetPublicKey, decoded.Sequence, true, false); !valid || sequenceInfo.Data != info {
			t.Errorf("%s: sequence %d of the embedded Announcement is not the one of the request", test.name, decoded.Sequence)
		}
	}

	if err := virtual.sendResponse(12345, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if decoded := embedded("Response"); decoded.Command != protocol.CommandResponse || decoded.Sequence != 12345 {
		t.Errorf("Response: embedded packet has command %d sequence %d", decoded.Command, decoded.Sequence)
	}

	// A Get Block and a Transfer message, each with every control. The Relay message with a Transfer message has the FILE flag.
	var liteID protocol.LiteID
	rand.Read(liteID[:])

	for control := uint8(0); control <= 2; control++ {
		if err := virtual.sendGetBlock(control, keyPeer, liteID, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}, 100+uint32(control)); err != nil {
			t.Fatalf("Get Block with control %d: %v", control, err)
		} else if len(out.relays) != 1 || out.relays[0].Flags != 0 {
			t.Fatalf("Get Block with control %d: %d Relay messages sent, expected 1 without a flag", control, len(out.relays))
		}
		decoded := embedded("Get Block")
		if msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *decoded}); err != nil || decoded.Command != protocol.CommandGetBlock || decoded.Sequence != 100+uint32(control) || msg.Control != control || msg.LiteID != liteID {
			t.Errorf("Get Block with control %d: embedded packet has command %d sequence %d: %v", control, decoded.Command, decoded.Sequence, err)
		}

		if err := virtual.sendTransfer(control, protocol.TransferProtocolPDT, make([]byte, protocol.HashSize), liteID, 0, 0, 200+uint32(control)); err != nil {
			t.Fatalf("Transfer with control %d: %v", control, err)
		} else if len(out.relays) != 1 || out.relays[0].Flags != protocol.RelayFlagFile {
			t.Fatalf("Transfer with control %d: %d Relay messages sent, expected 1 with the FILE flag", control, len(out.relays))
		}
		decoded = embedded("Transfer")
		if msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: *decoded}); err != nil || decoded.Command != protocol.CommandTransfer || decoded.Sequence != 200+uint32(control) || msg.Control != control || msg.LiteID != liteID {
			t.Errorf("Transfer with control %d: embedded packet has command %d sequence %d: %v", control, decoded.Command, decoded.Sequence, err)
		}
	}

	// A Swarm message with every control. The Relay message has no flag.
	record := protocol.BlockchainRecordSign(backend.peerPrivateKey, keyPeer, 1, 2, 0, uint32(time.Now().Unix()))
	join, _ := protocol.EncodeSwarmJoin(&record)
	leave, _ := protocol.EncodeSwarmLeave(keyPeer, 5)
	request, _, _, _ := protocol.EncodeSwarmRequestStored(keyPeer, []protocol.BlockRange{{Offset: 0, Limit: 1}}, nil, protocol.SwarmPayloadMaxRelay)
	stored, _, _, _ := protocol.EncodeSwarmStored(keyPeer, &protocol.SwarmStored{Version: 1}, protocol.SwarmPayloadMaxRelay)
	notAvailable, _ := protocol.EncodeSwarmNotAvailable(keyPeer)

	for control, payload := range [][]byte{join, leave, request, stored, notAvailable} {
		if err := virtual.sendSwarm(payload, 300+uint32(control)); err != nil {
			t.Fatalf("Swarm message with control %d: %v", control, err)
		} else if len(out.relays) != 1 || out.relays[0].Flags != 0 {
			t.Fatalf("Swarm message with control %d: %d Relay messages sent, expected 1 without a flag", control, len(out.relays))
		}
		decoded := embedded("Swarm")
		if msg, err := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: *decoded}); err != nil || decoded.Command != 9 || decoded.Sequence != 300+uint32(control) || msg.Control != uint8(control) || !msg.BlockchainPublicKey.Equal(keyPeer) {
			t.Errorf("Swarm message with control %d: embedded packet has command %d sequence %d: %v", control, decoded.Command, decoded.Sequence, err)
		}
	}

	// Other messages are not sent via a relay.
	virtual.Ping()
	if err := virtual.Chat("hello"); err == nil {
		t.Error("Chat message sent via a relay")
	}
	if err := virtual.sendTraverse(&protocol.PacketRaw{Command: protocol.CommandAnnouncement}, targetPublicKey); err == nil {
		t.Error("Traverse message sent via a relay")
	}
	if len(out.relays) != 0 {
		t.Errorf("%d Relay messages sent for a Ping, a Chat and a Traverse message, expected none", len(out.relays))
	}
}

// testDeliver reads the next packet that arrives at the socket of the backend and lets the packet worker of the backend process it. It returns false if none arrives within the timeout.
func testDeliver(backend *Backend, network *Network, timeout time.Duration) (delivered bool) {
	buffer := make([]byte, maxPacketSize)
	network.socket.SetReadDeadline(time.Now().Add(timeout))
	length, sender, err := network.socket.ReadFromUDP(buffer)
	if err != nil {
		return false
	}

	testPacketWorker(backend, networkWire{network: network, sender: sender, raw: buffer[:length], receiverKeyPair: backend.peerKeyPair, unicast: true})
	return true
}

// TestRelayRoundTrip sends an Announcement from a peer to an end receiver via a relay, and the Response back, through the packet workers of three backends on the loopback address.
// The peer and the end receiver have no connection to each other; each has the relay in its peer list, and the relay has both.
func TestRelayRoundTrip(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLoopback(t)
	backendR, networkR := testBackendLoopback(t)
	backendB, networkB := testBackendLoopback(t)

	// connect adds the peer of the other backend to the peer list of the backend.
	connect := func(backend *Backend, network *Network, other *Backend, networkOther *Network) *PeerInfo {
		peer, _ := backend.PeerlistAdd(other.peerPublicKey, &Connection{backend: backend, Network: network, Address: networkOther.address, PortInternal: uint16(networkOther.address.Port)})
		return peer
	}
	relayAtA := connect(backendA, networkA, backendR, networkR)
	connect(backendB, networkB, backendR, networkR)
	connect(backendR, networkR, backendA, networkA)
	connect(backendR, networkR, backendB, networkB)

	requestsAtB := 0
	backendB.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {
		if peer.PublicKey.Equal(backendA.peerPublicKey) && RequestType == protocol.RequestAFindPeer {
			requestsAtB++
		}
	}

	// A sends A_FIND_PEER to B via the relay.
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	virtual := &PeerInfo{Backend: backendA, PublicKey: backendB.peerPublicKey, isVirtual: true, relayPeer: relayAtA}
	info := backendA.nodesDHT.NewInformationRequest(dht.ActionFindNode, key, []*dht.Node{{ID: backendB.peerPublicKey, Info: virtual}})
	virtual.sendAnnouncementFindPeer(info)

	for _, hop := range []struct {
		name    string
		backend *Backend
		network *Network
	}{
		{"Relay message of A at the relay", backendR, networkR},
		{"forwarded Relay message at B", backendB, networkB},
		{"Relay message of B at the relay", backendR, networkR},
		{"forwarded Relay message at A", backendA, networkA},
	} {
		if !testDeliver(hop.backend, hop.network, 2*time.Second) {
			t.Fatalf("%s: no packet received", hop.name)
		}
	}

	if requestsAtB != 1 {
		t.Errorf("%d A_FIND_PEER requests of A processed at B, expected 1", requestsAtB)
	}

	select {
	case message := <-info.ResultChan:
		if !bytes.Equal(message.SenderID, backendB.peerPublicKey) {
			t.Errorf("result from %x, expected from B", message.SenderID)
		}
	default:
		t.Error("no result of the information request at A")
	}
	if !info.IsTerminated {
		t.Error("the information request at A is not done")
	}

	// A and B are not in the peer list of each other.
	if backendA.PeerlistLookup(backendB.peerPublicKey) != nil || backendB.PeerlistLookup(backendA.peerPublicKey) != nil {
		t.Error("A and B are in the peer list of each other")
	}
}

// TestRelayForwardedOnce checks that a Relay message is forwarded once: three peers have each other in the peer list, and one sends a Relay message
// whose embedded packet the named peer cannot decrypt. The relay forwards it, the named peer drops it.
func TestRelayForwardedOnce(t *testing.T) {
	testRootPeers(t)

	names := []string{"A", "R", "B"}
	backends := make(map[string]*Backend)
	networks := make(map[string]*Network)
	relaysIn := make(map[string]int) // Relay messages received, by peer

	for _, name := range names {
		name := name
		backends[name], networks[name] = testBackendLoopback(t)
		backends[name].Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
			if _, ok := message.(*protocol.MessageRelay); ok {
				relaysIn[name]++
			}
		}
	}

	peers := make(map[string]*PeerInfo) // key: name of the backend followed by the name of the peer in its peer list
	for _, from := range names {
		for _, to := range names {
			if from != to {
				peers[from+to], _ = backends[from].PeerlistAdd(backends[to].peerPublicKey, &Connection{backend: backends[from], Network: networks[from], Address: networks[to].address, PortInternal: uint16(networks[to].address.Port)})
			}
		}
	}

	// A sends a Relay message to R that names B.
	embedded := make([]byte, protocol.PacketLengthMinRelay+50)
	rand.Read(embedded)
	payload, err := protocol.EncodeRelay(embedded, backends["B"].peerPublicKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := peers["AR"].send(&protocol.PacketRaw{Command: protocol.CommandRelay, Payload: payload}); err != nil {
		t.Fatal(err)
	}

	if !testDeliver(backends["R"], networks["R"], 2*time.Second) || !testDeliver(backends["B"], networks["B"], 2*time.Second) {
		t.Fatal("the Relay message did not arrive at the relay and the named peer")
	}

	// No further packet is sent.
	for _, name := range names {
		if testDeliver(backends[name], networks[name], 300*time.Millisecond) {
			t.Errorf("a further packet arrived at %s", name)
		}
	}

	if relaysIn["A"] != 0 || relaysIn["R"] != 1 || relaysIn["B"] != 1 {
		t.Errorf("Relay messages received: A %d, R %d, B %d, expected 0, 1, 1", relaysIn["A"], relaysIn["R"], relaysIn["B"])
	}
}

// TestSendRelayNoResponse checks the Announcement to a peer that was reported by another peer: if the reported peer does not respond within relayTimeout,
// the Announcement is sent in a Relay message via the reporting peer, once per Announcement and with the sequence of the Announcement that was sent directly.
// It is not sent in a Relay message if the reported peer is in the peer list by then, or if no peer reported it.
func TestSendRelayNoResponse(t *testing.T) {
	backend, network := testBackendLoopback(t)
	testRootPeers(t)

	previous := recentContacts
	recentContacts = make(map[[ed25519.PublicKeySize]byte]*recentContactInfo)
	t.Cleanup(func() { recentContacts = previous })

	// The Relay and Traverse messages are sent to the reporting peer. The Relay messages are sent by a timer.
	var mutex sync.Mutex
	relays := make(map[[ed25519.PublicKeySize]byte][]*protocol.MessageRelay) // by the peer named in the message
	traverseCount := 0
	backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		mutex.Lock()
		defer mutex.Unlock()

		switch packet.Command {
		case protocol.CommandTraverse:
			traverseCount++
		case protocol.CommandRelay:
			if msg, err := protocol.DecodeRelay(&protocol.MessageRaw{PacketRaw: *packet}); err == nil {
				relays[publicKey2Array(msg.Peer)] = append(relays[publicKey2Array(msg.Peer)], msg)
			}
		}
	}

	reporting, _, _ := testPeerSocket(t, backend, network)

	// newTarget returns a peer that listens on a socket on the loopback address and does not respond.
	newTarget := func() (publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, socket *net.UDPConn, addresses []*peerAddress) {
		publicKey, privateKey, _ = ed25519.GenerateKey(rand.Reader)
		socket, address := testSocket(t)
		return publicKey, privateKey, socket, []*peerAddress{{IP: address.IP, Port: uint16(address.Port), PortInternal: uint16(address.Port)}}
	}

	keyPeer, _, _ := ed25519.GenerateKey(rand.Reader)

	// 1. A virtual peer of a peer record that does not respond.
	silentPublicKey, silentPrivateKey, socketSilent, addresses := newTarget()
	silent := &PeerInfo{Backend: backend, PublicKey: silentPublicKey, isVirtual: true, targetAddresses: addresses, traversePeer: reporting}
	silent.sendAnnouncement(true, &protocol.Requests{FindPeer: testFindKeys(5, keyPeer)}, &dht.InformationRequest{})

	direct := testReadPacket(t, "no response", backend, socketSilent, silentPrivateKey, 2*time.Second)
	if direct == nil || direct.Command != protocol.CommandAnnouncement {
		t.Fatal("no response: no direct Announcement received")
	}

	// 2. A virtual peer of a peer record that is in the peer list before the timeout: a packet of it was received.
	respondingPublicKey, _, _, addresses := newTarget()
	responding := &PeerInfo{Backend: backend, PublicKey: respondingPublicKey, isVirtual: true, targetAddresses: addresses, traversePeer: reporting}
	responding.sendAnnouncement(true, &protocol.Requests{FindSelf: 5}, &dht.InformationRequest{})
	backend.PeerlistAdd(respondingPublicKey, &Connection{backend: backend, Network: network, Address: &net.UDPAddr{IP: addresses[0].IP, Port: int(addresses[0].Port)}})

	// 3. A virtual peer without reporting peer, as created for the sender of a received Traverse message.
	unreportedPublicKey, _, _, addresses := newTarget()
	unreported := &PeerInfo{Backend: backend, PublicKey: unreportedPublicKey, isVirtual: true, targetAddresses: addresses}
	unreported.sendAnnouncement(true, &protocol.Requests{FindSelf: 5}, &dht.InformationRequest{})

	// 4. A peer with 2 addresses reported in the response to the bootstrap announcement. The addresses are private ones, received via a local connection.
	bootstrapPublicKey, bootstrapPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	record := protocol.PeerRecord{PublicKey: bootstrapPublicKey, Features: 1 << protocol.FeatureIPv4Listen, IPv4: testRecordAddresses(1001, "10.0.0.7", "10.0.0.8")}
	reporting.cmdResponseBootstrapFindSelf(nil, []protocol.PeerRecord{record}, true)

	mutex.Lock()
	if len(relays) != 0 {
		t.Errorf("%d peers named in Relay messages before the timeout, expected none", len(relays))
	}
	mutex.Unlock()

	time.Sleep(relayTimeout + 500*time.Millisecond)

	mutex.Lock()
	defer mutex.Unlock()

	// embedded returns the Announcement embedded in the single Relay message that names the peer, as the peer decrypts it.
	embedded := func(name string, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) (decoded *protocol.PacketRaw, announce *protocol.MessageAnnouncement) {
		sent := relays[publicKey2Array(publicKey)]
		if len(sent) != 1 {
			t.Fatalf("%s: %d Relay messages sent, expected 1", name, len(sent))
		}
		decoded, err := protocol.PacketDecryptRelay(sent[0].EmbeddedPacketRaw, testKeyPair(t, privateKey), backend.peerPublicKey, reporting.PublicKey, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if announce, err = protocol.DecodeAnnouncement(&protocol.MessageRaw{PacketRaw: *decoded}); err != nil || decoded.Command != protocol.CommandAnnouncement {
			t.Fatalf("%s: embedded packet has command %d: %v", name, decoded.Command, err)
		}
		return decoded, announce
	}

	// 1. The Announcement that was sent directly.
	decoded, announce := embedded("no response", silentPublicKey, silentPrivateKey)
	directAnnounce, err := protocol.DecodeAnnouncement(&protocol.MessageRaw{PacketRaw: *direct})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Sequence != direct.Sequence {
		t.Errorf("no response: sequence %d in the Relay message, %d sent directly", decoded.Sequence, direct.Sequence)
	}
	if len(directAnnounce.FindPeer) != 1 || len(announce.FindPeer) != 1 || !bytes.Equal(announce.FindPeer[0].Key, keyPeer) {
		t.Errorf("no response: requests sent directly %+v, in the Relay message %+v", directAnnounce.Requests, announce.Requests)
	}
	if announce.UserAgent != directAnnounce.UserAgent || announce.Features != directAnnounce.Features || announce.PortInternal != directAnnounce.PortInternal || announce.PortExternal != directAnnounce.PortExternal || announce.PortInternal == 0 {
		t.Errorf("no response: header in the Relay message differs from the one sent directly: internal port %d and %d", announce.PortInternal, directAnnounce.PortInternal)
	}

	// 2. and 3.
	if count := len(relays[publicKey2Array(respondingPublicKey)]); count != 0 {
		t.Errorf("peer in the peer list: %d Relay messages sent, expected none", count)
	}
	if count := len(relays[publicKey2Array(unreportedPublicKey)]); count != 0 {
		t.Errorf("no reporting peer: %d Relay messages sent, expected none", count)
	}

	// 4. One Relay message for the peer, with the sequence of the announcement to a reported peer. It carries no request.
	decoded, announce = embedded("bootstrap", bootstrapPublicKey, bootstrapPrivateKey)
	if !announce.Requests.IsEmpty() {
		t.Errorf("bootstrap: the Announcement in the Relay message carries requests: %+v", announce.Requests)
	}
	sequenceInfo, valid, _ := backend.networks.Sequences.ValidateSequence(bootstrapPublicKey, decoded.Sequence, true, false)
	if !valid {
		t.Errorf("bootstrap: sequence %d of the Announcement in the Relay message is not registered", decoded.Sequence)
	} else if _, ok := sequenceInfo.Data.(*bootstrapContact); !ok {
		t.Error("bootstrap: the sequence is not the one of an announcement to a reported peer")
	}

	// A Traverse message accompanied the first Announcement of 1, 2 and 4, where the direct packet could be sent.
	if traverseCount < 2 {
		t.Errorf("%d Traverse messages sent, expected at least 2", traverseCount)
	}
}

// TestRelayLiteSend checks the lite packets of a transfer with a peer that is reached via a relay: each is sent in a Relay message to the relay, which names the peer.
// The message has the LITE flag, and the FILE flag if it is a file transfer. The peer decrypts the lite packet with the Peer ID of the relay; it is not valid as a lite packet sent directly.
func TestRelayLiteSend(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	relay, _, _ := testPeerSocket(t, backend, network)
	targetPublicKey, targetPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	targetKeyPair := testKeyPair(t, targetPrivateKey)

	virtual := &PeerInfo{Backend: backend, PublicKey: targetPublicKey, isVirtual: true, relayPeer: relay}
	if size := virtual.transferMaxPacketSize(); size != 1095 {
		t.Errorf("max data of a lite packet to a peer that is reached via a relay is %d, expected 1095", size)
	}
	if size := relay.transferMaxPacketSize(); size != 1196 {
		t.Errorf("max data of a lite packet to a peer that is connected directly is %d, expected 1196", size)
	}

	_, liteID := testTransfer(t, virtual)

	for _, test := range []struct {
		name   string
		isFile bool
		flags  uint8
		data   []byte
	}{
		{"block transfer", false, protocol.RelayFlagLite, []byte("data of a block transfer")},
		{"file transfer", true, protocol.RelayFlagLite | protocol.RelayFlagFile, []byte("data of a file transfer")},
		{"max data", false, protocol.RelayFlagLite, make([]byte, protocol.TransferMaxEmbedSizeLiteRelay)},
	} {
		out.reset()
		if err := virtual.sendLiteData(test.data, liteID, test.isFile); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}

		if len(out.relays) != 1 {
			t.Fatalf("%s: %d Relay messages sent, expected 1", test.name, len(out.relays))
		} else if !out.receivers[0].Equal(relay.PublicKey) || !out.relays[0].Peer.Equal(targetPublicKey) || out.relays[0].Flags != test.flags {
			t.Fatalf("%s: the Relay message is not sent to the relay, does not name the peer or has the flags %#x, expected %#x", test.name, out.relays[0].Flags, test.flags)
		}

		embedded := out.relays[0].EmbeddedPacketRaw
		if id, data, err := protocol.PacketLiteDecryptRelay(embedded, targetKeyPair, backend.peerPublicKey, relay.PublicKey, nil); err != nil || id != liteID || !bytes.Equal(data, test.data) {
			t.Errorf("%s: lite packet decoded as Lite ID %s with %d bytes of data: %v", test.name, id, len(data), err)
		}
		if _, _, err := protocol.PacketLiteDecrypt(embedded, targetKeyPair, backend.peerPublicKey, nil); err == nil {
			t.Errorf("%s: the lite packet is valid as one sent directly", test.name)
		}
	}
}

// TestRelayLiteReceive checks that the end receiver hands the data of a lite packet embedded in a Relay message with the LITE flag to the transfer,
// if the Lite ID is in use for a transfer with the peer named in the message and the lite packet is one of that peer via the relay that sent the message.
// The FILE flag has to be set for a file transfer and not set for a block transfer. Nothing is sent in return.
func TestRelayLiteReceive(t *testing.T) {
	backend, network := testBackendLoopback(t)
	out := testWatchRelay(t, backend)

	relay, _, _ := testPeerSocket(t, backend, network)
	self := backend.peerPublicKey

	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	sender := testKeyPair(t, senderPrivateKey)
	otherPublicKey, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	other := testKeyPair(t, otherPrivateKey)

	// A block transfer and a file transfer with the sender, which is reached via the relay.
	virtual := &PeerInfo{Backend: backend, PublicKey: senderPublicKey, isVirtual: true, relayPeer: relay}
	transferBlock, liteIDBlock := testTransfer(t, virtual)
	transferFile, liteIDFile := testTransfer(t, virtual)
	transferFile.isFile = true

	// This peer requested the two transfers: it has a receiver for the data of each. The acknowledgment packets of the receivers are not sent.
	transferBlock.receiver = pdt.NewReceiver(func(raw []byte) {})
	transferFile.receiver = pdt.NewReceiver(func(raw []byte) {})
	receivedBlock, receivedFile := uint64(0), uint64(0)

	var liteIDUnknown protocol.LiteID
	rand.Read(liteIDUnknown[:])

	data := pdt.EncodeData(false, 0, 0, []byte("data of the transfer protocol"))

	// lite returns a lite packet of the key pair for this peer with the Lite ID, embedded for the relay with the public key.
	lite := func(keyPair *protocol.KeyPair, relayPublicKey ed25519.PublicKey, liteID protocol.LiteID) []byte {
		raw, err := protocol.PacketLiteEncryptRelay(keyPair, self, relayPublicKey, liteID, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	direct, err := protocol.PacketLiteEncrypt(sender, self, liteIDBlock, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flagsBlock, flagsFile = protocol.RelayFlagForwarded | protocol.RelayFlagLite, protocol.RelayFlagForwarded | protocol.RelayFlagLite | protocol.RelayFlagFile

	// received returns whether the transfer received the data since the last call: the count of data packets that its receiver received is 1 above the count before.
	received := func(transfer *VirtualPacketConn, count *uint64) bool {
		stats, _ := transfer.ReceiverStats()
		before := *count
		*count = stats.PacketsReceived
		return stats.PacketsReceived == before+1
	}

	for _, test := range []struct {
		name     string
		embedded []byte
		named    ed25519.PublicKey
		flags    uint8
		block    bool // whether the block transfer receives the data
		file     bool // whether the file transfer receives the data
	}{
		{"block transfer", lite(sender, relay.PublicKey, liteIDBlock), senderPublicKey, flagsBlock, true, false},
		{"file transfer", lite(sender, relay.PublicKey, liteIDFile), senderPublicKey, flagsFile, false, true},
		{"block transfer, bits 3 to 7 of the flags", lite(sender, relay.PublicKey, liteIDBlock), senderPublicKey, flagsBlock | 0xF8, true, false},
		{"block transfer with the FILE flag", lite(sender, relay.PublicKey, liteIDBlock), senderPublicKey, flagsFile, false, false},
		{"file transfer without the FILE flag", lite(sender, relay.PublicKey, liteIDFile), senderPublicKey, flagsBlock, false, false},
		{"without the LITE flag", lite(sender, relay.PublicKey, liteIDBlock), senderPublicKey, protocol.RelayFlagForwarded, false, false},
		{"file transfer without the LITE flag", lite(sender, relay.PublicKey, liteIDFile), senderPublicKey, protocol.RelayFlagForwarded | protocol.RelayFlagFile, false, false},
		{"without the FORWARDED flag", lite(sender, relay.PublicKey, liteIDBlock), senderPublicKey, protocol.RelayFlagLite, false, false},
		{"lite packet built for another relay", lite(sender, otherPublicKey, liteIDBlock), senderPublicKey, flagsBlock, false, false},
		{"lite packet as sent directly", direct, senderPublicKey, flagsBlock, false, false},
		{"another peer is named", lite(sender, relay.PublicKey, liteIDBlock), otherPublicKey, flagsBlock, false, false},
		{"lite packet of another peer that is named", lite(other, relay.PublicKey, liteIDBlock), otherPublicKey, flagsBlock, false, false},
		{"lite packet of another peer, the peer of the transfer is named", lite(other, relay.PublicKey, liteIDBlock), senderPublicKey, flagsBlock, false, false},
		{"Lite ID not in use", lite(sender, relay.PublicKey, liteIDUnknown), senderPublicKey, flagsBlock, false, false},
	} {
		out.reset()
		relay.cmdRelay(testRelayFlags(t, test.embedded, test.named, relay.PublicKey, test.flags))

		if block, file := received(transferBlock, &receivedBlock), received(transferFile, &receivedFile); block != test.block || file != test.file {
			t.Errorf("%s: data received by the block transfer %t, by the file transfer %t, expected %t and %t", test.name, block, file, test.block, test.file)
		}
		if len(out.relays) != 0 || out.responses != 0 {
			t.Errorf("%s: %d Relay messages and %d Responses sent, expected none", test.name, len(out.relays), out.responses)
		}
	}
}
