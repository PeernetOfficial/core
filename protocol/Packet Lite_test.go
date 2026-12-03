/*
File Name:  Packet Lite_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	mathrand "math/rand"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// testLiteID returns a random Lite ID.
func testLiteID() (id LiteID) {
	rand.Read(id[:])
	return id
}

// TestPacketLiteVector checks the bytes of a lite packet against a test vector that was created independently from the whitepaper.
// The keys and the nonce are the ones of TestPacketVector.
func TestPacketLiteVector(t *testing.T) {
	sender := newKeyPair(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)))
	receiver := newKeyPair(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)))

	nonce := fromHex(t, "000102030405060708090a0b")
	id := LiteID{1, 2, 3, 4, 5, 6, 7, 8}

	for _, test := range []struct {
		data   string
		vector string
	}{
		{"Peernet", "000102030405060708090a0b1cb04f9f6e9168a4bef8b0490f84d65cadc4c5f7e0eda07d37d3f915edad64"},
		{"", "000102030405060708090a0b1cb04f9f6e9168a45d19e2b8d56f3a557a1c8a7082539e70"},
	} {
		vector := fromHex(t, test.vector)

		raw, err := packetLiteEncrypt(sender, receiver.PublicKey, nil, nonce, id, []byte(test.data), nil)
		if err != nil {
			t.Fatal(err)
		} else if !bytes.Equal(raw, vector) {
			t.Errorf("lite packet with data %q is\n%x, expected\n%x", test.data, raw, vector)
		}

		idDecoded, data, err := PacketLiteDecrypt(vector, receiver, sender.PublicKey, nil)
		if err != nil {
			t.Fatalf("lite packet with data %q: %v", test.data, err)
		} else if idDecoded != id || string(data) != test.data {
			t.Errorf("lite packet with data %q decoded as Lite ID %s, data %q", test.data, idDecoded, data)
		}

		if idRead, err := PacketLiteID(vector, receiver.PublicKey); err != nil || idRead != id {
			t.Errorf("Lite ID read as %s: %v", idRead, err)
		}
	}
}

// TestPacketLiteRoundTrip encrypts lite packets with data of every size up to the max size and verifies that the receiver decodes the same Lite ID and data.
// A lite packet is the data with 36 bytes added. Two packets with the same data share neither the nonce nor the encrypted Lite ID.
func TestPacketLiteRoundTrip(t *testing.T) {
	sender := generateKeyPair(t)
	receiver := generateKeyPair(t)
	keysSender, keysReceiver := &PacketKeys{}, &PacketKeys{}

	if PacketLiteLengthMin != 36 || TransferMaxEmbedSizeLite != 1196 {
		t.Fatalf("minimum size of a lite packet is %d, max data %d, expected 36 and 1196", PacketLiteLengthMin, TransferMaxEmbedSizeLite)
	}

	for size := 0; size <= TransferMaxEmbedSizeLite; size++ {
		id := testLiteID()
		data := make([]byte, size)
		rand.Read(data)

		// without and with the cache of the packet keys
		keysS, keysR := keysSender, keysReceiver
		if size%2 == 0 {
			keysS, keysR = nil, nil
		}

		raw, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, data, keysS)
		if err != nil {
			t.Fatal(err)
		} else if len(raw) != size+36 {
			t.Fatalf("lite packet with %d bytes of data has %d bytes", size, len(raw))
		}

		idDecoded, decoded, err := PacketLiteDecrypt(raw, receiver, sender.PublicKey, keysR)
		if err != nil {
			t.Fatalf("data of %d bytes: %v", size, err)
		} else if idDecoded != id || !bytes.Equal(decoded, data) {
			t.Fatalf("data of %d bytes: decoded Lite ID %s, expected %s, data equal %t", size, idDecoded, id, bytes.Equal(decoded, data))
		}

		second, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, data, keysS)
		if err != nil {
			t.Fatal(err)
		} else if bytes.Equal(raw[:12], second[:12]) || bytes.Equal(raw[12:20], second[12:20]) {
			t.Fatalf("two lite packets share the nonce or the encrypted Lite ID:\n%x\n%x", raw[:20], second[:20])
		}
	}
}

// TestPacketLiteInvalid verifies that a lite packet is rejected with any single bit flipped, at another receiver, as a packet of another sender,
// in the other direction between the two peers, with any size below the minimum, and as a command packet. A command packet is rejected as a lite packet.
func TestPacketLiteInvalid(t *testing.T) {
	sender := generateKeyPair(t)
	receiver := generateKeyPair(t)
	other := generateKeyPair(t)

	id := testLiteID()
	raw, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, []byte("data of the transfer protocol"), nil)
	if err != nil {
		t.Fatal(err)
	}

	const errorTag = "invalid authentication tag"

	// Every bit of the packet: the nonce, the Lite ID, the data and the authentication tag.
	for bit := 0; bit < len(raw)*8; bit++ {
		if _, _, err := PacketLiteDecrypt(flipBit(raw, bit), receiver, sender.PublicKey, nil); err == nil || err.Error() != errorTag {
			t.Fatalf("lite packet with flipped bit %d: %v, expected %s", bit, err, errorTag)
		}
	}

	if _, _, err := PacketLiteDecrypt(raw, other, sender.PublicKey, nil); err == nil || err.Error() != errorTag {
		t.Errorf("lite packet at another receiver: %v, expected %s", err, errorTag)
	}
	if _, _, err := PacketLiteDecrypt(raw, receiver, other.PublicKey, nil); err == nil || err.Error() != errorTag {
		t.Errorf("lite packet as packet of another sender: %v, expected %s", err, errorTag)
	}
	if _, _, err := PacketLiteDecrypt(raw, sender, receiver.PublicKey, nil); err == nil || err.Error() != errorTag {
		t.Errorf("lite packet in the other direction: %v, expected %s", err, errorTag)
	}

	// The same data under another Lite ID, with the Lite ID of the packet written into it: the Lite ID is authenticated.
	otherID, err := PacketLiteEncrypt(sender, receiver.PublicKey, testLiteID(), []byte("data of the transfer protocol"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = packetSenderXOR(otherID[12:20], id[:], otherID[:12], receiver.PublicKey); err != nil {
		t.Fatal(err)
	}
	if idRead, _, err := PacketLiteDecrypt(otherID, receiver, sender.PublicKey, nil); idRead != id || err == nil || err.Error() != errorTag {
		t.Errorf("lite packet with the Lite ID replaced: Lite ID %s, expected %s: %v, expected %s", idRead, id, err, errorTag)
	}

	// every size below the minimum
	empty, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, nil, nil)
	if err != nil {
		t.Fatal(err)
	} else if len(empty) != PacketLiteLengthMin {
		t.Fatalf("lite packet without data has %d bytes", len(empty))
	}

	router := NewLiteRouter()
	if _, registered := router.RegisterLiteID(id, sender.PublicKey, nil, nil, time.Minute, nil); !registered {
		t.Fatal("Lite ID not registered")
	}

	for n := 0; n < PacketLiteLengthMin; n++ {
		if _, _, err := PacketLiteDecrypt(empty[:n], receiver, sender.PublicKey, nil); err == nil {
			t.Fatalf("lite packet of %d bytes accepted", n)
		}
		if _, err := PacketLiteID(empty[:n], receiver.PublicKey); err == nil {
			t.Fatalf("Lite ID of a packet of %d bytes returned", n)
		}
		if router.IsPacketLite(empty[:n], receiver.PublicKey) {
			t.Fatalf("packet of %d bytes is a lite packet", n)
		}
		if _, err := router.PacketLiteDecode(empty[:n], receiver); err == nil {
			t.Fatalf("lite packet of %d bytes decoded", n)
		}
	}

	// A lite packet of the size of a command packet is rejected as command packet, and a command packet as lite packet.
	long, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, make([]byte, PacketLengthMin), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PacketDecrypt(long, receiver, nil); err == nil {
		t.Errorf("lite packet accepted as command packet")
	}

	command, err := PacketEncrypt(sender, receiver.PublicKey, &PacketRaw{Command: CommandPing, Sequence: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PacketLiteDecrypt(command, receiver, sender.PublicKey, nil); err == nil || err.Error() != errorTag {
		t.Errorf("command packet as lite packet: %v, expected %s", err, errorTag)
	}
}

// TestLiteRouter checks which packets the router decodes as lite packets: those with a Lite ID in use that verify with the packet key of the other peer of that transfer.
// A Lite ID in use is not registered a second time. A command packet whose bytes at the place of the Lite ID are a Lite ID in use is not decoded as a lite packet.
func TestLiteRouter(t *testing.T) {
	sender := generateKeyPair(t)
	receiver := generateKeyPair(t)
	other := generateKeyPair(t)

	router := NewLiteRouter()
	id := testLiteID()
	data := []byte("data of the transfer protocol")

	raw, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	// The Lite ID is not in use.
	if router.IsPacketLite(raw, receiver.PublicKey) {
		t.Errorf("Lite ID not in use: packet is a lite packet")
	}
	if _, err := router.PacketLiteDecode(raw, receiver); err == nil {
		t.Errorf("Lite ID not in use: packet decoded")
	}

	// The Lite ID is in use for a transfer with the sender.
	session, registered := router.RegisterLiteID(id, sender.PublicKey, &PacketKeys{}, "transfer", time.Minute, nil)
	if !registered || session == nil || router.LookupLiteID(id) != session {
		t.Fatalf("Lite ID registered %t, session found %t", registered, router.LookupLiteID(id) == session)
	}
	if !router.IsPacketLite(raw, receiver.PublicKey) {
		t.Errorf("Lite ID in use: packet is not a lite packet")
	}
	if packet, err := router.PacketLiteDecode(raw, receiver); err != nil {
		t.Errorf("Lite ID in use: %v", err)
	} else if packet.ID != id || !bytes.Equal(packet.Payload, data) || packet.Session != session {
		t.Errorf("Lite ID in use: decoded Lite ID %s, data %q, session of the transfer %t", packet.ID, packet.Payload, packet.Session == session)
	}

	// The Lite ID is not registered a second time: neither for the same peer nor for another one. The session stays the one of the first.
	if _, registered := router.RegisterLiteID(id, sender.PublicKey, nil, "second", time.Minute, nil); registered {
		t.Errorf("Lite ID in use registered a second time for the same peer")
	}
	if _, registered := router.RegisterLiteID(id, other.PublicKey, nil, "second", time.Minute, nil); registered {
		t.Errorf("Lite ID in use registered a second time for another peer")
	}
	if found := router.LookupLiteID(id); found != session || found.Data != "transfer" || !found.PublicKey.Equal(sender.PublicKey) {
		t.Errorf("session of the Lite ID changed")
	}

	// A lite packet with the Lite ID from a peer other than the one of the transfer does not verify.
	foreign, err := PacketLiteEncrypt(other, receiver.PublicKey, id, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !router.IsPacketLite(foreign, receiver.PublicKey) {
		t.Errorf("packet of another peer: Lite ID in use not found")
	}
	if _, err := router.PacketLiteDecode(foreign, receiver); err == nil || err.Error() != "invalid authentication tag" {
		t.Errorf("packet of another peer: %v, expected invalid authentication tag", err)
	}

	// A command packet of a peer whose Peer ID starts with a Lite ID in use: the router finds the Lite ID and does not decode it, and it is a valid command packet.
	var idPeer LiteID
	copy(idPeer[:], other.PublicKey)
	if _, registered := router.RegisterLiteID(idPeer, sender.PublicKey, nil, nil, time.Minute, nil); !registered {
		t.Fatal("Lite ID not registered")
	}

	command, err := PacketEncrypt(other, receiver.PublicKey, &PacketRaw{Command: CommandPing, Sequence: 7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !router.IsPacketLite(command, receiver.PublicKey) {
		t.Errorf("command packet: Lite ID in use not found")
	}
	if _, err := router.PacketLiteDecode(command, receiver); err == nil || err.Error() != "invalid authentication tag" {
		t.Errorf("command packet: %v, expected invalid authentication tag", err)
	}
	if packet, senderPublicKey, err := PacketDecrypt(command, receiver, nil); err != nil || !senderPublicKey.Equal(other.PublicKey) || packet.Command != CommandPing || packet.Sequence != 7 {
		t.Errorf("command packet not decoded: %v", err)
	}

	// New Lite IDs are in use and differ.
	ids := map[LiteID]struct{}{id: {}, idPeer: {}}
	for n := 0; n < 1000; n++ {
		session, err := router.NewLiteID(sender.PublicKey, nil, nil, time.Minute, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		} else if _, found := ids[session.ID]; found || router.LookupLiteID(session.ID) != session {
			t.Fatalf("new Lite ID %s: known before %t, in use %t", session.ID, found, router.LookupLiteID(session.ID) == session)
		}
		ids[session.ID] = struct{}{}
	}
	if count := len(router.All()); count != len(ids) {
		t.Errorf("%d Lite IDs in use, expected %d", count, len(ids))
	}
}

// TestLiteRouterExpiry checks when a Lite ID ends to be in use. A new Lite ID expires after the timeout for the first lite packet.
// A lite packet that verifies extends it by the timeout for the next one; a packet that does not verify does not extend it.
// It runs on the clock of a bubble and removes the expired Lite IDs itself.
func TestLiteRouterExpiry(t *testing.T) { synctest.Test(t, testLiteRouterExpiry) }

func testLiteRouterExpiry(t *testing.T) {
	sender := generateKeyPair(t)
	receiver := generateKeyPair(t)
	other := generateKeyPair(t)

	router := &LiteRouter{ids: make(map[LiteID]*LiteSession)}

	timeoutFirst := time.Duration(1+mathrand.Intn(20000)) * time.Millisecond
	timeout := timeoutFirst + time.Duration(1+mathrand.Intn(60000))*time.Millisecond
	t.Logf("timeout for the first lite packet %s, for the next one %s", timeoutFirst, timeout)

	var expired [3]atomic.Int32
	var sessions [3]*LiteSession

	// 0: no lite packet. 1: lite packets that verify. 2: one lite packet of another peer.
	for n := range sessions {
		session, err := router.NewLiteID(sender.PublicKey, nil, nil, timeoutFirst, timeout, func() { expired[n].Add(1) })
		if err != nil {
			t.Fatal(err)
		}
		sessions[n] = session
	}

	// receive lets the router decode a lite packet of the peer with the Lite ID.
	receive := func(from *KeyPair, id LiteID) (err error) {
		raw, err := PacketLiteEncrypt(from, receiver.PublicKey, id, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = router.PacketLiteDecode(raw, receiver)
		return err
	}

	// expect removes the expired Lite IDs and fails the test unless the Lite IDs are in use as given, and the expiration of each one that is not was called once.
	expect := func(name string, inUse ...bool) {
		t.Helper()

		router.deleteExpired()
		synctest.Wait()

		for n, expectInUse := range inUse {
			if inUse := router.LookupLiteID(sessions[n].ID) != nil; inUse != expectInUse {
				t.Errorf("%s: Lite ID %d in use %t, expected %t", name, n, inUse, expectInUse)
			}
			expectExpired := int32(1)
			if expectInUse {
				expectExpired = 0
			}
			if count := expired[n].Load(); count != expectExpired {
				t.Errorf("%s: Lite ID %d: expiration called %d times, expected %d", name, n, count, expectExpired)
			}
		}
	}

	if err := receive(sender, sessions[1].ID); err != nil {
		t.Fatal(err)
	}
	if err := receive(other, sessions[2].ID); err == nil {
		t.Fatal("lite packet of another peer decoded")
	}

	time.Sleep(timeoutFirst)
	expect("at the timeout for the first lite packet", true, true, true)

	time.Sleep(time.Nanosecond)
	expect("after the timeout for the first lite packet", false, true, false)

	// The second lite packet extends the Lite ID from the time it is received.
	if err := receive(sender, sessions[1].ID); err != nil {
		t.Fatal(err)
	}

	time.Sleep(timeout)
	expect("at the timeout for the next lite packet", false, true, false)

	time.Sleep(time.Nanosecond)
	expect("after the timeout for the next lite packet", false, false, false)
}

// TestPacketLiteRelayVector checks the bytes of a lite packet embedded in a Relay message against a test vector that was created independently from the whitepaper.
// It has the structure of a lite packet; its additional authenticated data is the Lite ID followed by the Peer ID of the relay and the command number of the Relay message.
// The data of the transfer protocol in it is at most 1095 bytes: the Relay message with it is then a packet of 1232 bytes.
func TestPacketLiteRelayVector(t *testing.T) {
	sender := newKeyPair(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)))
	receiver := newKeyPair(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)))
	relay := newKeyPair(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)))

	nonce := fromHex(t, "000102030405060708090a0b")
	id := LiteID{1, 2, 3, 4, 5, 6, 7, 8}

	if CommandRelay != 6 {
		t.Fatalf("command number of the Relay message is %d, expected 6", CommandRelay)
	}

	for _, test := range []struct {
		data   string
		vector string
	}{
		{"Peernet", "000102030405060708090a0b1cb04f9f6e9168a4bef8b0490f84d6f26c46afd99cd182e4f812e613c95a0e"},
		{"", "000102030405060708090a0b1cb04f9f6e9168a4977e3223cb30abe2b2edb578ef78b611"},
	} {
		vector := fromHex(t, test.vector)

		raw, err := packetLiteEncrypt(sender, receiver.PublicKey, relay.PublicKey, nonce, id, []byte(test.data), nil)
		if err != nil {
			t.Fatal(err)
		} else if !bytes.Equal(raw, vector) {
			t.Errorf("lite packet with data %q is\n%x, expected\n%x", test.data, raw, vector)
		}

		idDecoded, data, err := PacketLiteDecryptRelay(vector, receiver, sender.PublicKey, relay.PublicKey, nil)
		if err != nil {
			t.Fatalf("lite packet with data %q: %v", test.data, err)
		} else if idDecoded != id || string(data) != test.data {
			t.Errorf("lite packet with data %q decoded as Lite ID %s, data %q", test.data, idDecoded, data)
		}
	}

	// The max data: the lite packet in a Relay message in a packet without randomized garbage has the size that is safe to transmit.
	if TransferMaxEmbedSizeLiteRelay != 1095 {
		t.Fatalf("max data of a lite packet in a Relay message is %d, expected 1095", TransferMaxEmbedSizeLiteRelay)
	}

	embedded, err := PacketLiteEncryptRelay(sender, receiver.PublicKey, relay.PublicKey, id, make([]byte, TransferMaxEmbedSizeLiteRelay), nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := EncodeRelay(embedded, receiver.PublicKey, RelayFlagLite)
	if err != nil {
		t.Fatal(err)
	} else if size := PacketLengthMin + len(payload); size != 1232 {
		t.Errorf("packet with a Relay message with the max data of a lite packet has %d bytes, expected 1232", size)
	}
}

// TestPacketLiteRelayInvalid verifies that a lite packet embedded in a Relay message is rejected as a lite packet sent directly, via another relay, at another receiver and as a packet of another sender.
// A lite packet sent directly is rejected as one embedded in a Relay message. The router decodes it if the Lite ID is in use for a transfer with the peer named in the Relay message.
func TestPacketLiteRelayInvalid(t *testing.T) {
	sender := generateKeyPair(t)
	receiver := generateKeyPair(t)
	relay := generateKeyPair(t)
	other := generateKeyPair(t)

	id := testLiteID()
	data := []byte("data of the transfer protocol")

	raw, err := PacketLiteEncryptRelay(sender, receiver.PublicKey, relay.PublicKey, id, data, nil)
	if err != nil {
		t.Fatal(err)
	} else if len(raw) != PacketLiteLengthMin+len(data) {
		t.Fatalf("lite packet has %d bytes, expected %d", len(raw), PacketLiteLengthMin+len(data))
	}
	direct, err := PacketLiteEncrypt(sender, receiver.PublicKey, id, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	const errorTag = "invalid authentication tag"

	if idDecoded, decoded, err := PacketLiteDecryptRelay(raw, receiver, sender.PublicKey, relay.PublicKey, nil); err != nil || idDecoded != id || !bytes.Equal(decoded, data) {
		t.Fatalf("lite packet via the relay: Lite ID %s, data %q: %v", idDecoded, decoded, err)
	}

	for _, test := range []struct {
		name string
		err  func() error
	}{
		{"decoded as sent directly", func() (err error) { _, _, err = PacketLiteDecrypt(raw, receiver, sender.PublicKey, nil); return }},
		{"via another relay", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(raw, receiver, sender.PublicKey, other.PublicKey, nil)
			return
		}},
		{"via the sender as relay", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(raw, receiver, sender.PublicKey, sender.PublicKey, nil)
			return
		}},
		{"at another receiver", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(raw, other, sender.PublicKey, relay.PublicKey, nil)
			return
		}},
		{"as packet of another sender", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(raw, receiver, other.PublicKey, relay.PublicKey, nil)
			return
		}},
		{"in the other direction", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(raw, sender, receiver.PublicKey, relay.PublicKey, nil)
			return
		}},
		{"sent directly, decoded as via the relay", func() (err error) {
			_, _, err = PacketLiteDecryptRelay(direct, receiver, sender.PublicKey, relay.PublicKey, nil)
			return
		}},
	} {
		if err := test.err(); err == nil || err.Error() != errorTag {
			t.Errorf("lite packet %s: %v, expected %s", test.name, err, errorTag)
		}
	}

	// The Peer ID of the relay is required.
	if _, err := PacketLiteEncryptRelay(sender, receiver.PublicKey, nil, id, data, nil); err == nil {
		t.Error("lite packet encrypted without the Peer ID of the relay")
	}
	if _, _, err := PacketLiteDecryptRelay(direct, receiver, sender.PublicKey, nil, nil); err == nil {
		t.Error("lite packet decrypted without the Peer ID of the relay")
	}

	// The router: the Lite ID has to be in use for a transfer with the peer named in the Relay message.
	router := NewLiteRouter()

	if _, err := router.PacketLiteDecodeRelay(raw, receiver, sender.PublicKey, relay.PublicKey); err == nil {
		t.Error("Lite ID not in use: packet decoded")
	}

	session, registered := router.RegisterLiteID(id, sender.PublicKey, &PacketKeys{}, "transfer", time.Minute, nil)
	if !registered {
		t.Fatal("Lite ID not registered")
	}

	if packet, err := router.PacketLiteDecodeRelay(raw, receiver, sender.PublicKey, relay.PublicKey); err != nil {
		t.Errorf("Lite ID in use: %v", err)
	} else if packet.ID != id || !bytes.Equal(packet.Payload, data) || packet.Session != session {
		t.Errorf("Lite ID in use: decoded Lite ID %s, data %q, session of the transfer %t", packet.ID, packet.Payload, packet.Session == session)
	}

	foreign, err := PacketLiteEncryptRelay(other, receiver.PublicKey, relay.PublicKey, id, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name     string
		raw      []byte
		named    ed25519.PublicKey
		relay    ed25519.PublicKey
		expected string
	}{
		{"another peer is named", raw, other.PublicKey, relay.PublicKey, "packet ID not in use with the peer"},
		{"packet of another peer that is named", foreign, other.PublicKey, relay.PublicKey, "packet ID not in use with the peer"},
		{"packet of another peer, the peer of the transfer is named", foreign, sender.PublicKey, relay.PublicKey, errorTag},
		{"via another relay", raw, sender.PublicKey, other.PublicKey, errorTag},
		{"sent directly", direct, sender.PublicKey, relay.PublicKey, errorTag},
		{"without the Peer ID of the relay", raw, sender.PublicKey, nil, "lite packet: invalid relay peer ID"},
	} {
		if _, err := router.PacketLiteDecodeRelay(test.raw, receiver, test.named, test.relay); err == nil || err.Error() != test.expected {
			t.Errorf("router, %s: %v, expected %s", test.name, err, test.expected)
		}
	}

	// A lite packet embedded in a Relay message is not decoded as one that is sent directly.
	if _, err := router.PacketLiteDecode(raw, receiver); err == nil || err.Error() != errorTag {
		t.Errorf("router, decoded as sent directly: %v, expected %s", err, errorTag)
	}
}
