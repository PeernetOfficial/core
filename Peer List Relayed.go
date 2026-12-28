/*
File Name:  Peer List Relayed.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The relayed peer list holds the peers that are reached via a relay. It is separate from the peer list, which holds the peers with a direct connection:
the routing table, the ping, the peers reported in a Response, and the forwarding of Traverse and Relay messages work from the peer list.

The entry of a peer lists every relay that a packet from the peer arrived through: the peer as it is reached via that relay, with the time of the last packet through it.
A relay is removed from an entry if no packet from the peer arrived through it for the time relayedRemove, and when the relay leaves the peer list.
An entry is removed with its last relay, and when a packet from the peer arrives directly: the peer then enters the peer list.

The list has a highest count of relays over all entries, relayedMax. A full list takes no new relay: a packet that would add one is handled without an entry.

The list records. A message is sent through the relay of the peer that it is sent to, see send.
*/

package core

import (
	"crypto/ed25519"
	"math/rand"
	"sort"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// relayedRemove is the time after which a relay is removed from the entry of a peer in the relayed peer list, if no packet from the peer arrived through it.
// It is the time after which a silent peer leaves the peer list.
const relayedRemove = (connectionInvalidate + connectionRemove) * time.Second

// relayedMax is the highest count of relays over all entries of the relayed peer list.
const relayedMax = 1000

// peerlistRelayedPacket records a packet from the peer with the public key that arrived in a Relay message from the relay. The packet was decrypted with the packet key of that peer.
// It returns the peer as it is reached via that relay. With the first packet through the relay, the relay is added to the entry of the peer; with the first packet of the peer, the peer enters the list.
// It returns nil for a peer that is in the peer list, if the relay left the peer list, and for a new relay while the list is full: the packet is then handled without an entry.
func (backend *Backend) peerlistRelayedPacket(publicKey ed25519.PublicKey, relay *PeerInfo) (peer *PeerInfo) {
	key := publicKey2Array(publicKey)

	backend.peerlistMutex.Lock()
	defer backend.peerlistMutex.Unlock()

	if backend.peerList[key] != nil || backend.peerList[publicKey2Array(relay.PublicKey)] != relay {
		return nil
	}

	entry := backend.peerListRelayed[key]

	if peer = relayedVia(entry, relay); peer != nil {
		peer.relayLastPacketIn = time.Now()
		return peer
	}

	if backend.peerListRelayedCount >= relayedMax {
		return nil
	}

	peer = &PeerInfo{Backend: backend, PublicKey: publicKey, messageSequence: rand.Uint32(), isVirtual: true, relayPeer: relay, relayLastPacketIn: time.Now()}

	// What is known of the peer starts with what arrived through the relay of its last packet.
	if len(entry) > 0 {
		latest := relayedSorted(entry)[0]
		peer.UserAgent, peer.Features, peer.BlockchainHeight, peer.BlockchainVersion = latest.UserAgent, latest.Features, latest.BlockchainHeight, latest.BlockchainVersion
	}

	if backend.peerListRelayed == nil {
		backend.peerListRelayed = make(map[[ed25519.PublicKeySize]byte][]*PeerInfo)
	}
	backend.peerListRelayed[key] = append(entry, peer)
	backend.peerListRelayedCount++

	return peer
}

// packetKeysRelayed returns the cache of the packet keys of the peer with the public key, for a packet from it that arrived in a Relay message from the relay.
// It is the cache of the peer in the peer list, or the one of the peer as it is reached via that relay. It is nil for any other peer. The packet key is then derived for the packet.
func (backend *Backend) packetKeysRelayed(publicKey ed25519.PublicKey, relay *PeerInfo) (keys *protocol.PacketKeys) {
	key := publicKey2Array(publicKey)

	backend.peerlistMutex.RLock()
	defer backend.peerlistMutex.RUnlock()

	if peer := backend.peerList[key]; peer != nil {
		return &peer.packetKeys
	}

	if peer := relayedVia(backend.peerListRelayed[key], relay); peer != nil {
		return &peer.packetKeys
	}

	return nil
}

// peerlistRelayedVia returns the peer with the public key as it is reached via the relay, if that relay is in the entry of the peer in the relayed peer list.
func (backend *Backend) peerlistRelayedVia(publicKey ed25519.PublicKey, relay *PeerInfo) (peer *PeerInfo) {
	backend.peerlistMutex.RLock()
	defer backend.peerlistMutex.RUnlock()

	return relayedVia(backend.peerListRelayed[publicKey2Array(publicKey)], relay)
}

// relayedVia returns the peer of an entry as it is reached via the relay. It is nil if the relay is not in the entry. The caller holds the lock of the peer list.
func relayedVia(entry []*PeerInfo, relay *PeerInfo) (peer *PeerInfo) {
	for _, peer = range entry {
		if peer.relayPeer == relay {
			return peer
		}
	}

	return nil
}

// peerlistRelayedExpire removes each relay from an entry that no packet from the peer arrived through for the time relayedRemove.
func (backend *Backend) peerlistRelayedExpire() {
	threshold := time.Now().Add(-relayedRemove)

	backend.peerlistMutex.Lock()
	defer backend.peerlistMutex.Unlock()

	backend.peerlistRelayedKeep(func(peer *PeerInfo) bool {
		return !peer.relayLastPacketIn.Before(threshold)
	})
}

// peerlistRelayedKeep keeps in each entry the relays that keep returns true for, and removes the other ones. An entry is removed with its last relay.
// keep is called with the peer as it is reached via the relay. The caller holds the lock of the peer list.
func (backend *Backend) peerlistRelayedKeep(keep func(peer *PeerInfo) bool) {
	for key, entry := range backend.peerListRelayed {
		kept := entry[:0]
		for _, peer := range entry {
			if keep(peer) {
				kept = append(kept, peer)
			}
		}

		clear(entry[len(kept):])
		backend.peerListRelayedCount -= len(entry) - len(kept)

		if len(kept) == 0 {
			delete(backend.peerListRelayed, key)
		} else {
			backend.peerListRelayed[key] = kept
		}
	}
}

// relayedSorted returns the relays of an entry, the relay of the last packet first. The caller holds the lock of the peer list.
func relayedSorted(entry []*PeerInfo) (sorted []*PeerInfo) {
	sorted = append(sorted, entry...)

	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].relayLastPacketIn.After(sorted[j].relayLastPacketIn)
	})

	return sorted
}

// PeerlistRelayedGet returns the relayed peer list: the peers that are reached via a relay. An entry is the peer as it is reached via each relay that a packet from it arrived through,
// the relay of the last packet first, see Relay and RelayLastPacketIn. Each has the User Agent, the feature bit array and the blockchain version and height that arrived through that relay,
// and the counts of the messages through it.
func (backend *Backend) PeerlistRelayedGet() (peers [][]*PeerInfo) {
	backend.peerlistMutex.RLock()
	defer backend.peerlistMutex.RUnlock()

	for _, entry := range backend.peerListRelayed {
		peers = append(peers, relayedSorted(entry))
	}

	return peers
}

// PeerlistRelayedLookup returns the entry of the peer with the public key in the relayed peer list, see PeerlistRelayedGet. It is nil if the peer is not in the list.
func (backend *Backend) PeerlistRelayedLookup(publicKey ed25519.PublicKey) (relays []*PeerInfo) {
	backend.peerlistMutex.RLock()
	defer backend.peerlistMutex.RUnlock()

	return relayedSorted(backend.peerListRelayed[publicKey2Array(publicKey)])
}

// Relay returns the peer that relays packets to and from this peer. It is nil for a peer that is not reached via a relay.
func (peer *PeerInfo) Relay() (relay *PeerInfo) {
	return peer.relayPeer
}

// RelayLastPacketIn returns the time of the last packet from this peer that arrived through its relay. It is the zero time for a peer that is not in the relayed peer list.
func (peer *PeerInfo) RelayLastPacketIn() (lastPacketIn time.Time) {
	if peer.relayPeer == nil {
		return lastPacketIn
	}

	peer.Backend.peerlistMutex.RLock()
	defer peer.Backend.peerlistMutex.RUnlock()

	return peer.relayLastPacketIn
}
