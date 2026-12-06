/*
File Name:  Swarm Join.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Joining and leaving the swarm of a blockchain (whitepaper § Protocol, § Swarm). A peer that stores data of a blockchain joins its swarm with a Join
to the gamma peers closest to the Peer ID of the blockchain, repeated every 12 hours, and leaves it with a Leave to the peers it sent the Join to.
The swarm of the own blockchain is joined once the blockchain has a block.
*/

package core

import (
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// swarmJoinInterval is the interval at which the Join for a blockchain is repeated.
const swarmJoinInterval = 12 * time.Hour

// swarmJoinChangeInterval is the shortest time between two Joins for a blockchain when the version, the count of blocks or the flags of its blockchain record changed.
const swarmJoinChangeInterval = 10 * time.Minute

// swarmJoinCheck is the interval at which it is checked whether a Join or a Leave is due.
const swarmJoinCheck = time.Minute

// swarmJoined is a swarm that this peer joined: the last Join, and the peers that may hold a blockchain record of this peer.
type swarmJoined struct {
	time    time.Time                                 // Time of the last Join
	version uint64                                    // Version in the blockchain record of the last Join
	count   uint64                                    // Count of blocks in the blockchain record of the last Join
	flags   uint8                                     // Flags in the blockchain record of the last Join
	peers   map[[ed25519.PublicKeySize]byte]time.Time // Peers a Join was sent to, with the time of the last Join sent to each
}

// swarms are the swarms that this peer joined, by the Peer ID of the blockchain.
type swarms struct {
	sync.Mutex
	joined map[[ed25519.PublicKeySize]byte]*swarmJoined
}

// swarmJoinDue returns whether a Join for the blockchain is due at the time now: none was sent yet, the last one is 12 hours ago,
// or the version, the count of blocks or the flags differ from the last one and it is 10 minutes ago.
func (backend *Backend) swarmJoinDue(blockchainPublicKey ed25519.PublicKey, version, count uint64, flags uint8, now time.Time) bool {
	backend.swarms.Lock()
	defer backend.swarms.Unlock()

	joined := backend.swarms.joined[publicKey2Array(blockchainPublicKey)]
	if joined == nil {
		return true
	}

	interval := swarmJoinInterval
	if version != joined.version || count != joined.count || flags != joined.flags {
		interval = swarmJoinChangeInterval
	}

	return now.Sub(joined.time) >= interval
}

// swarmJoin sends a Join for the blockchain to the peers: the blockchain record with the version, the count of blocks and the flags, signed at the time now.
// It returns the count of peers the Join was sent to. A Join is sent over a direct connection: a peer that is reached via a relay, or that has no connection, is left out.
// A Join that was sent to no peer does not count as the last Join.
func (backend *Backend) swarmJoin(blockchainPublicKey ed25519.PublicKey, version, count uint64, flags uint8, peers []*PeerInfo, now time.Time) (sent int) {
	record := protocol.BlockchainRecordSign(backend.peerPrivateKey, blockchainPublicKey, version, count, flags, uint32(now.Unix()))

	packetRaw, err := protocol.EncodeSwarmJoin(&record)
	if err != nil {
		backend.LogError("swarmJoin", "encoding the Join for blockchain %x: %v\n", blockchainPublicKey, err)
		return 0
	}

	var receivers [][ed25519.PublicKeySize]byte
	for _, peer := range peers {
		if peer.isVirtual {
			continue
		}

		if err := peer.sendSwarm(packetRaw, 0); err == nil {
			receivers = append(receivers, publicKey2Array(peer.PublicKey))
		}
	}

	if len(receivers) == 0 {
		return 0
	}

	backend.swarms.Lock()
	defer backend.swarms.Unlock()

	if backend.swarms.joined == nil {
		backend.swarms.joined = make(map[[ed25519.PublicKeySize]byte]*swarmJoined)
	}

	blockchainKey := publicKey2Array(blockchainPublicKey)
	joined := backend.swarms.joined[blockchainKey]
	if joined == nil {
		joined = &swarmJoined{peers: make(map[[ed25519.PublicKeySize]byte]time.Time)}
		backend.swarms.joined[blockchainKey] = joined
	}

	joined.time, joined.version, joined.count, joined.flags = now, version, count, flags

	// A peer removes the record 24 hours after its time: a peer whose last Join is older no longer holds one.
	for peerKey, last := range joined.peers {
		if now.Sub(last) > protocol.BlockchainRecordTimePast {
			delete(joined.peers, peerKey)
		}
	}
	for _, peerKey := range receivers {
		joined.peers[peerKey] = now
	}

	return len(receivers)
}

// swarmLeave leaves the swarm of the blockchain: it sends a Leave with the time now to the peers that a Join was sent to in the last 24 hours and that are in the peer list.
// It returns the count of peers the Leave was sent to. Nothing is sent if the swarm is not joined.
func (backend *Backend) swarmLeave(blockchainPublicKey ed25519.PublicKey, now time.Time) (sent int) {
	blockchainKey := publicKey2Array(blockchainPublicKey)

	backend.swarms.Lock()
	joined := backend.swarms.joined[blockchainKey]
	delete(backend.swarms.joined, blockchainKey)
	backend.swarms.Unlock()

	if joined == nil {
		return 0
	}

	packetRaw, err := protocol.EncodeSwarmLeave(blockchainPublicKey, uint32(now.Unix()))
	if err != nil {
		backend.LogError("swarmLeave", "encoding the Leave for blockchain %x: %v\n", blockchainPublicKey, err)
		return 0
	}

	for peerKey, last := range joined.peers {
		if now.Sub(last) > protocol.BlockchainRecordTimePast {
			continue
		}

		if peer := backend.PeerlistLookup(peerKey[:]); peer != nil && peer.sendSwarm(packetRaw, 0) == nil {
			sent++
		}
	}

	return sent
}

// swarmOwnDue joins the swarm of the own blockchain if a Join is due at the time now, see swarmJoinDue. The Join goes to the gamma closest peers to the own Peer ID in the routing table.
// The count of blocks of the blockchain record is the height, with COMPLETE_BLOCKS. It leaves the swarm if the blockchain has no block.
func (backend *Backend) swarmOwnDue(now time.Time) {
	_, height, version := backend.UserBlockchain.Header()

	if height == 0 {
		backend.swarmLeave(backend.peerPublicKey, now)
		return
	}

	if !backend.swarmJoinDue(backend.peerPublicKey, version, height, protocol.BlockchainFlagCompleteBlocks, now) {
		return
	}

	var peers []*PeerInfo
	for _, node := range backend.nodesDHT.GetClosestContacts(gamma, backend.peerPublicKey, nil) {
		peers = append(peers, node.Info.(*PeerInfo))
	}

	backend.swarmJoin(backend.peerPublicKey, version, height, protocol.BlockchainFlagCompleteBlocks, peers, now)
}

// autoSwarmJoin joins the swarm of the own blockchain every 12 hours, and after a change of its version or height. Whether a Join or a Leave is due is checked every minute:
// the first Join is sent once the blockchain has a block and the routing table holds a peer.
func (backend *Backend) autoSwarmJoin() {
	for {
		backend.swarmOwnDue(time.Now())

		time.Sleep(swarmJoinCheck)
	}
}
