/*
File Name:  Swarm Join.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Joining and leaving the swarm of a blockchain (whitepaper § Protocol, § Swarm). A peer that stores data of a blockchain joins its swarm with a Join
to the gamma peers closest to the Peer ID of the blockchain and to the beta closest peers of the second path of the lookup for them, repeated every 12 hours,
and leaves it with a Leave to the peers it sent the Join to.

The swarm of the own blockchain is joined once the blockchain has a block. The swarm of another blockchain is joined for data of it that the user requested:
the swarm of a blockchain that the user asked for, see BlockchainCache.Keep, is joined once the blockchain cache stores a block of it,
and the swarm of a blockchain that a file was downloaded for, see FileDownload, is joined while the warehouse stores data of the file. Both are joined again after a start.
*/

package core

import (
	"crypto/ed25519"
	"maps"
	"slices"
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

	// participants are the peers that sent data of a file that was downloaded for a blockchain, by the Peer ID of the blockchain: the Join is sent to them besides the closest peers.
	// They are kept in memory while a file in the warehouse was downloaded for the blockchain.
	participants map[[ed25519.PublicKeySize]byte]map[[ed25519.PublicKeySize]byte]struct{}

	wake chan struct{} // Signals that a blockchain or a participant is new, see swarmsWake: whether a Join is due is checked at once.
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
	return backend.swarmJoinSend(blockchainPublicKey, version, count, flags, peers, now, true)
}

// swarmJoinSend sends a Join for the blockchain to the peers, to each peer once, as swarmJoin describes it. isLast is whether it counts as the last Join for the blockchain:
// a Join that is sent to further peers of a swarm that is joined does not, and leaves the time at which the next Join is due.
func (backend *Backend) swarmJoinSend(blockchainPublicKey ed25519.PublicKey, version, count uint64, flags uint8, peers []*PeerInfo, now time.Time, isLast bool) (sent int) {
	record := protocol.BlockchainRecordSign(backend.peerPrivateKey, blockchainPublicKey, version, count, flags, uint32(now.Unix()))

	packetRaw, err := protocol.EncodeSwarmJoin(&record)
	if err != nil {
		backend.LogError("swarmJoin", "encoding the Join for blockchain %x: %v\n", blockchainPublicKey, err)
		return 0
	}

	var receivers [][ed25519.PublicKeySize]byte
	seen := make(map[[ed25519.PublicKeySize]byte]struct{}, len(peers))
	for _, peer := range peers {
		peerKey := publicKey2Array(peer.PublicKey)
		if _, ok := seen[peerKey]; ok || peer.isVirtual {
			continue
		}
		seen[peerKey] = struct{}{}

		if err := peer.sendSwarm(packetRaw, 0); err == nil {
			receivers = append(receivers, peerKey)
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

	if isLast {
		joined.time, joined.version, joined.count, joined.flags = now, version, count, flags
	}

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

// swarmOwnDue joins the swarm of the own blockchain if a Join is due at the time now, see swarmJoinDue. The Join goes to the peers that a lookup for the own Peer ID finds, see swarmClosest.
// The count of blocks of the blockchain record is the height, with COMPLETE_BLOCKS and COMPLETE_FILES, see blockchainFlagsOwn. It leaves the swarm if the blockchain has no block.
func (backend *Backend) swarmOwnDue(now time.Time) {
	_, height, version := backend.UserBlockchain.Header()

	if height == 0 {
		backend.swarmLeave(backend.peerPublicKey, now)
		return
	}

	if !backend.swarmJoinDue(backend.peerPublicKey, version, height, blockchainFlagsOwn, now) {
		return
	}

	backend.swarmJoin(backend.peerPublicKey, version, height, blockchainFlagsOwn, backend.swarmClosest(backend.peerPublicKey), now)
}

// swarmsWake ends the wait for the next check of whether a Join or a Leave is due, see swarmsWait: it is checked at once.
func (backend *Backend) swarmsWake() {
	select {
	case backend.swarms.wake <- struct{}{}:
	default:
	}
}

// swarmParticipant notes the peer as one that sent data of a file that was downloaded for the blockchain: the Join for the blockchain is sent to it as well, see swarmsDue.
// For a peer that is new for the blockchain, whether a Join is due is checked at once. It returns false if the peer is noted for the blockchain already.
func (backend *Backend) swarmParticipant(blockchainPublicKey ed25519.PublicKey, peer *PeerInfo) (added bool) {
	blockchainKey, peerKey := publicKey2Array(blockchainPublicKey), publicKey2Array(peer.PublicKey)

	backend.swarms.Lock()
	defer backend.swarms.Unlock()

	if _, ok := backend.swarms.participants[blockchainKey][peerKey]; ok {
		return false
	}
	defer backend.swarmsWake()

	if backend.swarms.participants == nil {
		backend.swarms.participants = make(map[[ed25519.PublicKeySize]byte]map[[ed25519.PublicKeySize]byte]struct{})
	}
	if backend.swarms.participants[blockchainKey] == nil {
		backend.swarms.participants[blockchainKey] = make(map[[ed25519.PublicKeySize]byte]struct{})
	}
	backend.swarms.participants[blockchainKey][peerKey] = struct{}{}

	return true
}

// swarmFileBlockchains returns the blockchains other than the own one that a file in the warehouse was downloaded for, see warehouse.AddRecord.
func (backend *Backend) swarmFileBlockchains() (blockchains map[[ed25519.PublicKeySize]byte]struct{}) {
	blockchains = make(map[[ed25519.PublicKeySize]byte]struct{})

	if backend.UserWarehouse == nil {
		return blockchains
	}

	for _, blockchainPublicKey := range backend.UserWarehouse.Blockchains() {
		if !backend.peerPublicKey.Equal(ed25519.PublicKey(blockchainPublicKey)) {
			blockchains[publicKey2Array(blockchainPublicKey)] = struct{}{}
		}
	}

	return blockchains
}

// swarmCacheJoins returns whether the swarm of the blockchain is joined for the blocks that the blockchain cache stores of it:
// the blockchain is kept as one that the user asked for, see BlockchainCache.Keep, and a block of it is stored.
func (backend *Backend) swarmCacheJoins(blockchainPublicKey ed25519.PublicKey) bool {
	cache := backend.GlobalBlockchainCache
	if cache == nil || !cache.isRequested(blockchainPublicKey) {
		return false
	}

	_, _, _, found := backend.storedBlockchain(blockchainPublicKey)
	return found
}

// swarmClosest returns the peers that a Join for the blockchain goes to: the gamma peers closest to the Peer ID of the blockchain that answered a lookup for it,
// and the beta closest peers that answered on the second path of the lookup, each peer once. They are peers of the peer list. It returns when the lookup ends.
// The lookup reports the owner of the blockchain with its blockchain record if the owner joined its swarm in the last 24 hours. A higher version in it than the one of a file record
// that a file in the warehouse was downloaded for makes that file record missing, see fileRecordsMissing: the peer learns of a new version while the owner is not in its peer list.
func (backend *Backend) swarmClosest(blockchainPublicKey ed25519.PublicKey) (peers []*PeerInfo) {
	search, err := backend.nodesDHT.FindBlockchain(blockchainPublicKey)
	if err != nil {
		backend.LogError("swarmClosest", "lookup for blockchain %x: %v\n", blockchainPublicKey, err)
		return nil
	}

	// Of the storing peers that the lookup reports, the owner is used. The lookup waits until each one is read.
	for isEnded := false; !isEnded; {
		select {
		case result := <-search.Storing:
			if record := result.StoringNode.Info.(*BlockchainStoring); record.Peer.PublicKey.Equal(blockchainPublicKey) {
				backend.fileRecordsMissing(blockchainPublicKey, time.Now(), record.Version, func(recordVersion, blockNumber uint64) bool {
					return recordVersion < record.Version
				})
			}

		case <-search.TerminateSignal:
			isEnded = true
		}
	}

	return backend.lookupClosest(search, gamma)
}

// swarmOtherDue joins the swarm of a blockchain other than the own one if a Join is due at the time now, see swarmJoinDue. The Join goes to the peers that a lookup for the Peer ID of the blockchain finds,
// see swarmClosest, and to the participants. If no Join is due, it is sent to the participants that are not among the peers a Join was sent to.
// The blockchain record states the version and the count of the blocks that the blockchain cache stores of the blockchain, with COMPLETE_BLOCKS if they are the blocks 0 to count-1;
// without a block of the blockchain the version 0 and the count 0.
func (backend *Backend) swarmOtherDue(blockchainPublicKey ed25519.PublicKey, participants []*PeerInfo, now time.Time) {
	var version, count uint64
	var flags uint8
	if versionStored, countStored, flagsStored, found := backend.storedBlockchain(blockchainPublicKey); found {
		version, count, flags = versionStored, countStored, flagsStored
	}

	if backend.swarmJoinDue(blockchainPublicKey, version, count, flags, now) {
		backend.swarmJoin(blockchainPublicKey, version, count, flags, append(backend.swarmClosest(blockchainPublicKey), participants...), now)
		return
	}

	var further []*PeerInfo

	backend.swarms.Lock()
	if joined := backend.swarms.joined[publicKey2Array(blockchainPublicKey)]; joined != nil {
		for _, peer := range participants {
			if _, ok := joined.peers[publicKey2Array(peer.PublicKey)]; !ok {
				further = append(further, peer)
			}
		}
	}
	backend.swarms.Unlock()

	if len(further) > 0 {
		backend.swarmJoinSend(blockchainPublicKey, version, count, flags, further, now, false)
	}
}

// swarmsDue sends the Joins and Leaves that are due at the time now: for the own blockchain, see swarmOwnDue, for each blockchain that a file in the warehouse was downloaded for,
// and for each blockchain that the user asked for and that the blockchain cache stores a block of, see swarmCacheJoins.
// The peers that sent data of a downloaded file are participants that the Join is sent to, and the owner of a blockchain that the user asked for is one: the blocks are received from it.
// A swarm of another blockchain that is joined and that is none of them is left.
func (backend *Backend) swarmsDue(now time.Time) {
	backend.swarmOwnDue(now)

	// The swarms of other blockchains that stay joined, each with the participants that the Join is sent to besides the closest peers.
	due := make(map[[ed25519.PublicKeySize]byte][][ed25519.PublicKeySize]byte)

	// The blockchains that a file in the warehouse was downloaded for. The participants of a blockchain that no file is left of are removed.
	// The files are read while the swarms are locked: a download stores the blockchain of its file before it notes a participant.
	backend.swarms.Lock()

	files := backend.swarmFileBlockchains()

	for blockchainKey := range backend.swarms.participants {
		if _, ok := files[blockchainKey]; !ok {
			delete(backend.swarms.participants, blockchainKey)
		}
	}
	for blockchainKey := range files {
		due[blockchainKey] = append(due[blockchainKey], slices.Collect(maps.Keys(backend.swarms.participants[blockchainKey]))...)
	}

	backend.swarms.Unlock()

	// The blockchains that the user asked for.
	if cache := backend.GlobalBlockchainCache; cache != nil {
		for _, blockchainPublicKey := range cache.requestedBlockchains() {
			if blockchainKey := publicKey2Array(blockchainPublicKey); backend.swarmCacheJoins(blockchainPublicKey) {
				due[blockchainKey] = append(due[blockchainKey], blockchainKey)
			}
		}
	}

	for blockchainKey, participantKeys := range due {
		var participants []*PeerInfo
		for _, peerKey := range participantKeys {
			if peer := backend.PeerlistLookup(peerKey[:]); peer != nil {
				participants = append(participants, peer)
			}
		}

		backend.swarmOtherDue(ed25519.PublicKey(blockchainKey[:]), participants, now)
	}

	var leave []ed25519.PublicKey

	backend.swarms.Lock()
	for blockchainKey := range backend.swarms.joined {
		if _, ok := due[blockchainKey]; !ok && blockchainKey != publicKey2Array(backend.peerPublicKey) {
			leave = append(leave, ed25519.PublicKey(blockchainKey[:]))
		}
	}
	backend.swarms.Unlock()

	for _, blockchainPublicKey := range leave {
		backend.swarmLeave(blockchainPublicKey, now)
	}
}

// swarmsWait waits for the interval, or until the wait is ended with swarmsWake. It returns whether the wait was ended.
func (backend *Backend) swarmsWait(interval time.Duration) (isWoken bool) {
	timer := time.NewTimer(interval)
	defer timer.Stop()

	select {
	case <-backend.swarms.wake:
		return true
	case <-timer.C:
		return false
	}
}

// autoSwarmJoin sends the Joins and Leaves that are due, see swarmsDue: the Join for a blockchain every 12 hours, and after a change of its version or count of blocks.
// Whether a Join or a Leave is due is checked every minute, and at once when a download stores a blockchain for a file or notes a participant that is new, see swarmsWake:
// the first Join for the own blockchain is sent once it has a block and a peer answers the lookup for the own Peer ID.
func (backend *Backend) autoSwarmJoin() {
	for {
		backend.swarmsDue(time.Now())

		backend.swarmsWait(swarmJoinCheck)
	}
}
