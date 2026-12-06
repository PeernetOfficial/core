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
