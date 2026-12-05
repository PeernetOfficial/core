/*
File Name:  Keyword Listing.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Keyword listings of DHT C (whitepaper § Protocol, § Announcement). A keyword listing is the keyword record of a peer, received in a C_STORE_KEYWORD request:
the statement of that peer that its blockchain contains a keyword. The peer that keeps it reports the announcing peer when it answers C_FIND_KEYWORD for the key of that keyword.
Keyword listings are held in memory.
*/

package core

import (
	"crypto/ed25519"
	"math/rand"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// keywordListingsMaxPerKey is the maximum count of keyword listings that are kept for one key. A keyword record of a further peer for that key is ignored.
const keywordListingsMaxPerKey = 512

// keywordListingsMaxKeys is the maximum count of keys that keyword listings are kept for. A keyword record of a further key is ignored.
const keywordListingsMaxKeys = 250

// keywordListingsRecentTime is the age of a keyword record up to which its listing is reported first. A peer repeats the announce of a keyword every 12 hours;
// the hour on top is the tolerance for the clock of the peer.
const keywordListingsRecentTime = 13 * time.Hour

// keywordListing is one keyword listing: a peer that announced a keyword.
type keywordListing struct {
	record     protocol.KeywordRecord // Keyword record, signed by the announcing peer
	peerPublic *protocol.PeerRecord   // Peer record of the announcing peer to share over a connection that is not local. Nil if it has no address to share over it.
	peerLocal  *protocol.PeerRecord   // Peer record of the announcing peer to share over a local connection.
}

// keywordListings are the keyword listings by the key of the keyword and the Peer ID of the announcing peer.
type keywordListings struct {
	sync.RWMutex
	keys map[[protocol.HashSize]byte]map[[ed25519.PublicKeySize]byte]*keywordListing
}

// keywordListingAdd keeps the keyword record of a C_STORE_KEYWORD request from the peer as keyword listing. The record must be valid.
// The addresses of the peer are those to share at this time, one per family. A peer without an address to share is not listed.
// A keyword listing of the peer for the same key is replaced, unless its record is newer.
// A key holds at most 512 keyword listings and at most 250 keys are held: the record of a further peer or of a further key is ignored.
func (peer *PeerInfo) keywordListingAdd(record *protocol.KeywordRecord) {
	listing := &keywordListing{
		record:     *record,
		peerPublic: peer.peer2Record(false, true, true, respondAddressesMaxDHTC),
		peerLocal:  peer.peer2Record(true, true, true, respondAddressesMaxDHTC),
	}
	if listing.peerPublic == nil && listing.peerLocal == nil {
		return
	}

	listings := &peer.Backend.keywords
	listings.Lock()
	defer listings.Unlock()

	if listings.keys == nil {
		listings.keys = make(map[[protocol.HashSize]byte]map[[ed25519.PublicKeySize]byte]*keywordListing)
	}

	peerKey := publicKey2Array(peer.PublicKey)
	announcing := listings.keys[record.Key]

	if existing := announcing[peerKey]; existing != nil {
		if existing.record.Time <= record.Time {
			announcing[peerKey] = listing
		}
		return
	}

	if announcing == nil {
		if len(listings.keys) >= keywordListingsMaxKeys {
			return
		}

		announcing = make(map[[ed25519.PublicKeySize]byte]*keywordListing)
		listings.keys[record.Key] = announcing
	} else if len(announcing) >= keywordListingsMaxPerKey {
		return
	}

	announcing[peerKey] = listing
}

// keywordListingsAnnouncing returns the peers listed as having announced the keyword of the key as announcing peer records, at most limit. They are picked at random
// among the keyword listings whose record is at most 13 hours old at the time now, then at random among the other ones.
// A keyword listing whose record is no longer valid at the time now is left out, and so is a keyword listing of the requester.
// allowLocal, allowIPv4 and allowIPv6 specify the addresses that may be shared with the requester.
func (backend *Backend) keywordListingsAnnouncing(key []byte, requesterPublicKey ed25519.PublicKey, allowLocal, allowIPv4, allowIPv6 bool, limit int, now time.Time) (announcing []protocol.AnnouncingPeer) {
	var recent, older []*keywordListing
	recentThreshold := now.Add(-keywordListingsRecentTime)
	requesterKey := publicKey2Array(requesterPublicKey)

	var keywordKey [protocol.HashSize]byte
	copy(keywordKey[:], key)

	backend.keywords.RLock()
	for peerKey, listing := range backend.keywords.keys[keywordKey] {
		if peerKey == requesterKey || !protocol.KeywordRecordTimeValid(listing.record.Time, now) {
			continue
		}

		if time.Unix(int64(listing.record.Time), 0).Before(recentThreshold) {
			older = append(older, listing)
		} else {
			recent = append(recent, listing)
		}
	}
	backend.keywords.RUnlock()

	rand.Shuffle(len(recent), func(i, j int) {
		recent[i], recent[j] = recent[j], recent[i]
	})
	rand.Shuffle(len(older), func(i, j int) {
		older[i], older[j] = older[j], older[i]
	})

	for _, listing := range append(recent, older...) {
		if len(announcing) >= limit {
			break
		}

		if peerRecord := listedPeerRecord(listing.peerPublic, listing.peerLocal, allowLocal, allowIPv4, allowIPv6); peerRecord != nil {
			announcing = append(announcing, protocol.AnnouncingPeer{PeerRecord: *peerRecord, KeywordRecord: listing.record})
		}
	}

	return announcing
}

// keywordListingsRemoveExpired removes the keyword listings whose record is no longer valid at the time now.
func (backend *Backend) keywordListingsRemoveExpired(now time.Time) {
	backend.keywords.Lock()
	defer backend.keywords.Unlock()

	for keywordKey, announcing := range backend.keywords.keys {
		for peerKey, listing := range announcing {
			if !protocol.KeywordRecordTimeValid(listing.record.Time, now) {
				delete(announcing, peerKey)
			}
		}

		if len(announcing) == 0 {
			delete(backend.keywords.keys, keywordKey)
		}
	}
}
