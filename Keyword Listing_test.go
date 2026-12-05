/*
File Name:  Keyword Listing_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// testKeywordRecord returns a keyword record of the key with the block numbers, signed by the key.
func testKeywordRecord(t *testing.T, privateKey ed25519.PrivateKey, key []byte, version uint64, recordTime time.Time, blocks ...uint64) (record protocol.KeywordRecord) {
	t.Helper()

	record, err := protocol.KeywordRecordSign(privateKey, key, version, uint32(recordTime.Unix()), blocks)
	if err != nil {
		t.Fatal(err)
	}

	return record
}

// storeKeyword lets the backend handle a C_STORE_KEYWORD request of the peer with one keyword record, signed by the peer.
func (storing *testStoringPeer) storeKeyword(t *testing.T, key []byte, version uint64, recordTime time.Time, blocks ...uint64) {
	t.Helper()

	announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}}
	announcement.StoreKeyword = []protocol.KeywordRecord{testKeywordRecord(t, storing.privateKey, key, version, recordTime, blocks...)}

	storing.peer.cmdAnouncement(announcement, nil)
}

// testKeywordListingsCount returns the count of keys with a keyword listing and the count of keyword listings.
func testKeywordListingsCount(backend *Backend) (keys, listings int) {
	backend.keywords.RLock()
	defer backend.keywords.RUnlock()

	for _, announcing := range backend.keywords.keys {
		listings += len(announcing)
	}

	return len(backend.keywords.keys), listings
}

// TestKeywordListingAdd checks which store requests are kept as keyword listing: a valid keyword record of a peer that has an address to share.
// A later record of the same peer for the same key replaces the keyword listing, an earlier one does not.
func TestKeywordListingAdd(t *testing.T) {
	backend := testListingBackend(t, 0)
	now := time.Now()

	key1, key2 := protocol.KeywordKey("bitcoin"), protocol.KeywordKey("pdf")
	requester, _, _ := ed25519.GenerateKey(rand.Reader)

	peerA := testStoringPeerNew(t, backend, "203.0.113.1")
	peerB := testStoringPeerNew(t, backend, "203.0.113.2")
	peerNoAddress := testStoringPeerNew(t, backend)
	peerLoopback := testStoringPeerNew(t, backend, "127.0.0.1")

	// listed returns the announcing peers listed for the key as "peer:first block number", sorted.
	listed := func(key []byte) string {
		var result []string
		for _, announcing := range backend.keywordListingsAnnouncing(key, requester, false, true, true, 10, now) {
			name := "?"
			switch {
			case announcing.PublicKey.Equal(peerA.peer.PublicKey):
				name = "A"
			case announcing.PublicKey.Equal(peerB.peer.PublicKey):
				name = "B"
			}
			if !bytes.Equal(announcing.Key[:], key) || !protocol.KeywordRecordValid(announcing.PublicKey, &announcing.KeywordRecord, now) {
				name += "(invalid)"
			}
			result = append(result, name+":"+string(rune('0'+announcing.BlockNumbers()[0])))
		}
		sort.Strings(result)
		return strings.Join(result, " ")
	}

	check := func(name string, key []byte, expected string) {
		t.Helper()
		if got := listed(key); got != expected {
			t.Fatalf("%s: listed '%s', expected '%s'", name, got, expected)
		}
	}

	check("no store request", key1, "")

	peerA.storeKeyword(t, key1, 1, now.Add(-time.Hour), 1)
	check("valid record", key1, "A:1")
	check("valid record, other key", key2, "")

	peerA.storeKeyword(t, key1, 1, now.Add(-30*time.Minute), 2, 9)
	check("later record of the same peer", key1, "A:2")

	peerA.storeKeyword(t, key1, 1, now.Add(-45*time.Minute), 3)
	check("earlier record of the same peer", key1, "A:2")

	peerA.storeKeyword(t, key1, 2, now.Add(-30*time.Minute), 4)
	check("record of the same peer with the same time", key1, "A:4")

	peerB.storeKeyword(t, key1, 1, now.Add(-10*time.Minute), 5, 6, 7, 8, 9)
	check("record of a second peer", key1, "A:4 B:5")

	peerB.storeKeyword(t, key2, 7, now, 6)
	check("second key", key2, "B:6")
	check("first key unchanged", key1, "A:4 B:5")

	// Records that are not valid, and peers without an address to share.
	peerA.storeKeyword(t, key2, 1, now.Add(-25*time.Hour), 7)
	peerA.storeKeyword(t, key2, 1, now.Add(2*time.Hour), 7)
	peerNoAddress.storeKeyword(t, key2, 1, now, 7)
	peerLoopback.storeKeyword(t, key2, 1, now, 7)

	announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}}
	unsigned := protocol.KeywordRecord{Version: 1, Time: uint32(now.Unix()), CountByte: 1, Blocks: [7]uint64{7}}
	copy(unsigned.Key[:], key2)
	announcement.StoreKeyword = []protocol.KeywordRecord{unsigned, testKeywordRecord(t, peerB.privateKey, key2, 1, now, 7)}
	peerA.peer.cmdAnouncement(announcement, nil)

	check("records not kept", key2, "B:6")

	if keys, listings := testKeywordListingsCount(backend); keys != 2 || listings != 3 {
		t.Fatalf("%d keys with %d keyword listings, expected 2 with 3", keys, listings)
	}
}

// TestKeywordListingLimits checks the count of keyword listings that are kept: 512 per key and 250 keys.
// The record of a further peer or of a further key is ignored; the record of a peer that is listed for the key replaces its keyword listing.
func TestKeywordListingLimits(t *testing.T) {
	backend := testListingBackend(t, 0)
	now := time.Now()
	requester, _, _ := ed25519.GenerateKey(rand.Reader)

	keyword := func(n int) []byte {
		return protocol.HashData([]byte{byte(n), byte(n >> 8)})
	}

	// add keeps a keyword record of the peer for the key with the block number.
	add := func(peer *PeerInfo, key []byte, recordTime time.Time, block uint64) {
		record := protocol.KeywordRecord{Version: 1, Time: uint32(recordTime.Unix()), CountByte: 1, Blocks: [7]uint64{block}}
		copy(record.Key[:], key)
		peer.keywordListingAdd(&record)
	}

	check := func(name string, expectedKeys, expectedListings int) {
		t.Helper()
		if keys, listings := testKeywordListingsCount(backend); keys != expectedKeys || listings != expectedListings {
			t.Fatalf("%s: %d keys with %d keyword listings, expected %d with %d", name, keys, listings, expectedKeys, expectedListings)
		}
	}

	// block returns the block number of the keyword listing of the peer for the key, 0 if there is none.
	block := func(peer *PeerInfo, key []byte) uint64 {
		for _, announcing := range backend.keywordListingsAnnouncing(key, requester, false, true, true, 1000, now.Add(time.Hour)) {
			if announcing.PublicKey.Equal(peer.PublicKey) {
				return announcing.BlockNumbers()[0]
			}
		}
		return 0
	}

	// 512 peers for the first key
	var peers []*PeerInfo
	for n := 0; n < 512; n++ {
		peers = append(peers, testPeerConnections(t, backend, "203.0.113.1"))
		add(peers[n], keyword(0), now, 1)
	}
	check("512 peers for a key", 1, 512)

	further := testPeerConnections(t, backend, "203.0.113.2")
	add(further, keyword(0), now, 1)
	check("further peer for a key with 512", 1, 512)
	if block(further, keyword(0)) != 0 {
		t.Fatal("further peer for a key with 512 is listed")
	}

	add(peers[0], keyword(0), now.Add(time.Minute), 2)
	add(peers[511], keyword(0), now.Add(time.Minute), 3)
	check("listed peers for a key with 512", 1, 512)
	if block(peers[0], keyword(0)) != 2 || block(peers[511], keyword(0)) != 3 {
		t.Fatal("keyword listing of a listed peer for a key with 512 was not replaced")
	}

	// 250 keys
	for n := 1; n < 250; n++ {
		add(further, keyword(n), now, 1)
	}
	check("250 keys", 250, 512+249)

	add(further, keyword(250), now, 1)
	add(peers[0], keyword(250), now, 1)
	check("further key with 250 keys", 250, 512+249)

	add(peers[0], keyword(249), now, 4)
	check("further peer for a key with 250 keys", 250, 512+250)
	add(further, keyword(249), now.Add(time.Minute), 5)
	check("listed peer for a key with 250 keys", 250, 512+250)
	if block(peers[0], keyword(249)) != 4 || block(further, keyword(249)) != 5 {
		t.Fatal("keyword listings of a key with 250 keys mismatch")
	}

	add(further, keyword(0), now, 1)
	check("further peer for a key with 512, with 250 keys", 250, 512+250)

	// Keyword listings that are removed leave room: the two records of a minute later stay for the first key.
	backend.keywordListingsRemoveExpired(now.Add(24*time.Hour + time.Second))
	check("first records expired", 2, 3)

	add(further, keyword(0), now.Add(2*time.Minute), 6)
	add(further, keyword(250), now.Add(2*time.Minute), 6)
	check("after the first records expired", 3, 5)
}

// TestKeywordListingsAnnouncing checks the announcing peer records returned for a key: for 24 hours after the time of the keyword record,
// at most the limit, without the requester, and with the addresses that may be shared with the requester. The announcing peers are picked at random among the keyword listings.
func TestKeywordListingsAnnouncing(t *testing.T) {
	backend := testListingBackend(t, 0)
	now := time.Now()

	key := protocol.KeywordKey("bitcoin")
	requester, _, _ := ed25519.GenerateKey(rand.Reader)

	peerOld := testStoringPeerNew(t, backend, "203.0.113.1", "2001:db8::1")
	peerNew := testStoringPeerNew(t, backend, "192.168.1.2", "203.0.113.2", "2001:db8::2")
	peerMid := testStoringPeerNew(t, backend, "203.0.113.3")
	peerLocal := testStoringPeerNew(t, backend, "192.168.1.4")

	peerOld.storeKeyword(t, key, 1, now.Add(-3*time.Hour), 1)
	peerNew.storeKeyword(t, key, 1, now.Add(-1*time.Hour), 2, 20)
	peerMid.storeKeyword(t, key, 1, now.Add(-2*time.Hour), 3, 30, 31, 32, 33)
	peerLocal.storeKeyword(t, key, 1, now.Add(-4*time.Hour), 4)

	type address struct {
		block      uint64
		ipv4, ipv6 string
	}

	// check checks the announcing peers returned: their count, and that each is another one of the keyword listings given, with the addresses given.
	check := func(name string, requesterPublicKey ed25519.PublicKey, allowLocal, allowIPv4, allowIPv6 bool, limit int, at time.Time, count int, listings []address) {
		t.Helper()

		announcing := backend.keywordListingsAnnouncing(key, requesterPublicKey, allowLocal, allowIPv4, allowIPv6, limit, at)
		if len(announcing) != count {
			t.Fatalf("%s: %d announcing peers, expected %d", name, len(announcing), count)
		}

		expected := make(map[uint64]address)
		for _, listing := range listings {
			expected[listing.block] = listing
		}

		for n, record := range announcing {
			var ipv4, ipv6 string
			if len(record.IPv4) > 1 || len(record.IPv6) > 1 {
				t.Fatalf("%s: announcing peer %d with %d IPv4 and %d IPv6 addresses", name, n, len(record.IPv4), len(record.IPv6))
			}
			if len(record.IPv4) == 1 {
				ipv4 = record.IPv4[0].IP.String()
			}
			if len(record.IPv6) == 1 {
				ipv6 = record.IPv6[0].IP.String()
			}

			block := record.BlockNumbers()[0]
			listing, ok := expected[block]
			if !ok {
				t.Fatalf("%s: announcing peer %d of block %d is not expected, or returned twice", name, n, block)
			}
			delete(expected, block)

			if ipv4 != listing.ipv4 || ipv6 != listing.ipv6 {
				t.Fatalf("%s: announcing peer %d of block %d with addresses '%s' '%s', expected '%s' '%s'", name, n, block, ipv4, ipv6, listing.ipv4, listing.ipv6)
			}
			if !protocol.KeywordRecordValid(record.PublicKey, &record.KeywordRecord, at) {
				t.Fatalf("%s: keyword record of announcing peer %d is not valid", name, n)
			}
		}
	}

	listingOld := address{1, "203.0.113.1", "2001:db8::1"}
	listingNew := address{2, "203.0.113.2", "2001:db8::2"}
	listingMid := address{3, "203.0.113.3", ""}
	public := []address{listingOld, listingNew, listingMid}

	// A peer that is only known by a local address is not shared over a connection that is not local.
	check("all", requester, false, true, true, 10, now, 3, public)
	check("limit 2", requester, false, true, true, 2, now, 2, public)
	check("limit 1", requester, false, true, true, 1, now, 1, public)
	check("limit 0", requester, false, true, true, 0, now, 0, nil)
	if announcing := backend.keywordListingsAnnouncing(protocol.KeywordKey("other"), requester, false, true, true, 10, now); len(announcing) != 0 {
		t.Fatalf("key without keyword listing: %d announcing peers", len(announcing))
	}

	// Over a local connection the local address is shared in preference.
	check("local", requester, true, true, true, 10, now, 4, []address{{2, "192.168.1.2", "2001:db8::2"}, listingMid, listingOld, {4, "192.168.1.4", ""}})

	// Only addresses of the IP versions the requester listens on. An announcing peer without such an address is left out and does not count towards the limit.
	check("IPv4 only", requester, false, true, false, 10, now, 3, []address{{2, "203.0.113.2", ""}, {3, "203.0.113.3", ""}, {1, "203.0.113.1", ""}})
	check("IPv6 only", requester, false, false, true, 2, now, 2, []address{{2, "", "2001:db8::2"}, {1, "", "2001:db8::1"}})

	// The requester is not reported to itself.
	check("requester is listed", peerNew.peer.PublicKey, false, true, true, 10, now, 2, []address{listingMid, listingOld})

	// Every keyword listing is picked about as often as every other one: with a limit of 1, each of the 3 about 200 times in 600 answers.
	picked := make(map[uint64]int)
	for n := 0; n < 600; n++ {
		announcing := backend.keywordListingsAnnouncing(key, requester, false, true, true, 1, now)
		if len(announcing) != 1 {
			t.Fatalf("random pick: %d announcing peers, expected 1", len(announcing))
		}
		picked[announcing[0].BlockNumbers()[0]]++
	}
	for _, listing := range public {
		if picked[listing.block] < 130 || picked[listing.block] > 270 {
			t.Fatalf("random pick: the keyword listing of block %d was picked %d times in 600 answers, expected about 200", listing.block, picked[listing.block])
		}
	}

	// A keyword listing is reported for 24 hours after the time of its keyword record.
	timeOld := time.Unix(now.Add(-3*time.Hour).Unix(), 0)
	check("24 hours after the oldest record", requester, false, true, true, 10, timeOld.Add(24*time.Hour), 3, public)
	check("24 hours and 1 second after the oldest record", requester, false, true, true, 10, timeOld.Add(24*time.Hour+time.Second), 2, []address{listingNew, listingMid})
	check("26 hours later", requester, false, true, true, 10, now.Add(26*time.Hour), 0, nil)

	// Keyword listings that are no longer valid are removed.
	if keys, listings := testKeywordListingsCount(backend); keys != 1 || listings != 4 {
		t.Fatalf("%d keys with %d keyword listings, expected 1 with 4", keys, listings)
	}

	backend.keywordListingsRemoveExpired(timeOld.Add(24 * time.Hour))
	if keys, listings := testKeywordListingsCount(backend); keys != 1 || listings != 3 {
		t.Fatalf("24 hours after the oldest record: %d keys with %d keyword listings, expected 1 with 3", keys, listings)
	}

	backend.keywordListingsRemoveExpired(timeOld.Add(24*time.Hour + time.Second))
	if keys, listings := testKeywordListingsCount(backend); keys != 1 || listings != 2 {
		t.Fatalf("24 hours and 1 second after the oldest record: %d keys with %d keyword listings, expected 1 with 2", keys, listings)
	}

	backend.keywordListingsRemoveExpired(now.Add(26 * time.Hour))
	if keys, listings := testKeywordListingsCount(backend); keys != 0 || listings != 0 {
		t.Fatalf("26 hours later: %d keys with %d keyword listings, expected none", keys, listings)
	}
}

// TestKeywordListingsAnnouncingRecent checks that the keyword listings whose record is at most 13 hours old are reported first, picked at random,
// and that the other keyword listings follow, picked at random.
func TestKeywordListingsAnnouncingRecent(t *testing.T) {
	backend := testListingBackend(t, 0)
	now := time.Unix(time.Now().Unix(), 0)

	key, keyOlder := protocol.KeywordKey("bitcoin"), protocol.KeywordKey("pdf")
	requester, _, _ := ed25519.GenerateKey(rand.Reader)

	// The block number names the keyword listing: 1 and 2 are recent, 3 to 5 are older.
	for block, age := range map[uint64]time.Duration{1: time.Hour, 2: 13 * time.Hour, 3: 13*time.Hour + time.Second, 4: 20 * time.Hour, 5: 24 * time.Hour} {
		testStoringPeerNew(t, backend, "203.0.113.1").storeKeyword(t, key, 1, now.Add(-age), block)
	}
	for block, age := range map[uint64]time.Duration{6: 14 * time.Hour, 7: 20 * time.Hour} {
		testStoringPeerNew(t, backend, "203.0.113.1").storeKeyword(t, keyOlder, 1, now.Add(-age), block)
	}

	// pick returns how often each keyword listing was reported in 600 answers, by its block number, at each place of the answer. Each answer has count announcing peers.
	pick := func(name string, keywordKey []byte, limit, count int) (picked []map[uint64]int) {
		t.Helper()

		picked = make([]map[uint64]int, count)
		for n := range picked {
			picked[n] = make(map[uint64]int)
		}

		for n := 0; n < 600; n++ {
			announcing := backend.keywordListingsAnnouncing(keywordKey, requester, false, true, true, limit, now)
			if len(announcing) != count {
				t.Fatalf("%s: %d announcing peers, expected %d", name, len(announcing), count)
			}
			for place, record := range announcing {
				picked[place][record.BlockNumbers()[0]]++
			}
		}

		return picked
	}

	// expect checks that the keyword listings given were reported about equally often and no other one was reported: together in all 600 answers.
	expect := func(name string, picked map[uint64]int, blocks ...uint64) {
		t.Helper()

		total := 0
		for _, block := range blocks {
			if share := 600 / len(blocks); picked[block] < share-75 || picked[block] > share+75 {
				t.Fatalf("%s: the keyword listing of block %d was reported %d times in 600 answers, expected about %d", name, block, picked[block], share)
			}
			total += picked[block]
		}
		if total != 600 || len(picked) != len(blocks) {
			t.Fatalf("%s: unexpected keyword listings reported: %v", name, picked)
		}
	}

	picked := pick("limit 1", key, 1, 1)
	expect("limit 1", picked[0], 1, 2)

	picked = pick("limit 3", key, 3, 3)
	expect("limit 3, first", picked[0], 1, 2)
	expect("limit 3, second", picked[1], 1, 2)
	expect("limit 3, third", picked[2], 3, 4, 5)

	picked = pick("limit 10", key, 10, 5)
	expect("limit 10, second", picked[1], 1, 2)
	expect("limit 10, third", picked[2], 3, 4, 5)
	expect("limit 10, fifth", picked[4], 3, 4, 5)

	// Without a recent keyword listing the older ones are reported.
	picked = pick("older keyword listings only, limit 1", keyOlder, 1, 1)
	expect("older keyword listings only, limit 1", picked[0], 6, 7)
}

// TestAnnouncementResponseKeyword checks the response to C_FIND_KEYWORD: the announcing peers of the keyword listings, at most as many as the limit of the request,
// spread over response records of 6. A key without keyword listing is answered with no announcing peer and the last result flag.
func TestAnnouncementResponseKeyword(t *testing.T) {
	backend := testListingBackend(t, 1)
	now := time.Now()

	keyMany, keyFew, keyUnknown := protocol.KeywordKey("bitcoin"), protocol.KeywordKey("pdf"), protocol.KeywordKey("unknown")

	for n := 0; n < 300; n++ {
		peer := testStoringPeerNew(t, backend, "203.0.113.1", "2001:db8::1")
		peer.storeKeyword(t, keyMany, 1, now, 1, 2, 3, 4, 5)
		if n < 3 {
			peer.storeKeyword(t, keyFew, 1, now, uint64(n+1))
		}

		// A peer in the routing table: C_RESPONSE_KEYWORD carries no peers close to the key.
		if n < 5 {
			backend.nodesDHT.AddNode(&dht.Node{ID: peer.peer.PublicKey, Info: peer.peer})
		}
	}

	var records []protocol.ResponseRecord
	backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, recordsOut []protocol.ResponseRecord) {
		records = recordsOut
	}

	requester := testPeerConnections(t, backend)

	for _, test := range []struct {
		key        []byte
		limit      uint8
		announcing []int // count of announcing peers per response record
	}{
		{keyMany, 1, []int{1}},
		{keyMany, 6, []int{6}},
		{keyMany, 7, []int{6, 1}},
		{keyMany, 20, []int{6, 6, 6, 2}},
		{keyMany, 21, []int{6, 6, 6, 3}},
		{keyMany, 255, append(intsRepeat(6, 42), 3)},
		{keyFew, 2, []int{2}},
		{keyFew, 3, []int{3}},
		{keyFew, 255, []int{3}},
		{keyUnknown, 20, []int{0}},
	} {
		announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Features: 1<<protocol.FeatureIPv4Listen | 1<<protocol.FeatureIPv6Listen}
		announcement.FindKeyword = testFindKeys(test.limit, test.key)

		records = nil
		requester.cmdAnouncement(announcement, nil)

		if len(records) != len(test.announcing) {
			t.Fatalf("limit %d: %d response records, expected %d", test.limit, len(records), len(test.announcing))
		}

		announcing := make(map[[ed25519.PublicKeySize]byte]struct{})
		count := 0
		for n, record := range records {
			if record.Type != protocol.ResponseCKeyword || !bytes.Equal(record.Key, test.key) || len(record.Announcing) != test.announcing[n] || len(record.Closest) != 0 || len(record.Storing) != 0 || record.IsLast != (n == len(records)-1) {
				t.Fatalf("limit %d: record %d of type %d with %d announcing peers, last %t, expected %d announcing peers", test.limit, n, record.Type, len(record.Announcing), record.IsLast, test.announcing[n])
			}
			for _, peer := range record.Announcing {
				announcing[publicKey2Array(peer.PublicKey)] = struct{}{}
				count++
			}
		}

		// Each announcing peer is reported once.
		if count > int(test.limit) || len(announcing) != count {
			t.Fatalf("limit %d: %d announcing peers, %d different ones", test.limit, count, len(announcing))
		}

		// The response encodes into packets within 1232 bytes, one per response record, and decodes. Each keyword record is valid, each peer record has one address per family.
		packets, err := protocol.EncodeResponse(false, records, 0, 0, 0, "")
		if err != nil || len(packets) != len(records) {
			t.Fatalf("limit %d: encoding the response: %d packets (%v)", test.limit, len(packets), err)
		}

		decoded := 0
		for n, packet := range packets {
			if size := len(packet) + protocol.PacketLengthMin; size > 1232 {
				t.Fatalf("limit %d: packet %d of %d bytes", test.limit, n, size)
			}

			response, err := protocol.DecodeResponse(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Command: protocol.CommandResponse, Payload: packet}})
			if err != nil {
				t.Fatalf("limit %d: decoding the response: %v", test.limit, err)
			}
			for _, record := range response.Records {
				for _, peer := range record.Announcing {
					if !protocol.KeywordRecordValid(peer.PublicKey, &peer.KeywordRecord, now) || len(peer.IPv4) != 1 || len(peer.IPv6) != 1 {
						t.Fatalf("limit %d: announcing peer with a keyword record that is not valid, or with %d IPv4 and %d IPv6 addresses", test.limit, len(peer.IPv4), len(peer.IPv6))
					}
					decoded++
				}
			}
		}
		if decoded != count {
			t.Fatalf("limit %d: %d announcing peers decoded, expected %d", test.limit, decoded, count)
		}
	}

	// A requester that listens on IPv4 only is given the IPv4 address.
	announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Features: 1 << protocol.FeatureIPv4Listen}
	announcement.FindKeyword = testFindKeys(2, keyFew)
	requester.cmdAnouncement(announcement, nil)
	if len(records) != 1 || len(records[0].Announcing) != 2 || len(records[0].Announcing[0].IPv4) != 1 || len(records[0].Announcing[0].IPv6) != 0 || !records[0].Announcing[0].IPv4[0].IP.Equal(net.ParseIP("203.0.113.1")) {
		t.Fatalf("requester that listens on IPv4 only: records mismatch: %+v", records)
	}

	// At most 20 keys are answered per announcement, across A_FIND_PEER, B_FIND_BLOCKCHAIN and C_FIND_KEYWORD.
	announcement = &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Features: 1 << protocol.FeatureIPv4Listen}
	for n := 0; n < 15; n++ {
		announcement.FindPeer = append(announcement.FindPeer, testFindKeys(1, keyMany)...)
		announcement.FindKeyword = append(announcement.FindKeyword, testFindKeys(1, keyMany)...)
	}
	requester.cmdAnouncement(announcement, nil)

	countKeyword := 0
	for _, record := range records {
		if record.Type == protocol.ResponseCKeyword {
			countKeyword++
		}
	}
	if len(records) != 20 || countKeyword != 5 {
		t.Fatalf("15 keys of A_FIND_PEER and 15 of C_FIND_KEYWORD: %d response records, %d of C_RESPONSE_KEYWORD, expected 20 and 5", len(records), countKeyword)
	}
}

// intsRepeat returns a list of count times the value.
func intsRepeat(value, count int) (list []int) {
	for n := 0; n < count; n++ {
		list = append(list, value)
	}
	return list
}

// TestStoreKeywordValid checks which keyword records of a C_STORE_KEYWORD request are handled: those signed by the sender with 1 to 5 block numbers and a time that is valid.
// An announcement whose only requests are store requests is not answered.
func TestStoreKeywordValid(t *testing.T) {
	backend := testListingBackend(t, 0)

	var handled []*protocol.KeywordRecord
	finds, responses := 0, 0
	backend.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {
		switch RequestType {
		case protocol.RequestCStoreKeyword:
			if record := Info.(*protocol.KeywordRecord); bytes.Equal(Key, record.Key[:]) {
				handled = append(handled, record)
			}
		case protocol.RequestCFindKeyword:
			finds++
		}
	}
	backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, recordsOut []protocol.ResponseRecord) {
		responses++
	}

	sender := testStoringPeerNew(t, backend, "203.0.113.1")
	_, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)

	now := time.Now()
	key := protocol.KeywordKey("bitcoin")

	changedBlock := testKeywordRecord(t, sender.privateKey, key, 1, now, 4)
	changedBlock.Blocks[0]++

	// A record with the count 6, signed by the sender.
	count6 := protocol.KeywordRecord{Version: 1, Time: uint32(now.Unix()), CountByte: 6, Blocks: [7]uint64{5, 5, 5, 5, 5, 5}}
	copy(count6.Key[:], key)
	signed := append([]byte("C_STORE_KEYWORD"), key...)
	signed = append(signed, 1, 0, 0, 0, 0, 0, 0, 0)
	signed = append(signed, byte(count6.Time), byte(count6.Time>>8), byte(count6.Time>>16), byte(count6.Time>>24), 6)
	for n := 0; n < 6; n++ {
		signed = append(signed, 5, 0, 0, 0, 0, 0, 0, 0)
	}
	copy(count6.Signature[:], ed25519.Sign(sender.privateKey, signed))
	if !ed25519.Verify(sender.peer.PublicKey, signed, count6.Signature[:]) {
		t.Fatal("signature of the record with the count 6 does not verify")
	}

	announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}}
	announcement.StoreKeyword = []protocol.KeywordRecord{
		testKeywordRecord(t, sender.privateKey, key, 1, now, 1),                    // valid
		testKeywordRecord(t, otherPrivateKey, key, 1, now, 2),                      // signed by another peer
		{Version: 1, Time: uint32(now.Unix()), CountByte: 1, Blocks: [7]uint64{3}}, // without signature
		changedBlock, // block number changed after signing
		count6,       // 6 block numbers
		testKeywordRecord(t, sender.privateKey, key, 1, now.Add(-25*time.Hour), 6),                  // 25 hours in the past
		testKeywordRecord(t, sender.privateKey, key, 1, now.Add(2*time.Hour), 7),                    // 2 hours in the future
		testKeywordRecord(t, sender.privateKey, key, 1, now.Add(-23*time.Hour), 8),                  // valid, 23 hours in the past
		testKeywordRecord(t, sender.privateKey, key, 1, now.Add(30*time.Minute), 9, 10, 11, 12, 13), // valid, 30 minutes in the future
	}

	sender.peer.cmdAnouncement(announcement, nil)

	if len(handled) != 3 || handled[0].Blocks[0] != 1 || handled[1].Blocks[0] != 8 || handled[2].Blocks[0] != 9 {
		blocks := []uint64{}
		for _, record := range handled {
			blocks = append(blocks, record.Blocks[0])
		}
		t.Fatalf("keyword records handled: first block numbers %v, expected 1, 8 and 9", blocks)
	}
	if responses != 0 {
		t.Fatalf("%d Responses to an announcement whose only requests are store requests", responses)
	}

	// With a find request the announcement is answered. C_FIND_KEYWORD with the limit 0 is not answered.
	// The sender has no connection: its Responses are not sent.
	sender = testStoringPeerNew(t, backend)
	valid := testKeywordRecord(t, sender.privateKey, key, 1, now, 1)
	blockchainRecord := protocol.BlockchainStore{PublicKey: sender.peer.PublicKey, Version: 1, Height: 1, Time: uint32(now.Unix())}
	blockchainRecord.Signature = protocol.BlockchainRecordSign(sender.privateKey, blockchainRecord.PublicKey, blockchainRecord.Version, blockchainRecord.Height, blockchainRecord.Time)

	for _, test := range []struct {
		name      string
		requests  protocol.Requests
		responses int
		finds     int
	}{
		{"C_STORE_KEYWORD with a record that is not valid", protocol.Requests{StoreKeyword: []protocol.KeywordRecord{changedBlock}}, 0, 0},
		{"C_STORE_KEYWORD and B_STORE_BLOCKCHAIN", protocol.Requests{StoreKeyword: []protocol.KeywordRecord{valid}, StoreBlockchain: []protocol.BlockchainStore{blockchainRecord}}, 0, 0},
		{"C_STORE_KEYWORD and A_FIND_SELF", protocol.Requests{StoreKeyword: []protocol.KeywordRecord{valid}, FindSelf: 5}, 1, 0},
		{"C_STORE_KEYWORD and C_FIND_KEYWORD", protocol.Requests{StoreKeyword: []protocol.KeywordRecord{valid}, FindKeyword: testFindKeys(5, key)}, 1, 1},
		{"B_STORE_BLOCKCHAIN and C_FIND_KEYWORD", protocol.Requests{StoreBlockchain: []protocol.BlockchainStore{blockchainRecord}, FindKeyword: testFindKeys(5, key)}, 1, 1},
		{"C_FIND_KEYWORD", protocol.Requests{FindKeyword: testFindKeys(5, key)}, 1, 1},
		{"C_FIND_KEYWORD, limit 0", protocol.Requests{FindKeyword: testFindKeys(0, key)}, 1, 0},
		{"C_STORE_KEYWORD and C_FIND_KEYWORD, limit 0", protocol.Requests{StoreKeyword: []protocol.KeywordRecord{valid}, FindKeyword: testFindKeys(0, key)}, 0, 0},
	} {
		// The announcement is handled as it is decoded from the packet.
		payload := protocol.EncodeAnnouncement(false, &test.requests, 1<<protocol.FeatureIPv4Listen, 0, 0, "")[0]
		announcement, err := protocol.DecodeAnnouncement(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Command: protocol.CommandAnnouncement, Payload: payload}})
		if err != nil {
			t.Fatalf("%s: decoding the announcement: %v", test.name, err)
		}

		responses, finds = 0, 0
		sender.peer.cmdAnouncement(announcement, nil)

		if responses != test.responses || finds != test.finds {
			t.Errorf("%s: %d Responses, %d find requests handled, expected %d and %d", test.name, responses, finds, test.responses, test.finds)
		}
	}
}

// TestStoreKeywordEmbedded checks that a C_STORE_KEYWORD request in an Announcement that arrives in a Traverse or Relay message is ignored:
// it is not handled and not kept as keyword listing. Another request of the same Announcement is answered.
// The same store request received from a peer with a connection is handled and kept.
func TestStoreKeywordEmbedded(t *testing.T) {
	backend, network := testBackendLoopback(t)
	testRootPeers(t)

	handled, responses := 0, 0
	backend.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {
		if RequestType == protocol.RequestCStoreKeyword {
			handled++
		}
	}
	backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, records []protocol.ResponseRecord) {
		responses++
	}

	// The relay is in the peer list, connected via a local connection.
	relay, _, _ := testPeerSocket(t, backend, network)

	senderPublicKey, senderPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	senderKeyPair := testKeyPair(t, senderPrivateKey)

	record := testKeywordRecord(t, senderPrivateKey, protocol.KeywordKey("bitcoin"), 1, time.Now(), 1)

	check := func(name string, expectedHandled, expectedListings, expectedResponses int) {
		t.Helper()

		if _, listings := testKeywordListingsCount(backend); handled != expectedHandled || listings != expectedListings || responses != expectedResponses {
			t.Errorf("%s: %d store requests handled, %d keyword listings, %d Responses, expected %d, %d and %d", name, handled, listings, responses, expectedHandled, expectedListings, expectedResponses)
		}
		handled, responses = 0, 0
	}

	for _, test := range []struct {
		name              string
		findSelf          uint8
		expectedResponses int
	}{
		{"store request", 0, 0},
		{"store request and A_FIND_SELF", 5, 1},
	} {
		requests := &protocol.Requests{FindSelf: test.findSelf, StoreKeyword: []protocol.KeywordRecord{record}}
		announcement := protocol.EncodeAnnouncement(false, requests, 1<<protocol.FeatureIPv4Listen, 1, 1, "")[0]

		// The Relay message as the relay forwards it.
		msgRelay := testRelay(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, senderPublicKey, relay.PublicKey, protocol.CommandAnnouncement, 777, announcement)
		relay.cmdRelay(testForwarded(msgRelay))
		check(test.name+" in a Relay message", 0, 0, test.expectedResponses)

		// The Traverse message as the relay forwards it. The address of the original sender is a local one, which is used since the message is received via a local connection.
		msgTraverse := testTraverse(t, senderKeyPair, backend.peerPublicKey, relay.PublicKey, relay.PublicKey, protocol.CommandAnnouncement, announcement)
		msgTraverse.IPv4, msgTraverse.PortIPv4 = net.ParseIP("10.0.0.7").To4(), 1001
		relay.cmdTraverseReceive(msgTraverse, relay.connectionLatest)
		check(test.name+" in a Traverse message", 0, 0, test.expectedResponses)
	}

	// The same store request from a peer with a connection.
	sender := testPeerConnections(t, backend, "1.2.3.4")
	sender.PublicKey = senderPublicKey
	sender.cmdAnouncement(&protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Requests: protocol.Requests{StoreKeyword: []protocol.KeywordRecord{record}}}, nil)
	check("store request from a peer with a connection", 1, 1, 0)
}
