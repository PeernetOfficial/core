/*
File Name:  Keyword Announce_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// testAddFiles adds one block with a file record for each name to the blockchain of the backend. It returns the IDs of the file records.
func testAddFiles(t *testing.T, backend *Backend, names ...string) (ids []uuid.UUID) {
	t.Helper()

	var files []blockchain.BlockRecordFile
	for _, name := range names {
		file := blockchain.BlockRecordFile{Hash: make([]byte, protocol.HashSize), ID: uuid.New(), Tags: []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, name)}}
		rand.Read(file.Hash)

		files = append(files, file)
		ids = append(ids, file.ID)
	}

	_, heightBefore, _ := backend.UserBlockchain.Header()
	if height, _, status := backend.UserBlockchain.AddFiles(files); status != blockchain.StatusOK || height != heightBefore+1 {
		t.Fatalf("adding files: status %d, height %d", status, height)
	}

	return ids
}

// testKeywordsOwn returns the keywords that the backend announces as "keyword:block numbers", in the order they are announced.
func testKeywordsOwn(backend *Backend) string {
	backend.keywordsOwn.RLock()
	defer backend.keywordsOwn.RUnlock()

	var result []string
	for _, own := range backend.keywordsOwn.list {
		result = append(result, own.keyword+":"+strings.Trim(strings.ReplaceAll(fmt.Sprint(own.blocks), " ", ","), "[]"))
	}

	return strings.Join(result, " ")
}

// TestKeywordsOfName checks the keywords of a name that are announced: its 5 longest keywords by the count of code points, the longest first,
// of keywords of the same length the one that comes first in the name first.
func TestKeywordsOfName(t *testing.T) {
	for _, test := range []struct {
		name     string
		expected string
	}{
		{"The test is a great Bitcoin.pdf", "bitcoin great test the pdf"},
		{"Bitcoin.pdf", "bitcoin pdf"},
		{"", ""},
		{"...", ""},
		{"a bb ccc dddd eeeee ffffff", "ffffff eeeee dddd ccc bb"},
		{"ffffff eeeee dddd ccc bb a", "ffffff eeeee dddd ccc bb"},
		{"ccc bbb aaa dd fff eee", "ccc bbb aaa fff eee"},
		{"aa bb cc dd ee ff", "aa bb cc dd ee"},
		{"a A a bb BB", "bb a"},
		{"x1 x2 x3 x4 x5 x1 longer", "longer x1 x2 x3 x4"},
		// 6 code points in 12 bytes, and 8 code points in 8 bytes
		{"\u043f\u0440\u0438\u0432\u0435\u0442 abcdefgh", "abcdefgh \u043f\u0440\u0438\u0432\u0435\u0442"},
	} {
		if keywords := strings.Join(keywordsOfName(test.name), " "); keywords != test.expected {
			t.Errorf("keywords of '%s': '%s', expected '%s'", test.name, keywords, test.expected)
		}
	}

	// 40 keywords, every second one is a longer one: the first 5 of the longer ones in the order of the name.
	var name []string
	for n := 1; n <= 20; n++ {
		name = append(name, fmt.Sprintf("x%02d", n), fmt.Sprintf("yy%02d", n))
	}
	if keywords := strings.Join(keywordsOfName(strings.Join(name, " ")), " "); keywords != "yy01 yy02 yy03 yy04 yy05" {
		t.Errorf("keywords of a name with 40 keywords: '%s'", keywords)
	}
}

// TestKeywordsToAnnounce checks the keywords that are announced for the file records of a blockchain: those of the names of the 100 newest file records,
// each with the highest block numbers of the blocks that contain it, at most 5. A block contains a keyword if a name of its file records has it, whichever file record it is.
func TestKeywordsToAnnounce(t *testing.T) {
	list := func(files []keywordFile) string {
		var result []string
		for _, own := range keywordsToAnnounce(files) {
			if !bytes.Equal(own.key[:], protocol.KeywordKey(own.keyword)) {
				t.Fatalf("key of the keyword '%s' mismatch", own.keyword)
			}
			result = append(result, own.keyword+":"+strings.Trim(strings.ReplaceAll(fmt.Sprint(own.blocks), " ", ","), "[]"))
		}
		return strings.Join(result, " ")
	}

	check := func(name string, files []keywordFile, expected string) {
		t.Helper()
		if got := list(files); got != expected {
			t.Fatalf("%s: keywords '%s', expected '%s'", name, got, expected)
		}
	}

	check("no file record", nil, "")
	check("one file record", []keywordFile{{3, "Bitcoin.pdf"}}, "bitcoin:3 pdf:3")

	// The keywords of the newest file record come first. A block with two file records that have the keyword is listed once.
	check("three file records", []keywordFile{{0, "alpha.pdf"}, {2, "beta.pdf"}, {2, "gamma.PDF"}}, "gamma:2 pdf:2,0 beta:2 alpha:0")

	// The 5 highest block numbers.
	var files []keywordFile
	for block := uint64(1); block <= 7; block++ {
		files = append(files, keywordFile{block, "common"})
		check(fmt.Sprintf("%d blocks with the keyword", block), files, "common:"+[]string{"1", "2,1", "3,2,1", "4,3,2,1", "5,4,3,2,1", "6,5,4,3,2", "7,6,5,4,3"}[block-1])
	}

	// A keyword of a name that is not among the 5 longest of that name is not announced for it. The block of that name is listed for the keyword
	// if another name gets the keyword announced.
	files = []keywordFile{{0, "one alpha gamma delta epsilon lambda"}, {1, "two"}}
	check("keyword that is not among the 5 longest", files, "two:1 epsilon:0 lambda:0 alpha:0 gamma:0 delta:0")
	check("keyword that is not among the 5 longest, announced for another name", append(files, keywordFile{2, "one"}), "one:2,0 two:1 epsilon:0 lambda:0 alpha:0 gamma:0 delta:0")

	// The names of the 100 newest file records. The block of an older file record is listed for a keyword that is announced.
	files = nil
	for n := 0; n < 130; n++ {
		files = append(files, keywordFile{uint64(n / 2), fmt.Sprintf("file%03d old%d", n, n/30)})
	}

	var expected []string
	old := map[int]bool{}
	for n := 129; n >= 30; n-- {
		expected = append(expected, fmt.Sprintf("file%03d:%d", n, n/2))
		if !old[n/30] {
			old[n/30] = true

			var blocks []string
			for block := min(n/2, (n/30*30+29)/2); block >= n/30*30/2 && len(blocks) < 5; block-- {
				blocks = append(blocks, fmt.Sprint(block))
			}
			expected = append(expected, fmt.Sprintf("old%d:%s", n/30, strings.Join(blocks, ",")))
		}
	}
	check("130 file records", files, strings.Join(expected, " "))

	if got := list(files); strings.Contains(got, "file029") || strings.Contains(got, "old0") || !strings.Contains(got, "file030:15") || !strings.Contains(got, "old1:29,28,27,26,25") {
		t.Fatalf("130 file records: keywords '%s'", got)
	}

	// The block of the oldest file record is listed for a keyword of the newest one.
	files[0].name = "file129"
	if got := list(files); !strings.HasPrefix(got, "file129:64,0 ") {
		t.Fatalf("130 file records, keyword of the newest one in the oldest one: keywords '%s'", got)
	}
}

// TestKeywordsOwnRefresh checks the keywords that are read from the own blockchain: those of the names of its file records, read again when its version or height changed.
func TestKeywordsOwnRefresh(t *testing.T) {
	backend := testListingBackend(t, 0)

	refresh := func(name, expected string) {
		t.Helper()
		if err := backend.keywordsOwnRefresh(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, height, version := backend.UserBlockchain.Header()
		if got := testKeywordsOwn(backend); got != expected || !backend.keywordsOwn.built || backend.keywordsOwn.height != height || backend.keywordsOwn.version != version {
			t.Fatalf("%s: keywords '%s' of version %d, height %d, expected '%s'", name, got, backend.keywordsOwn.version, backend.keywordsOwn.height, expected)
		}
	}

	refresh("height 0", "")

	// A block without a file record, and a file record without a name.
	testBlockchainAppend(t, backend, 1)
	file := blockchain.BlockRecordFile{Hash: make([]byte, protocol.HashSize), ID: uuid.New(), Tags: []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagFolder, "folder"), blockchain.TagFromText(blockchain.TagDescription, "description")}}
	if _, _, status := backend.UserBlockchain.AddFiles([]blockchain.BlockRecordFile{file}); status != blockchain.StatusOK {
		t.Fatalf("adding file: status %d", status)
	}
	refresh("no file record with a name", "")

	ids := testAddFiles(t, backend, "Bitcoin.pdf", "Whitepaper.pdf")
	refresh("two file records in block 2", "whitepaper:2 pdf:2 bitcoin:2")

	testAddFiles(t, backend, "Pok\u00e9mon bitcoin")
	refresh("file record in block 3", "pokemon:3 bitcoin:3,2 whitepaper:2 pdf:2")

	// The keywords are not read again while version and height are the same.
	backend.keywordsOwn.list[0].keyword = "kept"
	refresh("same version and height", "kept:3 bitcoin:3,2 whitepaper:2 pdf:2")

	// A file record is deleted: the version changes.
	if _, _, _, status := backend.UserBlockchain.DeleteFiles(ids[:1]); status != blockchain.StatusOK {
		t.Fatalf("deleting file: status %d", status)
	}
	refresh("file record deleted", "pokemon:3 bitcoin:3 whitepaper:2 pdf:2")
}

// testKeywordAnnounceBackend returns a backend with the count of peers in the peer list and the routing table. Each peer answers a lookup at once, except the silent ones,
// and reports the 20 closest peers of the routing table to the key that are not silent.
// Each Announcement that is sent is appended to out.
func testKeywordAnnounceBackend(t *testing.T, peers int) (backend *Backend, out *[]testAnnounceOut, silent map[string]bool) {
	backend, out = testAnnounceBackend(t, 0, peers)
	silent = make(map[string]bool)

	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = time.Second, 50*time.Millisecond
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		var ignored [][]byte
		for id := range silent {
			ignored = append(ignored, []byte(id))
		}

		for _, node := range request.Nodes {
			if !silent[string(node.ID)] {
				request.QueueResult(&dht.NodeMessage{SenderID: node.ID, Closest: backend.nodesDHT.GetClosestContacts(20, request.Key, ignored...)})
				request.Done()
			}
		}
	}

	return backend, out, silent
}

// TestAnnounceKeyword checks the announce of a keyword: one C_STORE_KEYWORD request with a valid keyword record to each of the 20 closest peers to the key of the keyword
// that answered the lookup and are in the peer list.
func TestAnnounceKeyword(t *testing.T) {
	key := protocol.KeywordKey("bitcoin")

	for _, test := range []struct {
		peers, silent, notListed, expected int
	}{
		{0, 0, 0, 0},
		{3, 0, 0, 3},
		{20, 0, 0, 20},
		{25, 0, 0, 20},
		{25, 2, 0, 20},
		{20, 2, 0, 18},
		{18, 0, 2, 18},
	} {
		name := fmt.Sprintf("%d peers, %d that do not answer, %d that are not in the peer list", test.peers, test.silent, test.notListed)

		backend, out, silent := testKeywordAnnounceBackend(t, test.peers)
		self := backend.peerPublicKey

		testBlockchainAppend(t, backend, 1)
		testAddFiles(t, backend, "Bitcoin.pdf")
		testAddFiles(t, backend, "bitcoin")
		if err := backend.keywordsOwnRefresh(); err != nil {
			t.Fatal(err)
		}

		// The peers of the routing table by XOR distance to the key. The closest ones do not answer.
		nodes := backend.nodesDHT.Nodes()
		sort.Slice(nodes, func(i, j int) bool {
			for n := range key {
				if a, b := nodes[i].ID[n]^key[n], nodes[j].ID[n]^key[n]; a != b {
					return a < b
				}
			}
			return false
		})
		for _, node := range nodes[:test.silent] {
			silent[string(node.ID)] = true
		}
		nodes = nodes[test.silent:]

		// Nodes of the routing table that are not in the peer list. They answer the lookup.
		for n := 0; n < test.notListed; n++ {
			publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
			backend.nodesDHT.AddNode(&dht.Node{ID: publicKey, Info: &PeerInfo{Backend: backend, PublicKey: publicKey, isVirtual: true}})
		}

		var keywordKey [protocol.HashSize]byte
		copy(keywordKey[:], key)
		own := backend.keywordsOwn.keywords[keywordKey]
		if own == nil {
			t.Fatalf("%s: the keyword is not among the keywords to announce: %s", name, testKeywordsOwn(backend))
		}

		// Each request of the lookup is for the key and requests no announcing peers.
		send, unexpected := backend.nodesDHT.SendRequest, 0
		backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
			if request.Action != dht.ActionFindKeyword || !bytes.Equal(request.Key, key) || request.Limit != 0 {
				unexpected++
			}
			send(request)
		}

		*out = nil
		if sent := backend.announceKeyword(own, 7); sent != test.expected || len(*out) != test.expected {
			t.Fatalf("%s: %d sent and %d Announcements, expected %d", name, sent, len(*out), test.expected)
		}
		if unexpected != 0 {
			t.Fatalf("%s: %d unexpected requests of the lookup", name, unexpected)
		}

		now := time.Now()

		for n, message := range *out {
			if !bytes.Equal(message.receiver, nodes[n].ID) {
				t.Fatalf("%s: Announcement %d is not sent to the peer of rank %d of those that answered", name, n, n)
			}

			requests := message.requests
			if requests == nil || len(requests.StoreKeyword) != 1 || requests.FindSelf != 0 || len(requests.FindPeer) != 0 || len(requests.FindBlockchain) != 0 || len(requests.FindKeyword) != 0 {
				t.Fatalf("%s: unexpected requests in Announcement %d: %+v", name, n, requests)
			}

			record := requests.StoreKeyword[0]
			if !bytes.Equal(record.Key[:], key) || record.Version != 7 || !slices.Equal(record.BlockNumbers(), []uint64{2, 1}) {
				t.Fatalf("%s: keyword record of version %d with the block numbers %v", name, record.Version, record.BlockNumbers())
			}
			if !protocol.KeywordRecordValid(self, &record, now) {
				t.Fatalf("%s: keyword record is not valid", name)
			}
			if age := now.Unix() - int64(record.Time); age < 0 || age > 60 {
				t.Fatalf("%s: keyword record is %d seconds old", name, age)
			}
		}
	}
}

// TestAnnounceKeywordSecondPath checks the announce of a keyword with a lookup that has a second path, see testSecondPath: one C_STORE_KEYWORD request to each of the 20 closest peers
// that answered on the first path and to each of the 5 closest peers that answered on the second path, to a peer on both paths once.
func TestAnnounceKeywordSecondPath(t *testing.T) {
	key := protocol.KeywordKey("bitcoin")

	backend, out, _ := testKeywordAnnounceBackend(t, 25)

	testBlockchainAppend(t, backend, 1)
	testAddFiles(t, backend, "Bitcoin.pdf")
	if err := backend.keywordsOwnRefresh(); err != nil {
		t.Fatal(err)
	}

	var keywordKey [protocol.HashSize]byte
	copy(keywordKey[:], key)
	own := backend.keywordsOwn.keywords[keywordKey]
	if own == nil {
		t.Fatalf("the keyword is not among the keywords to announce: %s", testKeywordsOwn(backend))
	}

	expected, trust := testSecondPath(t, backend, key)

	*out = nil
	if sent := backend.announceKeyword(own, 7); sent != 24 || len(*out) != 24 || len(expected) != 24 {
		t.Fatalf("%d sent and %d Announcements, expected 24", sent, len(*out))
	}

	now := time.Now()

	for n, message := range *out {
		if !bytes.Equal(message.receiver, expected[n]) || message.receiver.Equal(trust.PublicKey) {
			t.Fatalf("Announcement %d is sent to peer %x, expected %x", n, message.receiver, expected[n])
		}

		requests := message.requests
		if requests == nil || len(requests.StoreKeyword) != 1 || requests.FindSelf != 0 || len(requests.FindPeer) != 0 || len(requests.FindBlockchain) != 0 || len(requests.FindKeyword) != 0 {
			t.Fatalf("unexpected requests in Announcement %d: %+v", n, requests)
		}
		if record := requests.StoreKeyword[0]; !bytes.Equal(record.Key[:], key) || record.Version != 7 || !protocol.KeywordRecordValid(backend.peerPublicKey, &record, now) {
			t.Fatalf("Announcement %d: the keyword record is not the one of the keyword in version 7, or it is not valid", n)
		}
	}
}

// TestAnnounceKeywordsDue checks when a keyword is announced: the first time once a file record has it and a peer answers the lookup, then every 12 hours,
// and after a change of its version or block numbers once its last announce is 10 minutes ago.
func TestAnnounceKeywordsDue(t *testing.T) {
	backend, out, silent := testKeywordAnnounceBackend(t, 2)
	start := time.Now()
	announced := make(map[[protocol.HashSize]byte]keywordAnnounced)

	keywords := map[string]string{}
	for _, keyword := range []string{"alpha", "beta", "gamma", "delta"} {
		keywords[string(protocol.KeywordKey(keyword))] = keyword
	}

	// step checks the Announcements sent by a call: the keyword records as "keyword:version:block numbers", each sent to the 2 peers, sorted.
	step := func(name string, after time.Duration, expected string) {
		t.Helper()

		*out = nil
		backend.announceKeywordsDue(announced, start.Add(after))

		count := map[string]int{}
		for _, message := range *out {
			if len(message.requests.StoreKeyword) != 1 {
				t.Fatalf("%s: unexpected Announcement: %+v", name, message.requests)
			}
			record := message.requests.StoreKeyword[0]
			count[fmt.Sprintf("%s:%d:%s", keywords[string(record.Key[:])], record.Version, strings.Trim(strings.ReplaceAll(fmt.Sprint(record.BlockNumbers()), " ", ","), "[]"))]++
		}

		var got []string
		for record, sent := range count {
			if sent != 2 {
				t.Fatalf("%s: keyword record %s sent %d times, expected 2", name, record, sent)
			}
			got = append(got, record)
		}
		sort.Strings(got)

		if strings.Join(got, " ") != expected {
			t.Fatalf("%s: keyword records '%s', expected '%s'", name, strings.Join(got, " "), expected)
		}
	}

	step("height 0", 0, "")

	testAddFiles(t, backend, "alpha beta")

	first := 2 * time.Minute
	step("first file record", first, "alpha:0:0 beta:0:0")
	step("a minute after the announce", first+time.Minute, "")
	step("a second before 12 hours after the announce", first+12*time.Hour-time.Second, "")
	step("12 hours after the announce", first+12*time.Hour, "alpha:0:0 beta:0:0")
	step("a minute after the second announce", first+12*time.Hour+time.Minute, "")

	// A keyword that was not announced yet is announced at the next check. A keyword whose block numbers changed is announced 10 minutes after its last announce.
	second := first + 12*time.Hour
	testAddFiles(t, backend, "alpha gamma")
	step("file record added, a minute after the announce", second+time.Minute, "gamma:0:1")
	step("file record added, a second before 10 minutes after the announce", second+10*time.Minute-time.Second, "")
	step("file record added, 10 minutes after the announce", second+10*time.Minute, "alpha:0:1,0")
	step("a minute later", second+11*time.Minute, "")

	// The 12 hours count from the last announce of each keyword.
	step("12 hours after the announce of the unchanged keyword", second+12*time.Hour, "beta:0:0")
	step("12 hours after the announce of the new keyword", second+12*time.Hour+time.Minute, "gamma:0:1")
	step("a second before 12 hours after the announce of the changed keyword", second+12*time.Hour+10*time.Minute-time.Second, "")
	step("12 hours after the announce of the changed keyword", second+12*time.Hour+10*time.Minute, "alpha:0:1,0")

	// A file record is deleted: the version changes, each keyword is announced 10 minutes after its last announce.
	third := second + 12*time.Hour
	ids := testAddFiles(t, backend, "delta")
	step("file record added", third+11*time.Minute, "delta:0:2")
	if _, _, _, status := backend.UserBlockchain.DeleteFiles(ids); status != blockchain.StatusOK {
		t.Fatalf("deleting file: status %d", status)
	}
	step("version changed, 9 minutes after the last announce of a keyword", third+19*time.Minute, "beta:1:0 gamma:1:1")

	// A keyword that is no longer announced is forgotten: it is announced at once when a file record has it again, here 9 minutes after its last announce.
	testAddFiles(t, backend, "delta")
	step("version changed, 10 minutes after the last announce of a keyword", third+20*time.Minute, "alpha:1:1,0 delta:1:2")
	step("a minute later", third+21*time.Minute, "")

	// While no peer answers the lookup nothing is sent, and the announce stays due.
	for _, node := range backend.nodesDHT.Nodes() {
		silent[string(node.ID)] = true
	}
	testAddFiles(t, backend, "epsilon")
	keywords[string(protocol.KeywordKey("epsilon"))] = "epsilon"

	step("no peer answers", third+23*time.Minute, "")
	clear(silent)
	step("the peers answer", third+24*time.Minute, "epsilon:1:3")
}

// TestAnnouncementResponseKeywordSelf checks that the peer lists itself as announcing peer in the response to C_FIND_KEYWORD for a keyword that it announces:
// first, without an address, with a keyword record signed at the time of the response. It counts towards the limit of the request.
func TestAnnouncementResponseKeywordSelf(t *testing.T) {
	backend := testListingBackend(t, 0)
	self := backend.peerPublicKey
	now := time.Now()

	keyOwn, keyOther := protocol.KeywordKey("bitcoin"), protocol.KeywordKey("other")

	for n := 0; n < 3; n++ {
		peer := testStoringPeerNew(t, backend, "203.0.113.1")
		peer.storeKeyword(t, keyOwn, 1, now, 9)
		peer.storeKeyword(t, keyOther, 1, now, 9)
	}

	var records []protocol.ResponseRecord
	backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, recordsOut []protocol.ResponseRecord) {
		records = recordsOut
	}

	requester := testPeerConnections(t, backend)

	// find returns the announcing peers of the response to C_FIND_KEYWORD with the limit: whether the first one is the peer itself, and their count.
	find := func(key []byte, limit uint8) (selfFirst bool, count int, selfRecord protocol.AnnouncingPeer) {
		t.Helper()

		announcement := &protocol.MessageAnnouncement{MessageRaw: &protocol.MessageRaw{}, Features: 1 << protocol.FeatureIPv4Listen}
		announcement.FindKeyword = testFindKeys(limit, key)

		records = nil
		requester.cmdAnouncement(announcement, nil)

		if len(records) != 1 || records[0].Type != protocol.ResponseCKeyword || !records[0].IsLast {
			t.Fatalf("%d response records", len(records))
		}
		for n, announcing := range records[0].Announcing {
			if isSelf := announcing.PublicKey.Equal(self); isSelf && n > 0 {
				t.Fatalf("announcing peer %d is the peer itself", n)
			} else if isSelf {
				selfFirst, selfRecord = true, announcing
			}
		}

		return selfFirst, len(records[0].Announcing), selfRecord
	}

	check := func(name string, key []byte, limit uint8, expectedSelf bool, expectedCount int) (selfRecord protocol.AnnouncingPeer) {
		t.Helper()

		selfFirst, count, selfRecord := find(key, limit)
		if selfFirst != expectedSelf || count != expectedCount {
			t.Fatalf("%s: the peer lists itself first: %t, %d announcing peers, expected %t and %d", name, selfFirst, count, expectedSelf, expectedCount)
		}
		return selfRecord
	}

	check("no file record", keyOwn, 10, false, 3)

	testBlockchainAppend(t, backend, 1)
	ids := testAddFiles(t, backend, "Bitcoin.pdf")
	testAddFiles(t, backend, "bitcoin")
	check("keywords not read yet", keyOwn, 10, false, 3)

	if err := backend.keywordsOwnRefresh(); err != nil {
		t.Fatal(err)
	}

	record := check("keyword that the peer announces", keyOwn, 10, true, 4)
	if len(record.IPv4) != 0 || len(record.IPv6) != 0 || !bytes.Equal(record.Key[:], keyOwn) || record.Version != 0 || !slices.Equal(record.BlockNumbers(), []uint64{2, 1}) || !protocol.KeywordRecordValid(self, &record.KeywordRecord, now) {
		t.Fatalf("announcing peer record of the peer itself: %+v", record)
	}
	if age := time.Now().Unix() - int64(record.Time); age < 0 || age > 60 {
		t.Fatalf("keyword record of the peer itself is %d seconds old", age)
	}

	check("limit 1", keyOwn, 1, true, 1)
	check("limit 2", keyOwn, 2, true, 2)
	check("limit 4", keyOwn, 4, true, 4)
	check("keyword that the peer does not announce", keyOther, 10, false, 3)

	// The version of the blockchain changed and the keywords are not read again yet: the peer does not list itself.
	if _, _, _, status := backend.UserBlockchain.DeleteFiles(ids); status != blockchain.StatusOK {
		t.Fatalf("deleting file: status %d", status)
	}
	check("version changed", keyOwn, 10, false, 3)

	if err := backend.keywordsOwnRefresh(); err != nil {
		t.Fatal(err)
	}
	record = check("version changed, keywords read again", keyOwn, 10, true, 4)
	// The block of the deleted file record is gone: the block after it has its number.
	if record.Version != 1 || !slices.Equal(record.BlockNumbers(), []uint64{1}) || !protocol.KeywordRecordValid(self, &record.KeywordRecord, now) {
		t.Fatalf("announcing peer record of the peer itself after the change: version %d, block numbers %v", record.Version, record.BlockNumbers())
	}
	check("keyword of the deleted file record", protocol.KeywordKey("pdf"), 10, false, 0)
}
