/*
File Name:  File Search_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// testFindFiles runs a search for the text and returns the file records handed over, in the order they were. It fails the test if the search does not return within 30 seconds.
func testFindFiles(t *testing.T, backend *Backend, text string) (found []fileSearchResult, err error) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		err = backend.FindFiles(text, nil, func(file blockchain.BlockRecordFile, version, blockNumber uint64) {
			found = append(found, fileSearchResult{file: file, version: version, blockNumber: blockNumber})
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("text '%s': the search did not return", text)
	}

	return found, err
}

// testFoundNames returns the file records as "name in block", sorted and separated by a comma.
func testFoundNames(found []fileSearchResult) string {
	var names []string
	for _, result := range found {
		names = append(names, fmt.Sprintf("%s in %d", result.file.GetTag(blockchain.TagName).Text(), result.blockNumber))
	}
	slices.Sort(names)

	return strings.Join(names, ", ")
}

// testFindFilesExpect runs a search for the text and checks the file records handed over: their names and blocks, the Peer ID of the blockchain of the owner and its version.
func testFindFilesExpect(t *testing.T, name string, backend *Backend, text string, owner *Backend, expected string) {
	t.Helper()

	found, err := testFindFiles(t, backend, text)
	if names := testFoundNames(found); err != nil || names != expected {
		t.Fatalf("%s: text '%s' found '%s', expected '%s': %v", name, text, names, expected, err)
	}

	_, _, version := owner.UserBlockchain.Header()
	for _, result := range found {
		if !result.file.OwnerPublicKey.Equal(owner.peerPublicKey) || result.version != version {
			t.Fatalf("%s: text '%s': file record of the blockchain %x in version %d, expected %x in version %d", name, text, result.file.OwnerPublicKey, result.version, owner.peerPublicKey, version)
		}
	}
}

// testFoundID returns the File ID of the one file record that a search for the text finds.
func testFoundID(t *testing.T, backend *Backend, text string) uuid.UUID {
	t.Helper()

	found, err := testFindFiles(t, backend, text)
	if err != nil || len(found) != 1 {
		t.Fatalf("text '%s': %d file records: %v", text, len(found), err)
	}

	return found[0].file.ID
}

// testRequestedNumbers returns the blocks requested in ascending order. It fails the test if a block range is not a single block.
func testRequestedNumbers(t *testing.T, name string, requested []protocol.BlockRange) (numbers []uint64) {
	t.Helper()

	for _, blocks := range requested {
		if blocks.Limit != 1 {
			t.Fatalf("%s: blocks requested %v", name, requested)
		}
		numbers = append(numbers, blocks.Offset)
	}
	slices.Sort(numbers)

	return numbers
}

// testVersionNext adds a file record to the blockchain of the backend, which has no block, and deletes it: the blockchain has no block and the next version.
func testVersionNext(t *testing.T, backend *Backend) {
	t.Helper()

	ids := testAddFiles(t, backend, "Deleted zebrafish.tmp")
	if height, version, _, status := backend.UserBlockchain.DeleteFiles(ids); status != blockchain.StatusOK || height != 0 || version != 1 {
		t.Fatalf("deleting the file record: status %d, height %d, version %d", status, height, version)
	}
}

// TestKeywordsLongest checks the keywords of a text that are looked up: each one once, the longest first by the count of code points, of the same length the one that comes first in the text, at most the count given.
func TestKeywordsLongest(t *testing.T) {
	tests := []struct {
		text     string
		count    int
		expected string
	}{
		{"a bb ccc dddd eeeee ffffff ggggggg", 5, "ggggggg ffffff eeeee dddd ccc"},
		{"a bb ccc dddd eeeee ffffff ggggggg", math.MaxInt, "ggggggg ffffff eeeee dddd ccc bb a"},
		{"one two six ten abc xyz", 5, "one two six ten abc"},
		{"report.PDF pdf Report", 5, "report pdf"},
		{"abcdefgh αβγδεζηθι", 1, "αβγδεζηθι"},
		{"zebrafish", 0, ""},
		{" -- !! ", 5, ""},
	}

	for _, test := range tests {
		if keywords := strings.Join(keywordsLongest(test.text, test.count), " "); keywords != test.expected {
			t.Errorf("text '%s', count %d: keywords '%s', expected '%s'", test.text, test.count, keywords, test.expected)
		}
	}
}

// TestFileSearchMatch checks which file records of a block are found for keywords: those whose names have every keyword. A keyword is a whole keyword of the name.
// The folder of a file record is not its name, and a file record without a name is not found.
func TestFileSearchMatch(t *testing.T) {
	file := func(name, folder string) (file blockchain.BlockRecordFile) {
		file = blockchain.BlockRecordFile{ID: uuid.New()}
		if name != "" {
			file.Tags = append(file.Tags, blockchain.TagFromText(blockchain.TagName, name))
		}
		if folder != "" {
			file.Tags = append(file.Tags, blockchain.TagFromText(blockchain.TagFolder, folder))
		}
		return file
	}

	block := &blockchain.BlockDecoded{RecordsDecoded: []interface{}{
		file("Zebrafish guide 2026.pdf", ""),
		[]blockchain.BlockRecordProfile{{Type: blockchain.ProfileName, Data: []byte("zebrafish")}},
		file("Field notes ZEBRAFISH.txt", "guide"),
		file("zebra fish guide.txt", ""),
		file("zebrafishes.txt", "zebrafish"),
		file("", "zebrafish"),
		file("Pokémon-Guide.png", ""),
	}}

	tests := []struct {
		keywords string
		expected string
	}{
		{"zebrafish", "Zebrafish guide 2026.pdf, Field notes ZEBRAFISH.txt"},
		{"guide", "Zebrafish guide 2026.pdf, zebra fish guide.txt, Pokémon-Guide.png"},
		{"guide zebrafish", "Zebrafish guide 2026.pdf"},
		{"zebrafish guide pdf 2026", "Zebrafish guide 2026.pdf"},
		{"zebrafish guide txt", ""},
		{"pokemon", "Pokémon-Guide.png"},
		{"zebra", "zebra fish guide.txt"},
		{"missing", ""},
	}

	for _, test := range tests {
		var names []string
		for _, file := range fileSearchMatch(block, strings.Fields(test.keywords)) {
			names = append(names, file.GetTag(blockchain.TagName).Text())
		}

		if found := strings.Join(names, ", "); found != test.expected {
			t.Errorf("keywords '%s': found '%s', expected '%s'", test.keywords, found, test.expected)
		}
	}
}

// TestFileSearchBlockCheck checks which blocks are valid: a block that the owner of the blockchain signed, of the version and with the block number given.
func TestFileSearchBlockCheck(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _, _ := ed25519.GenerateKey(rand.Reader)

	blocks := testBlocksVersion(privateKey, 7, 3)

	changed := slices.Clone(blocks[1])
	changed[len(changed)-1]++

	tests := []struct {
		name      string
		raw       []byte
		publicKey ed25519.PublicKey
		version   uint64
		number    uint64
		valid     bool
	}{
		{"block of the version and number", blocks[1], publicKey, 7, 1, true},
		{"another block number", blocks[1], publicKey, 7, 2, false},
		{"another version", blocks[1], publicKey, 6, 1, false},
		{"another blockchain", blocks[1], otherKey, 7, 1, false},
		{"changed after signing", changed, publicKey, 7, 1, false},
		{"no block", []byte{1, 2, 3}, publicKey, 7, 1, false},
	}

	for _, test := range tests {
		if block, valid := fileSearchBlockCheck(test.raw, test.publicKey, test.version, test.number); valid != test.valid || (valid && block.Number != test.number) {
			t.Errorf("%s: valid %t, expected %t", test.name, valid, test.valid)
		}
	}
}

// TestFindFilesOwn finds file records of the own blockchain by the keywords that the peer announces, without a request for a block. A file record that was just added is found.
// A file record is found through one of the 5 longest keywords of its name, and only if its name has every keyword of the text. It is handed over once.
func TestFindFilesOwn(t *testing.T) {
	testRootPeers(t)

	backend, network := testFindBackend(t)
	other, networkOther := testFindBackend(t)
	testFindConnect(backend, network, other, networkOther)
	packets := testFindWatch(backend)

	// A text without a keyword.
	for _, text := range []string{"", " -- !! "} {
		if found, err := testFindFiles(t, backend, text); err != ErrFindFilesKeyword || len(found) != 0 {
			t.Fatalf("text '%s': %d file records: %v", text, len(found), err)
		}
	}
	if announcements, _, _, _ := packets.reset(); announcements != 0 {
		t.Fatalf("text without a keyword: %d Announcements", announcements)
	}

	// The blockchain has no block.
	testFindFilesExpect(t, "no block", backend, "zebrafish", backend, "")

	testAddFiles(t, backend, "First.txt")
	testFindFilesExpect(t, "version 0", backend, "first", backend, "First.txt in 0")

	// The file record is deleted: the blockchain has no block and the next version.
	if _, version, _, status := backend.UserBlockchain.DeleteFiles([]uuid.UUID{testFoundID(t, backend, "first")}); status != blockchain.StatusOK || version != 1 {
		t.Fatalf("deleting the file record: status %d, version %d", status, version)
	}
	testFindFilesExpect(t, "file record deleted", backend, "first", backend, "")

	testAddFiles(t, backend, "Zebrafish guide 2026.pdf")
	testFindFilesExpect(t, "block 0", backend, "zebrafish", backend, "Zebrafish guide 2026.pdf in 0")

	testAddFiles(t, backend, "Other thing.txt")
	testAddFiles(t, backend, "Field notes zebrafish.txt", "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv", "Zebrafish guide 2026.pdf")

	tests := []struct {
		text     string
		expected string
	}{
		{"zebrafish", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish guide 2026.pdf in 2, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2"},
		{"ZEBRAFISH!", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish guide 2026.pdf in 2, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2"},
		{"guide zebrafish pdf", "Zebrafish guide 2026.pdf in 0, Zebrafish guide 2026.pdf in 2"},
		{"zebrafish notes", "Field notes zebrafish.txt in 2"},
		{"other", "Other thing.txt in 1"},
		{"other zebrafish", ""},
		{"movie 2024 mkv", "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2"}, // The name announces zebrafish, bluray, movie, 1080p and group.
		{"2024 mkv x264", ""},
		{"zebra", ""},
	}

	for _, test := range tests {
		testFindFilesExpect(t, "own blockchain", backend, test.text, backend, test.expected)
	}

	// Of a text with more than 5 keywords the 5 longest are looked up, and every keyword is compared with the name.
	testFindFilesExpect(t, "7 keywords", backend, "a1 b2 c3 d4 e5 f6 zebrafish", backend, "")
	testFindFilesExpect(t, "6 keywords", backend, "x264 2024 1080p mkv group zebrafish", backend, "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2")
	testFindFilesExpect(t, "6 keywords, the shortest is not of the name", backend, "x264 2024 1080p group zebrafish zz", backend, "")
	testAddFiles(t, backend, "aa bb cc dd ee ff")
	testFindFilesExpect(t, "6 keywords of the same length", backend, "ff ee dd cc bb aa", backend, "aa bb cc dd ee ff in 3")

	// A keyword of more than 5 blocks: its keyword record names the 5 highest ones. A file record of a block below them is found through another keyword of its name.
	testAddFiles(t, backend, "Common rare.txt")
	for n := 1; n <= 5; n++ {
		testAddFiles(t, backend, fmt.Sprintf("Common %d.txt", n))
	}
	testFindFilesExpect(t, "keyword of 6 blocks", backend, "common", backend, "Common 1.txt in 5, Common 2.txt in 6, Common 3.txt in 7, Common 4.txt in 8, Common 5.txt in 9")
	testFindFilesExpect(t, "keyword of 6 blocks and one of 1 block", backend, "common rare", backend, "Common rare.txt in 4")

	if announcements, getBlocks, swarms, _ := packets.reset(); announcements == 0 || getBlocks != 0 || swarms != 0 {
		t.Fatalf("%d Announcements, %d Get Block messages, %d Swarm messages", announcements, getBlocks, swarms)
	}
}

// TestFindFilesPeers finds file records of the blockchains of other peers: the lookup for a keyword reports the peer that announces it, and the blocks that its keyword record names are requested from it with Get Block.
// The blocks requested are stored in the blockchain cache if the setting CacheKeyword is on, with the reason that keeps the blocks stored: the same text is then found without a request for a block.
func TestFindFilesPeers(t *testing.T) {
	testRootPeers(t)

	owner, ownerNetwork := testFindBackend(t)
	testVersionNext(t, owner)
	testAddFiles(t, owner, "Zebrafish guide 2026.pdf")
	testAddFiles(t, owner, "Other thing.txt")
	testAddFiles(t, owner, "Field notes zebrafish.txt", "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv")
	testAddFiles(t, owner, "Last one.txt")

	second, secondNetwork := testFindBackend(t)
	testAddFiles(t, second, "Unrelated.bin")
	testAddFiles(t, second, "Guide of the second peer.pdf")

	for _, peer := range []*Backend{owner, second} {
		if err := peer.keywordsOwnRefresh(); err != nil {
			t.Fatal(err)
		}
	}

	backend, network := testFindBackend(t)
	testFindConnect(backend, network, owner, ownerNetwork)
	testFindConnect(backend, network, second, secondNetwork)
	packets := testFindWatch(backend)

	_, _, version := owner.UserBlockchain.Header()

	// expect runs a search in the blockchain of the owner and checks the file records found and the blocks requested.
	expect := func(name, text, expected string, expectedRequested ...uint64) {
		t.Helper()

		testFindFilesExpect(t, name, backend, text, owner, expected)

		announcements, _, swarms, requested := packets.reset()
		if numbers := testRequestedNumbers(t, name, requested); announcements == 0 || swarms != 0 || !slices.Equal(numbers, expectedRequested) {
			t.Fatalf("%s: text '%s': %d Announcements, %d Swarm messages, blocks requested %v, expected %v", name, text, announcements, swarms, numbers, expectedRequested)
		}
	}

	// Without a blockchain cache.
	expect("without a blockchain cache", "zebrafish", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2", 0, 2)
	expect("without a blockchain cache", "zebrafish notes", "Field notes zebrafish.txt in 2", 0, 2)
	expect("without a blockchain cache", "notes other", "", 1, 2)
	expect("without a blockchain cache", "movie 2024", "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2", 2)
	expect("without a blockchain cache", "2024", "")
	expect("without a blockchain cache", "missing", "")

	// A keyword of both peers: the file records of both blockchains are found.
	found, err := testFindFiles(t, backend, "guide")
	if names := testFoundNames(found); err != nil || names != "Guide of the second peer.pdf in 1, Zebrafish guide 2026.pdf in 0" {
		t.Fatalf("keyword of both peers: found '%s': %v", names, err)
	}
	for _, result := range found {
		if expected := map[uint64]*Backend{0: owner, 1: second}[result.blockNumber]; !result.file.OwnerPublicKey.Equal(expected.peerPublicKey) {
			t.Fatalf("keyword of both peers: file record of block %d is of the blockchain %x", result.blockNumber, result.file.OwnerPublicKey)
		}
	}
	packets.reset()

	// With a blockchain cache, and the setting CacheKeyword off: no block is stored.
	cache := testBlockchainCache(t, backend)

	expect("setting off", "zebrafish", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2", 0, 2)
	if stored := len(cache.Store.PublicKeys()); stored != 0 {
		t.Fatalf("setting off: %d blockchains in the store", stored)
	}

	// With the setting on: the blocks requested are stored, with the reason that keeps the blocks stored.
	backend.Config.CacheKeyword = true
	start := time.Now().Truncate(time.Second)

	expect("setting on", "zebrafish", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2", 0, 2)
	testCacheBlocks(t, "setting on", cache, owner, version, testRanges(0, 1, 2, 1)...)

	reasons := testCacheReasons(t, cache, owner.peerPublicKey)
	reason := reasons[cacheReasonKeyword]
	if len(reasons) != 1 || reason.Copy || reason.Since.Before(start) {
		t.Fatalf("setting on: reasons %+v", reasons)
	}

	// The reason ends the time of the setting CacheKeywordHours after it was last set.
	backend.Config.CacheKeywordHours, backend.Config.CacheURIHours = 5, 9
	if end, hasEnd := cache.reasonEnd(cacheReasonKeyword, reason); !hasEnd || !end.Equal(reason.Last.Add(5*time.Hour)) {
		t.Fatalf("setting on: the reason ends %s after it was last set (%t), expected 5 hours", end.Sub(reason.Last), hasEnd)
	}

	// The blocks stored are read from the cache. A block that is not stored is requested.
	expect("blocks stored", "zebrafish", "Field notes zebrafish.txt in 2, Zebrafish guide 2026.pdf in 0, Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2")
	expect("blocks stored", "movie 2024", "Zebrafish.Movie.2024.1080p.BluRay.x264-GROUP.mkv in 2")
	expect("one block stored", "notes other", "", 1)
	expect("one block stored", "last zebrafish", "", 3)
	testCacheBlocks(t, "all blocks stored", cache, owner, version, testRanges(0, 4)...)
}

// TestFindFilesReported checks which keyword records of a peer are taken. A peer that several peers report for a keyword counts once, with its keyword record of the latest time:
// a keyword record that is not later than the one taken is ignored. A block is requested once. A peer that is reported as one that is not in the peer list is looked up.
// A block that the announcing peer does not send is not found: one that its blockchain does not have, and one of another version.
// A peer whose request has ended is requested again for the blocks of a keyword record that is reported later.
// Each lookup requests 20 announcing peers from each peer. Of a text with more than 5 keywords the 5 longest are looked up, of keywords of the same length the ones that come first in the text.
func TestFindFilesReported(t *testing.T) {
	testRootPeers(t)

	owner, ownerNetwork := testFindBackend(t)
	testVersionNext(t, owner)
	testAddFiles(t, owner, "alpha zero")
	testAddFiles(t, owner, "alpha one")
	testAddFiles(t, owner, "beta two")
	testAddFiles(t, owner, "alpha beta three")
	testAddFiles(t, owner, "gamma four")
	testAddFiles(t, owner, "delta five")
	testAddFiles(t, owner, "delta six")
	key := owner.peerPublicKey
	_, _, version := owner.UserBlockchain.Header()

	backend, network := testFindBackend(t)
	other, networkOther := testFindBackend(t)
	peer := testFindConnect(backend, network, owner, ownerNetwork)
	testFindConnect(backend, network, other, networkOther)
	packets := testFindWatch(backend)

	now := time.Now()
	virtual := &PeerInfo{Backend: backend, PublicKey: key, isVirtual: true}
	text := "" // The text that is searched for, for the keywords that are looked up.

	// Each peer that a lookup asks reports the owner with these keyword records, in this order.
	reports := map[string][]*KeywordAnnouncing{
		"alpha": {
			{Peer: peer, Version: version, Blocks: []uint64{0}, Time: now},
			{Peer: peer, Version: version, Blocks: []uint64{1}, Time: now.Add(-time.Minute)},       // earlier than the one taken
			{Peer: peer, Version: version, Blocks: []uint64{1}, Time: now},                         // of the time of the one taken
			{Peer: peer, Version: version, Blocks: []uint64{3, 0, 99}, Time: now.Add(time.Minute)}, // later: block 99 is not a block of the blockchain
		},
		"beta": {
			{Peer: virtual, Version: version, Blocks: []uint64{3, 2}, Time: now},
		},
		"gamma": {
			{Peer: peer, Version: version + 1, Blocks: []uint64{4}, Time: now},
		},
		"delta": {
			{Peer: peer, Version: version, Blocks: []uint64{5}, Time: now},
		},
	}

	// A keyword record that each peer reports half a second after the ones above.
	late := map[string]*KeywordAnnouncing{
		"delta": {Peer: peer, Version: version, Blocks: []uint64{6}, Time: now.Add(time.Minute)},
	}

	// keywordOf returns the keyword of the reports that has the key.
	keywordOf := func(lookupKey []byte) string {
		for keyword := range reports {
			if string(lookupKey) == string(protocol.KeywordKey(keyword)) {
				return keyword
			}
		}
		return ""
	}

	asked := 0
	var lookedUp []string // The keywords that were looked up, each one once.
	var mutex sync.Mutex

	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		mutex.Lock()
		defer mutex.Unlock()

		if request.Action != dht.ActionFindKeyword || request.Limit != 20 {
			t.Errorf("request of action %d with the limit %d", request.Action, request.Limit)
		}

		for _, node := range request.Nodes {
			asked++
			message := &dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info}

			for _, record := range reports[keywordOf(request.Key)] {
				message.Announcing = append(message.Announcing, &dht.Node{ID: key, Info: record})
			}

			record := late[keywordOf(request.Key)]
			message.More = record != nil
			request.QueueResult(message)

			if record != nil {
				go func() {
					time.Sleep(500 * time.Millisecond)
					request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info, Announcing: []*dht.Node{{ID: key, Info: record}}})
					request.Done()
				}()
			} else {
				request.Done()
			}
		}

		for _, keyword := range protocol.Keywords(text) {
			if string(request.Key) == string(protocol.KeywordKey(keyword)) && !slices.Contains(lookedUp, keyword) {
				lookedUp = append(lookedUp, keyword)
			}
		}
	}

	expect := func(text, expected string, expectedRequested ...uint64) {
		t.Helper()

		mutex.Lock()
		asked = 0
		mutex.Unlock()
		testFindFilesExpect(t, "keyword records", backend, text, owner, expected)

		_, _, _, requested := packets.reset()
		if numbers := testRequestedNumbers(t, text, requested); asked < 2 || !slices.Equal(numbers, expectedRequested) {
			t.Fatalf("text '%s': %d peers asked, blocks requested %v, expected %v", text, asked, numbers, expectedRequested)
		}
	}

	expect("alpha", "alpha beta three in 3, alpha zero in 0", 0, 3, 99)
	expect("beta", "alpha beta three in 3, beta two in 2", 2, 3)
	expect("alpha beta", "alpha beta three in 3", 0, 2, 3, 99)
	expect("gamma", "", 4)
	expect("delta", "delta five in 5, delta six in 6", 5, 6)

	// The keywords that are looked up.
	for _, test := range []struct{ text, expected string }{
		{"a bb ccc dddd eeeee ffffff ggggggg", "ccc dddd eeeee ffffff ggggggg"},
		{"one two six ten abc xyz", "abc one six ten two"},
		{"Report report.pdf", "pdf report"},
	} {
		lookedUp, text = nil, test.text
		expect(test.text, "")

		if slices.Sort(lookedUp); strings.Join(lookedUp, " ") != test.expected {
			t.Fatalf("text '%s': keywords looked up '%s', expected '%s'", test.text, strings.Join(lookedUp, " "), test.expected)
		}
	}
}

// TestFindFilesReceive checks what is done with a block that a peer sent: the file records found in a valid block are sent to the search, and the block is stored in the blockchain cache.
// A block that is not valid ends the transfer: nothing of it is found or stored.
func TestFindFilesReceive(t *testing.T) {
	owner := testListingBackend(t, 0)
	testVersionNext(t, owner)
	testAddFiles(t, owner, "alpha zero", "beta", "alpha again")
	testAddFiles(t, owner, "alpha one")
	key := owner.peerPublicKey

	other, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)

	backend := testListingBackend(t, 0)
	backend.Config.CacheKeyword = true
	cache := testBlockchainCache(t, backend)

	search := &fileSearch{backend: backend, keywords: []string{"alpha"}, cancel: make(chan struct{}), results: make(chan fileSearchResult, 10)}

	tests := []struct {
		name      string
		publicKey ed25519.PublicKey
		version   uint64
		raw       []byte
		number    uint64
		expected  string
	}{
		{"another block number", key, 1, testBlockRaw(t, owner, 0), 1, ""},
		{"another version", key, 2, testBlockRaw(t, owner, 0), 0, ""},
		{"another blockchain", other, 1, testBlockRaw(t, owner, 0), 0, ""},
		{"block of another blockchain", key, 1, testBlocksVersion(otherPrivateKey, 1, 1)[0], 0, ""},
		{"valid block", key, 1, testBlockRaw(t, owner, 0), 0, "alpha again in 0, alpha zero in 0"},
	}

	for _, test := range tests {
		err := search.receive(test.publicKey, test.version, test.raw, test.number)

		var found []fileSearchResult
		for len(search.results) > 0 {
			found = append(found, <-search.results)
		}

		if names := testFoundNames(found); (err == nil) != (test.expected != "") || (err != nil && err != errFindFilesEnd) || names != test.expected {
			t.Fatalf("%s: found '%s', expected '%s': %v", test.name, names, test.expected, err)
		}
		for _, result := range found {
			if result.version != 1 || !result.file.OwnerPublicKey.Equal(key) {
				t.Fatalf("%s: file record of the blockchain %x in version %d", test.name, result.file.OwnerPublicKey, result.version)
			}
		}

		if test.expected == "" {
			if stored := len(cache.Store.PublicKeys()); stored != 0 {
				t.Fatalf("%s: %d blockchains in the store", test.name, stored)
			}
		}
	}

	testCacheBlocks(t, "valid block", cache, owner, 1, testRanges(0, 1)...)

	// The search has ended: the file record is not taken.
	search.results = make(chan fileSearchResult)
	close(search.cancel)

	if err := search.receive(key, 1, testBlockRaw(t, owner, 1), 1); err != errFindFilesEnd {
		t.Fatalf("search that has ended: %v", err)
	}
	testCacheBlocks(t, "search that has ended", cache, owner, 1, testRanges(0, 1)...)
}

// TestFindFilesHand checks that a file record is handed over once: the one of a blockchain with a File ID.
func TestFindFilesHand(t *testing.T) {
	var handed []string
	search := &fileSearch{handed: make(map[fileSearchHanded]struct{}), found: func(file blockchain.BlockRecordFile, version, blockNumber uint64) {
		handed = append(handed, fmt.Sprintf("%x %x in %d of %d", file.OwnerPublicKey[:1], file.ID[:1], blockNumber, version))
	}}

	first, second := make(ed25519.PublicKey, ed25519.PublicKeySize), make(ed25519.PublicKey, ed25519.PublicKeySize)
	first[0], second[0] = 0xa1, 0xa2
	id, idOther := uuid.UUID{0xb1}, uuid.UUID{0xb2}

	search.hand(fileSearchResult{file: blockchain.BlockRecordFile{OwnerPublicKey: first, ID: id}, version: 1, blockNumber: 2})
	search.hand(fileSearchResult{file: blockchain.BlockRecordFile{OwnerPublicKey: first, ID: id}, version: 1, blockNumber: 2})
	search.hand(fileSearchResult{file: blockchain.BlockRecordFile{OwnerPublicKey: second, ID: id}, version: 3, blockNumber: 4})
	search.hand(fileSearchResult{file: blockchain.BlockRecordFile{OwnerPublicKey: first, ID: idOther}, version: 1, blockNumber: 5})
	search.hand(fileSearchResult{file: blockchain.BlockRecordFile{OwnerPublicKey: second, ID: id}, version: 3, blockNumber: 4})

	if expected := "a1 b1 in 2 of 1, a2 b1 in 4 of 3, a1 b2 in 5 of 1"; strings.Join(handed, ", ") != expected {
		t.Fatalf("handed over '%s', expected '%s'", strings.Join(handed, ", "), expected)
	}
}

// TestFindFilesQueue checks the peers that blocks are requested from: at most 100 in one search, in the order they are reported, and 5 at the same time.
// The blocks of a peer above the 100 are not requested. A peer that a request runs to is requested again once it has ended.
func TestFindFilesQueue(t *testing.T) {
	testRootPeers(t)

	backend, _ := testFindBackend(t)

	search := &fileSearch{backend: backend, keywords: []string{"alpha"}, peers: make(map[string]*fileSearchPeer), handed: make(map[fileSearchHanded]struct{})}
	search.cancel, search.results = make(chan struct{}), make(chan fileSearchResult)
	search.released, search.ended = make(chan *fileSearchRequest), make(chan *fileSearchRequest)
	defer close(search.cancel)

	now := time.Now()
	var reported []*PeerInfo

	for n := 0; n < 103; n++ {
		publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
		reported = append(reported, &PeerInfo{Backend: backend, PublicKey: publicKey, isVirtual: true})

		search.report("alpha", &KeywordAnnouncing{Peer: reported[n], Version: 1, Blocks: []uint64{uint64(n), 200}, Time: now})
	}

	if search.counted != 100 || len(search.queue) != 100 || len(search.peers) != 103 {
		t.Fatalf("%d peers counted, %d in the queue, %d reported", search.counted, len(search.queue), len(search.peers))
	}
	for n, peer := range search.queue {
		if peer.peer != reported[n] || !slices.Equal(peer.pending, []fileSearchBlock{{1, uint64(n)}, {1, 200}}) {
			t.Fatalf("peer %d of the queue: blocks %v", n, peer.pending)
		}
	}
	for n := 100; n < 103; n++ {
		if peer := search.peers[string(reported[n].PublicKey)]; peer.isCounted || len(peer.pending) != 0 {
			t.Fatalf("peer %d: counted %t, blocks %v", n, peer.isCounted, peer.pending)
		}
	}

	// A peer of the queue is reported for another keyword: its further blocks are requested with the ones before. A block that was named before is requested once.
	search.report("beta", &KeywordAnnouncing{Peer: reported[7], Version: 1, Blocks: []uint64{7, 300}, Time: now})
	search.report("beta", &KeywordAnnouncing{Peer: reported[7], Version: 2, Blocks: []uint64{7}, Time: now.Add(time.Second)})

	if peer := search.queue[7]; len(search.queue) != 100 || !slices.Equal(peer.pending, []fileSearchBlock{{1, 7}, {1, 200}, {1, 300}, {2, 7}}) {
		t.Fatalf("peer 7 of the queue: blocks %v, %d peers in the queue", peer.pending, len(search.queue))
	}

	// The requests to the first 5 peers of the queue are started: each one holds a place.
	search.start()
	search.start()

	if search.requests != 5 || search.places != 5 || len(search.queue) != 95 || search.queue[0].peer != reported[5] {
		t.Fatalf("%d requests, %d places held, %d peers in the queue", search.requests, search.places, len(search.queue))
	}
	for n := 0; n < 100; n++ {
		if peer := search.peers[string(reported[n].PublicKey)]; peer.isBusy != (n < 5) || (n < 5 && len(peer.pending) != 0) {
			t.Fatalf("peer %d: a request runs %t, blocks %v", n, peer.isBusy, peer.pending)
		}
	}

	// A peer that a request runs to is reported with a further block: it is not in the queue a second time.
	search.report("beta", &KeywordAnnouncing{Peer: reported[0], Version: 1, Blocks: []uint64{400}, Time: now})

	if peer := search.peers[string(reported[0].PublicKey)]; len(search.queue) != 95 || !slices.Equal(peer.pending, []fileSearchBlock{{1, 400}}) {
		t.Fatalf("peer 0: blocks %v, %d peers in the queue", peer.pending, len(search.queue))
	}

	// A request is for the blocks of one version.
	for len(search.queue) > 0 && search.queue[0].peer != reported[7] {
		search.queue = search.queue[1:]
	}
	search.places = 4
	search.start()

	if peer := search.peers[string(reported[7].PublicKey)]; search.requests != 6 || search.places != 5 || !peer.isBusy || !slices.Equal(peer.pending, []fileSearchBlock{{2, 7}}) {
		t.Fatalf("peer 7: %d requests, %d places held, a request runs %t, blocks left %v", search.requests, search.places, peer.isBusy, peer.pending)
	}
}

// TestFindFilesPlaces checks when the peers of the queue are requested. A request holds one of 5 places until it ends, at most for a second: then the request runs on, and the next peer of the queue is requested.
// The lookups for the 5 keywords of the text report 20 peers each that are not in the peer list: each one is looked up before its blocks are requested, and the test takes the time at which its lookup is sent.
// A lookup that the test answers ends at once without the peer, and one that it does not answer after 6 seconds. It runs in a synctest bubble: the times pass on the clock of the bubble.
func TestFindFilesPlaces(t *testing.T) {
	testRootPeers(t)

	// The peer has one peer in its peer list, which the lookups ask. The test answers in its place.
	backend, network := testFindBackend(t)
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = 10*time.Second, 6*time.Second
	askedKey, _, _ := ed25519.GenerateKey(rand.Reader)
	_, asked := testSocket(t)
	backend.PeerlistAdd(askedKey, &Connection{backend: backend, Network: network, Address: asked, PortInternal: uint16(asked.Port)})

	keywords := []string{"alpha", "beta", "gamma", "delta", "epsilon"}
	reported := make(map[string][]*dht.Node) // The peers that the lookup for a keyword reports, by the key of the keyword.
	isReported := make(map[string]bool)      // The Peer IDs of the peers that are reported.

	for _, keyword := range keywords {
		for range 20 {
			publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
			isReported[string(publicKey)] = true

			record := &KeywordAnnouncing{Peer: &PeerInfo{Backend: backend, PublicKey: publicKey, isVirtual: true}, Version: 1, Blocks: []uint64{0}, Time: time.Now()}
			reported[string(protocol.KeywordKey(keyword))] = append(reported[string(protocol.KeywordKey(keyword))], &dht.Node{ID: publicKey, Info: record})
		}
	}

	for _, test := range []struct {
		name      string
		answered  func(n int) bool // Whether the lookup for a peer is answered, by its number in the order the lookups are sent.
		perSecond int              // Count of peers that are requested in each second, until every peer is.
		ended     time.Duration    // Time after which the search returns: when the last lookup has ended.
	}{
		{"no lookup is answered", func(n int) bool { return false }, 5, 19*time.Second + 6*time.Second},
		{"every second lookup is answered", func(n int) bool { return n%2 == 0 }, 10, 9*time.Second + 6*time.Second},
		{"every lookup is answered", func(n int) bool { return true }, 100, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			started := time.Now()
			sent := make(map[string]time.Duration) // Time at which the lookup for a peer was sent, by its Peer ID.
			var mutex sync.Mutex

			backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
				mutex.Lock()
				defer mutex.Unlock()

				switch {
				case request.Action == dht.ActionFindKeyword && reported[string(request.Key)] != nil:
					for _, node := range request.Nodes {
						request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info, Announcing: reported[string(request.Key)]})
					}
					request.Done()

				case request.Action == dht.ActionFindNode && isReported[string(request.Key)]:
					if _, again := sent[string(request.Key)]; again {
						t.Errorf("%s: a peer is looked up a second time", test.name)
					}
					n := len(sent)
					sent[string(request.Key)] = time.Since(started)

					if test.answered(n) {
						for _, node := range request.Nodes {
							request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info})
						}
						request.Done()
					}

				default:
					t.Errorf("%s: request of action %d for the key %x", test.name, request.Action, request.Key)
				}
			}

			err := backend.FindFiles(strings.Join(keywords, " "), nil, func(file blockchain.BlockRecordFile, version, blockNumber uint64) {
				t.Errorf("%s: a file record was found", test.name)
			})
			if elapsed := time.Since(started); err != nil || elapsed != test.ended {
				t.Fatalf("%s: the search returned after %s, expected %s: %v", test.name, elapsed, test.ended, err)
			}

			// The count of peers requested in each second.
			requested := make(map[time.Duration]int)
			for _, elapsed := range sent {
				requested[elapsed]++
			}

			if len(sent) != 100 || len(requested) != 100/test.perSecond {
				t.Fatalf("%s: %d peers were requested at %d different times, expected 100 at %d: %v", test.name, len(sent), len(requested), 100/test.perSecond, requested)
			}
			for second := range 100 / test.perSecond {
				if count := requested[time.Duration(second)*time.Second]; count != test.perSecond {
					t.Fatalf("%s: %d peers were requested after %d seconds, expected %d: %v", test.name, count, second, test.perSecond, requested)
				}
			}
		})
	}
}

// TestFindFilesStop stops a search that waits for a peer that does not answer. The lookup is ended with the search.
func TestFindFilesStop(t *testing.T) {
	testRootPeers(t)

	// The peer has a peer in its peer list that does not process its packets.
	backend, network := testFindBackend(t)
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = 20*time.Second, 20*time.Second
	silentKey, _, _ := ed25519.GenerateKey(rand.Reader)
	_, silent := testSocket(t)
	backend.PeerlistAdd(silentKey, &Connection{backend: backend, Network: network, Address: silent, PortInternal: uint16(silent.Port)})

	testAddFiles(t, backend, "Zebrafish guide 2026.pdf")

	requests := make(chan *dht.InformationRequest, 10)
	send := backend.nodesDHT.SendRequest
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		requests <- request
		send(request)
	}

	stop := make(chan struct{})
	result := make(chan error, 1)
	found := make(chan string, 10)
	started := time.Now()

	go func() {
		result <- backend.FindFiles("zebrafish", stop, func(file blockchain.BlockRecordFile, version, blockNumber uint64) {
			found <- file.GetTag(blockchain.TagName).Text()
		})
	}()

	// The file record of the own blockchain is handed over while the lookup runs.
	select {
	case name := <-found:
		if name != "Zebrafish guide 2026.pdf" {
			t.Fatalf("found '%s'", name)
		}
	case err := <-result:
		t.Fatalf("search returned before it was stopped: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("the file record of the own blockchain was not handed over")
	}

	select {
	case err := <-result:
		t.Fatalf("search returned before it was stopped: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	close(stop)

	select {
	case err := <-result:
		if err != ErrFindFilesStopped {
			t.Fatalf("search that was stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("search did not return within 5 seconds after it was stopped")
	}
	t.Logf("search stopped after %s", time.Since(started).Round(time.Millisecond))

	select {
	case request := <-requests:
		select {
		case <-request.TerminateSignal:
		case <-time.After(5 * time.Second):
			t.Fatalf("the request of the lookup was not ended within 5 seconds after the search was stopped")
		}
	default:
		t.Fatalf("the lookup sent no request")
	}
}
