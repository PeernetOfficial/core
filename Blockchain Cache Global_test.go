/*
File Name:  Blockchain Cache Global_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io/fs"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/blockchainfile"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/search"
	"github.com/PeernetOfficial/core/store"
	"github.com/PeernetOfficial/core/warehouse"
	"github.com/enfipy/locker"
	"gopkg.in/yaml.v3"
)

// testCacheMaxBlockchainSize is the max size of one cached blockchain in the tests, in bytes.
const testCacheMaxBlockchainSize = 256 * blockchain.MaxBlockRoom

// testBlockchainCache gives the backend an empty blockchain cache in a new directory. Up to 4 blockchains are downloaded at the same time.
// The settings of the reasons are those of the configuration of the backend, which are off in a test backend: a test sets a reason with testCacheKeep and testCacheKeepBlocks.
func testBlockchainCache(t *testing.T, backend *Backend) (cache *BlockchainCache) {
	return testBlockchainCacheDirectory(t, backend, t.TempDir())
}

// testBlockchainCacheDirectory gives the backend a blockchain cache with the blockchain files of the directory. Its blockchain files are closed when the test ends.
func testBlockchainCacheDirectory(t *testing.T, backend *Backend, directory string) (cache *BlockchainCache) {
	multi, err := blockchain.InitMultiStore(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(multi.Close)

	cache = &BlockchainCache{backend: backend, BlockchainDirectory: directory, Store: multi, MaxBlockchainSize: testCacheMaxBlockchainSize, peerLock: locker.Initialize(), downloads: make(chan struct{}, 4)}
	multi.FilterBlockchainRebuilt = cache.rebuilt
	backend.GlobalBlockchainCache = cache

	// A reason keeps a blockchain for an hour, unless the configuration of the backend states a time.
	for _, hours := range []*uint16{&backend.Config.CacheRequestedHours, &backend.Config.CacheNeighbourHours, &backend.Config.CacheMetHours, &backend.Config.CacheURIHours, &backend.Config.CacheKeywordHours} {
		if *hours == 0 {
			*hours = 1
		}
	}

	return cache
}

// testCacheFile returns the path of the blockchain file of the blockchain in the directory of the cache, and its size. The size is 0 if there is no file.
func testCacheFile(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey) (path string, size uint64) {
	t.Helper()
	path = filepath.Join(cache.BlockchainDirectory, blockchainfile.FileName(publicKey))

	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, 0
	} else if err != nil {
		t.Fatal(err)
	}

	return path, uint64(info.Size())
}

// testBlocksVersion returns the first count blocks of a blockchain of the private key in the given version. Each block has one profile record.
// The blocks are the same each time for a private key and a version.
func testBlocksVersion(privateKey ed25519.PrivateKey, version uint64, count uint64) (blocks [][]byte) {
	lastHash := make([]byte, protocol.HashSize)

	for n := uint64(0); n < count; n++ {
		// The block header of 118 bytes, the record header of 13 bytes, and the data of the record.
		raw := make([]byte, 118+13+3)
		copy(raw[64:96], lastHash)
		binary.LittleEndian.PutUint64(raw[96:104], version)
		binary.LittleEndian.PutUint64(raw[104:112], n)
		binary.LittleEndian.PutUint32(raw[112:116], uint32(len(raw)))
		binary.LittleEndian.PutUint16(raw[116:118], 1)
		raw[118] = blockchain.RecordTypeProfile
		binary.LittleEndian.PutUint64(raw[119:127], 1000)
		binary.LittleEndian.PutUint32(raw[127:131], 3)
		raw[133] = byte(n)
		copy(raw[0:64], ed25519.Sign(privateKey, raw[64:]))

		blocks = append(blocks, raw)
		lastHash = protocol.HashData(raw)
	}

	return blocks
}

// testCacheStore stores the blocks with the numbers of a blockchain of the private key in the cache, see testBlocksVersion. Blocks of another version that are stored are deleted first.
func testCacheStore(t *testing.T, cache *BlockchainCache, privateKey ed25519.PrivateKey, version uint64, ranges ...protocol.BlockRange) {
	t.Helper()
	publicKey := privateKey.Public().(ed25519.PublicKey)

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil {
		t.Fatal(err)
	} else if found && header.Version != version {
		if err = cache.Store.DeleteBlocks(publicKey); err != nil {
			t.Fatal(err)
		}
		found = false
	}

	if !found {
		header = blockchain.NewBlockchainHeader(publicKey, version)
	}

	blocks := testBlocksVersion(privateKey, version, blocksEnd(ranges))

	for _, stored := range ranges {
		for n := uint64(0); n < stored.Limit; n++ {
			if _, err := cache.Store.IngestBlock(header, blocks[stored.Offset+n]); err != nil {
				t.Fatalf("storing block %d: %v", stored.Offset+n, err)
			}
		}
	}
}

// testCacheKeep sets a reason that asks for the copy of the blockchain: the one of a blockchain that the user asked for.
func testCacheKeep(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey) {
	t.Helper()

	if err := cache.set(publicKey, cacheReasonRequested, true); err != nil {
		t.Fatalf("setting the reason: %v", err)
	}
}

// testCacheKeepBlocks sets a reason that keeps the blocks stored of the blockchain: the one of blocks that were requested for a URI.
func testCacheKeepBlocks(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey) {
	t.Helper()

	if err := cache.set(publicKey, cacheReasonURI, false); err != nil {
		t.Fatalf("setting the reason: %v", err)
	}
}

// testBlockchainAppend appends the count of blocks to the blockchain of the backend.
func testBlockchainAppend(t *testing.T, backend *Backend, count int) {
	for n := 0; n < count; n++ {
		if _, _, status := backend.UserBlockchain.Append([]blockchain.BlockRecordRaw{{Type: blockchain.RecordTypeProfile, Data: []byte{0, 0, byte(n)}}}); status != blockchain.StatusOK {
			t.Fatalf("appending block: status %d", status)
		}
	}
}

// testCacheExpect checks the copy that the cache holds of the blockchain of the owner: its version and height, and that it holds the blocks 0 to height-1 as the owner has them.
// Height 0 means that the cache holds nothing of the blockchain.
func testCacheExpect(t *testing.T, name string, cache *BlockchainCache, owner *Backend, version, height uint64) {
	t.Helper()

	header, found, err := cache.Store.ReadBlockchainHeader(owner.peerPublicKey)
	if err != nil {
		t.Fatalf("%s: reading the header: %v", name, err)
	} else if height == 0 {
		if found {
			t.Fatalf("%s: the cache holds version %d, height %d, expected nothing", name, header.Version, header.Height)
		}
		return
	} else if !found {
		t.Fatalf("%s: the cache holds nothing, expected version %d, height %d", name, version, height)
	} else if header.Version != version || header.Height != height {
		t.Fatalf("%s: the cache holds version %d, height %d, expected version %d, height %d", name, header.Version, header.Height, version, height)
	}

	for n := uint64(0); n < height; n++ {
		expected, _, _ := owner.UserBlockchain.GetBlockRaw(n)
		if raw, found := cache.Store.ReadBlock(owner.peerPublicKey, version, n); !found || !bytes.Equal(raw, expected) {
			t.Fatalf("%s: block %d found %t in the cache, or it differs from the block of the owner", name, n, found)
		}
	}
	if _, found := cache.Store.ReadBlock(owner.peerPublicKey, version, height); found {
		t.Fatalf("%s: block %d found in the cache, above the height", name, height)
	}
}

// TestBlockchainCacheHeight checks the copy of a blockchain that the blockchain cache downloads from its owner, through the packet workers of two backends on the loopback address.
// The height of the copy is the count of blocks it holds, block 0 to height-1. Blocks that are missing are requested with the next update.
func TestBlockchainCacheHeight(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height))
	cache := testBlockchainCache(t, backend)
	peer := testConnect(backend, network, owner, networkOwner)
	testCacheKeep(t, cache, owner.peerPublicKey)
	sent := testGetBlockSent(backend)

	// update reports the version and height to the cache and checks the copy after it.
	update := func(name string, reportVersion, reportHeight, expectVersion, expectHeight uint64) {
		t.Helper()

		peer.BlockchainVersion, peer.BlockchainHeight = reportVersion, reportHeight
		cache.SeenBlockchainVersion(peer)

		testCacheExpect(t, name, cache, owner, expectVersion, expectHeight)
	}

	// The owner reports 2 blocks more than it sends. The download ends at the request that is not answered in full.
	update("owner reports more blocks than it sends", 0, height+2, 0, height)
	if requested := sent(); !slices.Equal(requested, testRanges(0, height+2)) {
		t.Fatalf("owner reports more blocks than it sends: blocks %v requested, expected one request for all blocks", requested)
	}

	// The 2 blocks are available now.
	testBlockchainAppend(t, owner, 2)
	update("missing blocks are available", 0, height+2, 0, height+2)
	update("same height again", 0, height+2, 0, height+2)

	testBlockchainAppend(t, owner, 6)
	update("blockchain grows", 0, height+8, 0, height+8)

	// A new version replaces the copy.
	owner.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, owner, 2)
	update("new version", 1, 2, 1, 2)
	if _, found := cache.Store.ReadBlock(owner.peerPublicKey, 0, 0); found {
		t.Errorf("new version: block 0 of the old version is still in the cache")
	}

	// The copy is deleted if the owner reports a lower height or version than the copy has.
	update("lower height", 1, 1, 0, 0)
	update("download again", 1, 2, 1, 2)
	update("lower version", 0, 5, 0, 0)
}

// TestBlockchainCacheServe checks that a peer answers a block request for a blockchain that it holds a copy of in the blockchain cache, with the blocks of the copy
// and for the version of the copy. The request comes from a third peer, through the packet workers of three backends on the loopback address.
func TestBlockchainCacheServe(t *testing.T) {
	testRootPeers(t)

	height := uint64(4 + mathrand.Intn(5))
	t.Logf("blockchain of %d blocks", height)

	owner, networkOwner := testBackendLive(t, int(height))
	backend, network := testBackendLive(t, 0)
	requester, networkRequester := testBackendLive(t, 0)

	cache := testBlockchainCache(t, backend)
	peerOwner := testConnect(backend, network, owner, networkOwner)
	peer := testConnect(requester, networkRequester, backend, network)

	// request requests the blocks of the blockchain of the owner from the peer with the cache. It returns the blocks it received.
	request := func(name string, version uint64, target protocol.BlockRange, expectRefused bool) (blocks [][]byte) {
		t.Helper()

		blocks, err := testBlockRequest(t, name, peer, owner.peerPublicKey, version, target, 10*time.Second)
		if expectRefused && err != errTransferNotAvailable {
			t.Fatalf("%s: %v returned with %d blocks, expected %v", name, err, len(blocks), errTransferNotAvailable)
		} else if !expectRefused && err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		return blocks
	}

	// expect checks the blocks received against the blocks of the owner from the given number on.
	expect := func(name string, blocks [][]byte, number, count uint64) {
		t.Helper()

		if uint64(len(blocks)) != count {
			t.Fatalf("%s: received %d blocks, expected %d", name, len(blocks), count)
		}
		for n, block := range blocks {
			if expected, _, _ := owner.UserBlockchain.GetBlockRaw(number + uint64(n)); !bytes.Equal(block, expected) {
				t.Errorf("%s: block %d differs from the block of the owner", name, number+uint64(n))
			}
		}
	}

	// A reason is set, and no block of the blockchain is stored yet.
	testCacheKeep(t, cache, owner.peerPublicKey)
	request("no block stored", 0, protocol.BlockRange{Offset: 0, Limit: 1}, true)

	// The cache downloads the blockchain.
	peerOwner.BlockchainVersion, peerOwner.BlockchainHeight = 0, height
	cache.SeenBlockchainVersion(peerOwner)
	testCacheExpect(t, "download", cache, owner, 0, height)

	expect("all blocks", request("all blocks", 0, protocol.BlockRange{Offset: 0, Limit: height}, false), 0, height)
	expect("blocks 1 to 2", request("blocks 1 to 2", 0, protocol.BlockRange{Offset: 1, Limit: 2}, false), 1, 2)
	expect("above the height", request("above the height", 0, protocol.BlockRange{Offset: height - 2, Limit: 1 << 40}, false), height-2, 2)
	request("other version", 1, protocol.BlockRange{Offset: 0, Limit: 1}, true)

	// The owner has a new version of its blockchain, and the cache replaces the copy. The blocks of version 0 are no longer read.
	stored, read := backend.storedBlocks(owner.peerPublicKey, 0)
	if !slices.Equal(stored, testRanges(0, height)) {
		t.Fatalf("version 0 of the copy: blocks %v stored, expected the %d blocks from block 0 on", stored, height)
	} else if _, found := read(0); !found {
		t.Fatalf("block 0 of version 0 of the copy not found")
	}

	owner.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, owner, int(height)+1)
	peerOwner.BlockchainVersion, peerOwner.BlockchainHeight = 1, height+1
	cache.SeenBlockchainVersion(peerOwner)
	testCacheExpect(t, "new version", cache, owner, 1, height+1)

	for n := uint64(0); n < height; n++ {
		if _, found := read(n); found {
			t.Errorf("new version: block %d of version 0 found", n)
		}
	}

	request("version 0 after the new version", 0, protocol.BlockRange{Offset: 0, Limit: 1}, true)
	expect("new version", request("new version", 1, protocol.BlockRange{Offset: 0, Limit: height + 1}, false), 0, height+1)

	// The reason ends and the copy is deleted.
	cache.expire(time.Now().Add(2 * time.Hour))
	testCacheExpect(t, "reason ended", cache, owner, 0, 0)
	request("copy deleted", 1, protocol.BlockRange{Offset: 0, Limit: 1}, true)
}

// testCacheRunning returns whether an update of the copy of the blockchain of the peer is running.
func testCacheRunning(peer *PeerInfo) bool {
	peer.blockchainCacheMutex.Lock()
	defer peer.blockchainCacheMutex.Unlock()

	return peer.blockchainCacheRunning
}

// testCacheWait waits until no update of the copy of the blockchain of the peer is running. It fails the test after the timeout.
func testCacheWait(t *testing.T, name string, peer *PeerInfo, timeout time.Duration) {
	t.Helper()

	for end := time.Now().Add(timeout); testCacheRunning(peer); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: the update is still running after %s", name, timeout)
		}
	}
}

// TestBlockchainCacheUpdate checks when the blockchain cache updates the copy of the blockchain of a peer:
// at once when the peer reports a change of the version or height, otherwise when the last update was started longer ago than blockchainCacheRetry.
// With the later update the cache requests the blocks that the copy is missing.
func TestBlockchainCacheUpdate(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height))
	cache := testBlockchainCache(t, backend)
	peer := testConnect(backend, network, owner, networkOwner)
	testCacheKeep(t, cache, owner.peerPublicKey)

	// The owner reports 2 blocks more than it sends.
	peer.BlockchainVersion, peer.BlockchainHeight = 0, height+2
	peer.remoteBlockchainUpdate(true)
	testCacheWait(t, "change reported", peer, 10*time.Second)
	testCacheExpect(t, "change reported", cache, owner, 0, height)

	// The 2 blocks are available now. Further messages of the owner report the same version and height.
	testBlockchainAppend(t, owner, 2)

	peer.remoteBlockchainUpdate(false)
	if testCacheRunning(peer) {
		t.Fatalf("no change, last update just started: an update was started")
	}
	testCacheExpect(t, "no change, last update just started", cache, owner, 0, height)

	peer.blockchainCacheMutex.Lock()
	peer.blockchainCacheLast = time.Now().Add(-blockchainCacheRetry)
	peer.blockchainCacheMutex.Unlock()

	peer.remoteBlockchainUpdate(false)
	testCacheWait(t, "no change, last update long ago", peer, 10*time.Second)
	testCacheExpect(t, "no change, last update long ago", cache, owner, 0, height+2)
}

// TestBlockchainCacheUpdateRunning checks that one update of the copy of the blockchain of a peer runs at a time.
// A change that the peer reports while an update runs starts the next update when the running one has ended.
// The peer is a socket that does not answer: an update sends one block request and ends when the request times out.
func TestBlockchainCacheUpdateRunning(t *testing.T) {
	testRootPeers(t)

	previous := transferTimeoutFirst
	transferTimeoutFirst = 500 * time.Millisecond
	t.Cleanup(func() { transferTimeoutFirst = previous })

	backend, network := testBackendLive(t, 0)
	cache := testBlockchainCache(t, backend)
	peer, privateKey, socket := testPeerSocket(t, backend, network)
	testCacheKeep(t, cache, peer.PublicKey)

	// requests returns the count of block requests that arrive at the socket of the peer within the time.
	requests := func(wait time.Duration) (count int) {
		for end := time.Now().Add(wait); time.Now().Before(end); {
			if packet := testReadPacket(t, "block request", backend, socket, privateKey, time.Until(end)); packet != nil && packet.Command == protocol.CommandGetBlock {
				count++
			}
		}
		return count
	}

	peer.BlockchainVersion, peer.BlockchainHeight = 0, 5
	peer.remoteBlockchainUpdate(true)
	if count := requests(time.Second); count != 1 || !testCacheRunning(peer) {
		t.Fatalf("change reported: %d block requests, expected 1; update running %t", count, testCacheRunning(peer))
	}

	// Further messages of the peer arrive while the update runs. The last update was started long ago.
	for n := 0; n < 10; n++ {
		peer.blockchainCacheMutex.Lock()
		peer.blockchainCacheLast = time.Now().Add(-blockchainCacheRetry)
		peer.blockchainCacheMutex.Unlock()

		peer.remoteBlockchainUpdate(false)
	}

	// A change is reported while the update runs. The next request follows when the running update has ended.
	peer.BlockchainHeight = 6
	peer.remoteBlockchainUpdate(true)
	if count := requests(time.Second); count != 0 {
		t.Fatalf("messages while the update runs: %d block requests, expected 0", count)
	}
	if packet := testReadPacket(t, "block request", backend, socket, privateKey, 10*time.Second); packet == nil || packet.Command != protocol.CommandGetBlock {
		t.Fatalf("after the running update ended: no block request")
	}

	// No request follows the second update. It ends within 5 seconds: the request times out after 500 ms, which is checked every 4 seconds.
	if count := requests(6 * time.Second); count != 0 || testCacheRunning(peer) {
		t.Fatalf("after the second update: %d block requests, expected 0; update running %t", count, testCacheRunning(peer))
	}
}

// testCacheReasons returns the reasons that are stored for the blockchain.
func testCacheReasons(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey) (reasons map[uint8]blockchain.MultiReason) {
	t.Helper()

	reasons, _, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		t.Fatalf("reading the reasons: %v", err)
	}

	return reasons
}

// TestBlockchainCacheReasons checks that the blockchain cache keeps a copy of a blockchain while a reason is set for it that has not ended:
// a blockchain without a reason is not downloaded, a blockchain that the user asked for is downloaded, and the copy is deleted and removed from the search index when the last reason has ended.
// A reason ends the time of its setting after it was last set, whatever the setting was when it was set, and does not end while that time is 0.
func TestBlockchainCacheReasons(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height-1))
	cache := testBlockchainCache(t, backend)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}

	deleted := 0
	cache.Store.FilterBlockchainDelete = func(multi *blockchain.MultiStore, header *blockchain.MultiBlockchainHeader) { deleted++ }

	// The last block of the owner holds a file.
	file := blockchain.BlockRecordFile{Hash: protocol.HashData([]byte("test")), ID: uuid.New(), Size: 4, Tags: []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, "cachereasons.txt")}}
	if _, _, status := owner.UserBlockchain.AddFiles([]blockchain.BlockRecordFile{file}); status != blockchain.StatusOK {
		t.Fatalf("adding the file: status %d", status)
	}
	searchCount := func() int { return len(backend.SearchIndex.Search("cachereasons")) }

	peer := testConnect(backend, network, owner, networkOwner)
	publicKey := owner.peerPublicKey

	// report passes a message of the owner that reports its blockchain, waits for the update and checks the copy.
	report := func(name string, isUpdate bool, expectHeight uint64) {
		t.Helper()

		peer.BlockchainVersion, peer.BlockchainHeight = 0, height
		peer.remoteBlockchainUpdate(isUpdate)
		testCacheWait(t, name, peer, 10*time.Second)
		testCacheExpect(t, name, cache, owner, 0, expectHeight)
	}

	// Without a reason the blockchain is not downloaded.
	report("no reason, change", true, 0)

	// A blockchain that the user asks for is kept if the setting is on. The own blockchain is not one of the cache.
	if err := cache.Keep(publicKey); err != ErrCacheRequestedOff {
		t.Fatalf("setting off: %v, expected %v", err, ErrCacheRequestedOff)
	} else if isKept, _ := cache.isKept(publicKey); isKept || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("setting off: the blockchain is kept")
	}

	backend.Config.CacheRequested, backend.Config.CacheRequestedHours = true, 2

	if err := cache.Keep(backend.peerPublicKey); err == nil {
		t.Fatalf("the own blockchain is kept in the cache")
	} else if err = cache.Keep(publicKey[:31]); err == nil {
		t.Fatalf("a blockchain with a Peer ID of 31 bytes is kept in the cache")
	} else if len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("%d blockchains in the store, expected none", len(cache.Store.PublicKeys()))
	}

	// The owner is in the peer list: the copy is downloaded at once.
	start := time.Now().Truncate(time.Second)

	if err := cache.Keep(publicKey); err != nil {
		t.Fatal(err)
	}
	testCacheWait(t, "blockchain asked for", peer, 10*time.Second)
	testCacheExpect(t, "blockchain asked for", cache, owner, 0, height)

	if count := searchCount(); count != 1 {
		t.Fatalf("blockchain asked for: %d search results for the file, expected 1", count)
	}

	reasons := testCacheReasons(t, cache, publicKey)
	if reason := reasons[cacheReasonRequested]; len(reasons) != 1 || !reason.Copy || reason.Since.Before(start) || reason.Since.After(time.Now()) || !reason.Last.Equal(reason.Since) {
		t.Fatalf("blockchain asked for: reasons %v", reasons)
	}

	// A reason that is set again keeps the time it was first set.
	since := start.Add(-time.Hour)
	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{cacheReasonRequested: {Since: since, Last: since, Copy: true}}); err != nil {
		t.Fatal(err)
	} else if err = cache.Keep(publicKey); err != nil {
		t.Fatal(err)
	}

	last := testCacheReasons(t, cache, publicKey)[cacheReasonRequested].Last
	if reason := testCacheReasons(t, cache, publicKey)[cacheReasonRequested]; !reason.Since.Equal(since) || last.Before(start) || last.After(time.Now()) {
		t.Fatalf("blockchain asked for again: first set %s, last set %s, expected %s and now", reason.Since, last, since)
	}

	// The reason ends 2 hours after it was last set.
	expectKept := func(name string, kept bool) {
		t.Helper()

		if kept {
			testCacheExpect(t, name, cache, owner, 0, height)
		} else {
			testCacheExpect(t, name, cache, owner, 0, 0)
		}

		if count := searchCount(); (count == 1) != kept || (deleted == 0) != kept {
			t.Fatalf("%s: %d search results for the file, %d blockchains deleted", name, count, deleted)
		}
	}

	cache.expire(last.Add(2*time.Hour - time.Second))
	expectKept("before the end of the reason", true)

	// A change of the setting holds for the reason that is stored. With a time of 0 it has no end.
	backend.Config.CacheRequestedHours = 3
	cache.expire(last.Add(3*time.Hour - time.Second))
	expectKept("time of the setting raised", true)

	backend.Config.CacheRequestedHours = 0
	cache.expire(last.Add(100000 * time.Hour))
	expectKept("time of the setting 0", true)

	if isKept, isCopy := cache.isKept(publicKey); !isKept || !isCopy {
		t.Fatalf("time of the setting 0: kept %t, for the copy %t", isKept, isCopy)
	}

	// A reason whose setting is off ends by its time as well.
	backend.Config.CacheRequested, backend.Config.CacheRequestedHours = false, 2
	cache.expire(last.Add(2*time.Hour - time.Second))
	expectKept("setting off, before the end of the reason", true)

	// The reason has ended: the copy is deleted and removed from the search index.
	cache.expire(last.Add(2 * time.Hour))
	expectKept("reason ended", false)

	if _, size := testCacheFile(t, cache, publicKey); size != 0 || len(cache.Store.PublicKeys()) != 0 || cache.Store.Size() != 0 {
		t.Fatalf("reason ended: blockchain file of %d bytes, %d blockchains in the store of %d bytes", size, len(cache.Store.PublicKeys()), cache.Store.Size())
	}

	report("no reason left, change", true, 0)

	// A reason that is set after it ended is a new one. The reason that ended is still stored.
	backend.Config.CacheRequested = true
	deleted = 0

	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{cacheReasonRequested: {Since: start.Add(-5 * time.Hour), Last: start.Add(-4 * time.Hour), Copy: true}}); err != nil {
		t.Fatal(err)
	} else if isKept, _ := cache.isKept(publicKey); isKept {
		t.Fatalf("reason that has ended: the blockchain is kept")
	}

	if err := cache.Keep(publicKey); err != nil {
		t.Fatal(err)
	}
	testCacheWait(t, "reason set anew", peer, 10*time.Second)
	expectKept("reason set anew", true)

	if reason := testCacheReasons(t, cache, publicKey)[cacheReasonRequested]; reason.Since.Before(start) {
		t.Fatalf("reason set anew: first set %s", reason.Since)
	}

	// Drop ends the reason at once. A second reason keeps the copy.
	if err := cache.set(publicKey, cacheReasonMet, true); err != nil {
		t.Fatal(err)
	} else if err = cache.Drop(publicKey); err != nil {
		t.Fatal(err)
	} else if err = cache.Drop(publicKey); err != nil {
		t.Fatalf("blockchain that is not kept as asked for: %v", err)
	}

	cache.expire(time.Now())
	expectKept("one of two reasons ended", true)

	if reasons := testCacheReasons(t, cache, publicKey); len(reasons) != 1 || reasons[cacheReasonMet].Last.IsZero() {
		t.Fatalf("one of two reasons ended: reasons %v, expected the second one", reasons)
	}

	// A reason without settings has ended.
	now := time.Now()
	for _, number := range []uint8{0, 7, 200} {
		if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{number: {Since: now, Last: now, Copy: true}}); err != nil {
			t.Fatal(err)
		} else if isKept, _ := cache.isKept(publicKey); isKept {
			t.Fatalf("reason %d: the blockchain is kept", number)
		}
	}

	cache.expire(now)
	expectKept("reason without settings", false)

	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := cache.Drop(other); err != nil || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("blockchain without a file: %v, %d blockchains in the store", err, len(cache.Store.PublicKeys()))
	}

	// A blockchain file of another public key under the name of the blockchain is not read: no reason is set, and the file is left as it is.
	misnamed, _, _ := ed25519.GenerateKey(rand.Reader)
	path, _ := testCacheFile(t, cache, misnamed)

	if file, err := blockchainfile.Open(path, publicKey, true); err != nil {
		t.Fatal(err)
	} else if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	content, _ := os.ReadFile(path)

	if err := cache.Keep(misnamed); err == nil {
		t.Fatalf("blockchain file of another public key: a reason was set")
	}

	cache.expire(time.Now().Add(24 * time.Hour))

	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, content) {
		t.Fatalf("blockchain file of another public key: the file changed or is gone (%v)", err)
	}
}

// TestBlockchainCacheKeepLookup checks that the owner of a blockchain that the user asks for is looked up if it is not in the peer list.
func TestBlockchainCacheKeepLookup(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, 2)
	other, networkOther := testBackendLive(t, 0)
	cache := testBlockchainCache(t, backend)
	backend.Config.CacheRequested = true

	// The lookup asks the peer of the routing table.
	peerOther := testConnect(backend, network, other, networkOther)
	backend.nodesDHT.AddNode(&dht.Node{ID: peerOther.PublicKey, Info: peerOther})

	lookups := make(chan []byte, 10)
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		if request.Action == dht.ActionFindNode {
			lookups <- request.Key
		}
		for range request.Nodes {
			request.Done()
		}
	}

	if err := cache.Keep(owner.peerPublicKey); err != nil {
		t.Fatal(err)
	}

	select {
	case key := <-lookups:
		if !bytes.Equal(key, owner.peerPublicKey) {
			t.Fatalf("lookup for %x, expected the owner of the blockchain", key)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("owner that is not in the peer list: no lookup")
	}

	// The owner is in the peer list: no lookup. The first lookup has ended by then: no peer is left to ask.
	testConnect(backend, network, owner, networkOwner)
	time.Sleep(300 * time.Millisecond)
	for len(lookups) > 0 {
		<-lookups
	}

	if err := cache.Keep(owner.peerPublicKey); err != nil {
		t.Fatal(err)
	}

	select {
	case <-lookups:
		t.Fatalf("owner in the peer list: a lookup was started")
	case <-time.After(300 * time.Millisecond):
	}
}

// testCacheCloser adds nodes to the routing table of the backend until the count of its nodes are closer to the public key than the backend is. The node of the public key itself is left out.
// The ID of each node is the Peer ID of the backend with one bit changed to the bit of the public key: each node lies in a bucket of its own.
func testCacheCloser(t *testing.T, backend *Backend, publicKey ed25519.PublicKey, count int) {
	t.Helper()

	// distance returns the XOR distance of the ID to the public key.
	distance := func(id []byte) (distance []byte) {
		distance = make([]byte, len(publicKey))
		subtle.XORBytes(distance, id, publicKey)
		return distance
	}

	stored := make(map[string]struct{})
	for _, node := range backend.nodesDHT.Nodes() {
		stored[string(node.ID)] = struct{}{}

		if !bytes.Equal(node.ID, publicKey) && bytes.Compare(distance(node.ID), distance(backend.peerPublicKey)) < 0 {
			count--
		}
	}

	if count < 0 {
		t.Fatalf("%d nodes more than the count are closer", -count)
	}

	for bit := len(publicKey)*8 - 1; bit >= 0 && count > 0; bit-- {
		id := bytes.Clone(backend.peerPublicKey)
		id[bit/8] ^= 0x80 >> (bit % 8)

		if _, ok := stored[string(id)]; ok || (backend.peerPublicKey[bit/8]^publicKey[bit/8])&(0x80>>(bit%8)) == 0 {
			continue
		}

		backend.nodesDHT.AddNode(&dht.Node{ID: id, Info: &PeerInfo{Backend: backend, PublicKey: id, isVirtual: true}})
		count--
	}

	if count > 0 {
		t.Fatalf("%d nodes were not added", count)
	}
}

// TestBlockchainCacheReported checks the reasons that the blockchain cache sets when a peer reports its blockchain, each if its setting is on:
// Neighbour if this peer is among the 20 closest peers to the peer, and Met. A reason that is set starts the download of the copy.
func TestBlockchainCacheReported(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height))
	cache := testBlockchainCache(t, backend)
	peer := testConnect(backend, network, owner, networkOwner)
	publicKey := owner.peerPublicKey

	// report passes a message of the owner that reports its blockchain and waits for the update. It returns the reasons stored.
	report := func(name string, isUpdate bool) map[uint8]blockchain.MultiReason {
		t.Helper()

		peer.BlockchainVersion, peer.BlockchainHeight = 0, height
		peer.remoteBlockchainUpdate(isUpdate)
		testCacheWait(t, name, peer, 10*time.Second)

		return testCacheReasons(t, cache, publicKey)
	}

	// later makes the last time that the reasons were set for the peer one that is the retry time ago.
	later := func() {
		peer.blockchainCacheMutex.Lock()
		peer.blockchainCacheReported = time.Now().Add(-blockchainCacheRetry)
		peer.blockchainCacheMutex.Unlock()
	}

	// Both settings off: no reason is set, and nothing is downloaded.
	if reasons := report("settings off", true); len(reasons) != 0 || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("settings off: reasons %v, %d blockchains in the store", reasons, len(cache.Store.PublicKeys()))
	}

	// Met: the reason is set with a report of a change, and the copy is downloaded.
	backend.Config.CacheMet = true
	start := time.Now().Truncate(time.Second)

	reasons := report("met", true)
	if reason := reasons[cacheReasonMet]; len(reasons) != 1 || !reason.Copy || reason.Since.Before(start) || !reason.Last.Equal(reason.Since) {
		t.Fatalf("met: reasons %v", reasons)
	}
	testCacheExpect(t, "met", cache, owner, 0, height)

	// A report without a change sets the reason again when the last time is the retry time ago.
	since := start.Add(-3 * time.Hour)
	stored := map[uint8]blockchain.MultiReason{cacheReasonMet: {Since: since, Last: since.Add(time.Hour), Copy: true}}
	backend.Config.CacheMetHours = 4

	if err := cache.Store.WriteReasons(publicKey, stored); err != nil {
		t.Fatal(err)
	}
	if reasons = report("met, no change", false); !reasons[cacheReasonMet].Last.Equal(since.Add(time.Hour)) {
		t.Fatalf("met, no change: reason last set %s, expected it as stored", reasons[cacheReasonMet].Last)
	}

	later()
	if reasons = report("met, last time long ago", false); len(reasons) != 1 || !reasons[cacheReasonMet].Since.Equal(since) || reasons[cacheReasonMet].Last.Before(start) {
		t.Fatalf("met, last time long ago: reasons %v", reasons)
	}
	if reasons = report("met, no change again", false); len(reasons) != 1 {
		t.Fatalf("met, no change again: reasons %v", reasons)
	}

	// Met ends the time of its setting after the last report.
	last := reasons[cacheReasonMet].Last
	if end, hasEnd := cache.reasonEnd(cacheReasonMet, reasons[cacheReasonMet]); !hasEnd || !end.Equal(last.Add(4*time.Hour)) {
		t.Fatalf("met: ends %s (%t), expected 4 hours after %s", end, hasEnd, last)
	}

	// Both settings on, for a peer that this peer is among the closest peers to: both reasons are set.
	backend.Config.CacheNeighbour = true
	backendFar, networkFar := testBackendLive(t, 2)
	peerFar := testConnect(backend, network, backendFar, networkFar)

	peerFar.BlockchainVersion, peerFar.BlockchainHeight = 0, 2
	peerFar.remoteBlockchainUpdate(true)
	testCacheWait(t, "both settings on", peerFar, 10*time.Second)

	if reasons = testCacheReasons(t, cache, backendFar.peerPublicKey); len(reasons) != 2 || !reasons[cacheReasonNeighbour].Copy || !reasons[cacheReasonMet].Copy {
		t.Fatalf("both settings on: reasons %v", reasons)
	}
	testCacheExpect(t, "both settings on", cache, backendFar, 0, 2)

	// Neighbour: with 19 peers that are closer to the owner, this peer is among the 20 closest.
	backend.Config.CacheMet = false
	backend.Config.CacheNeighbourHours = 168
	testCacheCloser(t, backend, publicKey, 19)

	if err := cache.Store.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	}

	reasons = report("neighbour", true)
	if reason := reasons[cacheReasonNeighbour]; len(reasons) != 1 || !reason.Copy || reason.Since.Before(start) || !reason.Last.Equal(reason.Since) {
		t.Fatalf("neighbour: reasons %v", reasons)
	}
	testCacheExpect(t, "neighbour", cache, owner, 0, height)

	// With a 20th peer that is closer, the reason is not set again: it ends by its time.
	testCacheCloser(t, backend, publicKey, 20)

	since = start.Add(-30 * time.Hour)
	stored = map[uint8]blockchain.MultiReason{cacheReasonNeighbour: {Since: since, Last: since.Add(29 * time.Hour), Copy: true}}
	if err := cache.Store.WriteReasons(publicKey, stored); err != nil {
		t.Fatal(err)
	}

	later()
	if reasons = report("no longer neighbour", true); len(reasons) != 1 || !reasons[cacheReasonNeighbour].Last.Equal(since.Add(29*time.Hour)) {
		t.Fatalf("no longer neighbour: reasons %v, expected the one stored", reasons)
	}
	testCacheExpect(t, "no longer neighbour", cache, owner, 0, height)

}

// TestBlockchainCacheNeighbourEnd checks the time at which the reason Neighbour ends: 24 hours after it was last set, and 24 hours later for each 24 hours between the time it was first set
// and the time it was last set, at most the time of the setting after it was last set. With a time of 0 it has no end.
func TestBlockchainCacheNeighbourEnd(t *testing.T) {
	backend := testListingBackend(t, 0)
	cache := testBlockchainCache(t, backend)
	since := time.Unix(1800000000, 0)

	tests := []struct {
		setting uint16        // Time of the setting in hours
		held    time.Duration // Time between the first and the last time the reason was set
		expect  time.Duration // Time after the reason was last set at which it ends
	}{
		{168, 0, 24 * time.Hour},
		{168, 24*time.Hour - time.Second, 24 * time.Hour},
		{168, 24 * time.Hour, 48 * time.Hour},
		{168, 60 * time.Hour, 72 * time.Hour},
		{168, 6*24*time.Hour - time.Second, 6 * 24 * time.Hour},
		{168, 6 * 24 * time.Hour, 7 * 24 * time.Hour},
		{168, 7 * 24 * time.Hour, 7 * 24 * time.Hour},
		{168, 100 * 24 * time.Hour, 7 * 24 * time.Hour},
		{72, 60 * time.Hour, 72 * time.Hour},
		{72, 72 * time.Hour, 72 * time.Hour},
		{50, 30 * time.Hour, 48 * time.Hour},
		{50, 48 * time.Hour, 50 * time.Hour},
		{24, 0, 24 * time.Hour},
		{24, 50 * time.Hour, 24 * time.Hour},
		{5, 0, 5 * time.Hour},
		{5, 50 * time.Hour, 5 * time.Hour},
		{168, -time.Hour, 24 * time.Hour},
		{168, -50 * time.Hour, 24 * time.Hour},
	}

	for _, test := range tests {
		backend.Config.CacheNeighbourHours = test.setting
		reason := blockchain.MultiReason{Since: since, Last: since.Add(test.held), Copy: true}

		end, hasEnd := cache.reasonEnd(cacheReasonNeighbour, reason)
		if !hasEnd || !end.Equal(reason.Last.Add(test.expect)) {
			t.Errorf("setting %d hours, held for %s: ends %s after it was last set (%t), expected %s", test.setting, test.held, end.Sub(reason.Last), hasEnd, test.expect)
		}

		if cache.reasonLive(cacheReasonNeighbour, reason, end) || !cache.reasonLive(cacheReasonNeighbour, reason, end.Add(-time.Second)) {
			t.Errorf("setting %d hours, held for %s: the reason has not ended at its end, or has ended a second before", test.setting, test.held)
		}
	}

	backend.Config.CacheNeighbourHours = 0
	reason := blockchain.MultiReason{Since: since, Last: since.Add(time.Hour), Copy: true}

	if _, hasEnd := cache.reasonEnd(cacheReasonNeighbour, reason); hasEnd || !cache.reasonLive(cacheReasonNeighbour, reason, since.Add(1000000*time.Hour)) {
		t.Errorf("setting 0 hours: the reason ends")
	}
}

// TestBlockchainCacheSettings checks the settings of the reasons in the default configuration, and that each reason is read from its own settings.
func TestBlockchainCacheSettings(t *testing.T) {
	var config Config
	if err := yaml.Unmarshal(ConfigDefault, &config); err != nil {
		t.Fatal(err)
	}

	backend := testListingBackend(t, 0)
	backend.Config = &config
	cache := testBlockchainCache(t, backend)

	tests := []struct {
		number uint8
		isOn   bool
		hours  uint16
	}{
		{cacheReasonRequested, true, 720},
		{cacheReasonNeighbour, true, 168},
		{cacheReasonMet, false, 24},
		{cacheReasonURI, true, 168},
		{cacheReasonKeyword, true, 168},
	}

	for _, test := range tests {
		if isOn, hours, found := cache.reasonSetting(test.number); !found || isOn != test.isOn || hours != test.hours {
			t.Errorf("reason %d: on %t, %d hours, found %t, expected %t and %d", test.number, isOn, hours, found, test.isOn, test.hours)
		}
	}

	for _, number := range []uint8{0, cacheReasonFile, 7, 255} {
		if isOn, hours, found := cache.reasonSetting(number); found || isOn || hours != 0 {
			t.Errorf("reason %d: on %t, %d hours, found %t, expected no settings", number, isOn, hours, found)
		}
	}

	// Each reason other than Neighbour ends the time of its setting after it was last set.
	last := time.Unix(1800000000, 0)
	for _, test := range tests {
		if test.number == cacheReasonNeighbour {
			continue
		}

		reason := blockchain.MultiReason{Since: last, Last: last}
		if end, hasEnd := cache.reasonEnd(test.number, reason); !hasEnd || !end.Equal(last.Add(time.Duration(test.hours)*time.Hour)) {
			t.Errorf("reason %d: ends %s after it was last set (%t), expected %d hours", test.number, end.Sub(last), hasEnd, test.hours)
		}
	}

	// File has no end, and a reason without settings ends when it was last set.
	if _, hasEnd := cache.reasonEnd(cacheReasonFile, blockchain.MultiReason{Since: last, Last: last}); hasEnd {
		t.Errorf("the reason File has an end")
	}
	for _, number := range []uint8{7, 200} {
		if end, hasEnd := cache.reasonEnd(number, blockchain.MultiReason{Since: last, Last: last}); !hasEnd || !end.Equal(last) {
			t.Errorf("reason %d: ends %s after it was last set (%t), expected the time it was last set", number, end.Sub(last), hasEnd)
		}
	}
}

// testBlockchainAppendSize appends the count of blocks to the blockchain of the backend. Each block has a record of a random size between the two sizes.
func testBlockchainAppendSize(t *testing.T, backend *Backend, count, sizeMin, sizeMax int) {
	for n := 0; n < count; n++ {
		data := make([]byte, sizeMin+mathrand.Intn(sizeMax-sizeMin+1))
		rand.Read(data[2:])

		if _, _, status := backend.UserBlockchain.Append([]blockchain.BlockRecordRaw{{Type: blockchain.RecordTypeProfile, Data: data}}); status != blockchain.StatusOK {
			t.Fatalf("appending block: status %d", status)
		}
	}
}

// testBlocksSize returns the size in bytes of the first count blocks of the blockchain of the backend.
func testBlocksSize(t *testing.T, backend *Backend, count uint64) (size uint64) {
	for n := uint64(0); n < count; n++ {
		raw, status, err := backend.UserBlockchain.GetBlockRaw(n)
		if err != nil || status != blockchain.StatusOK {
			t.Fatalf("reading block %d: status %d (%v)", n, status, err)
		}
		size += uint64(len(raw))
	}

	return size
}

// testCacheHeld returns the count of blocks that the cache holds of the blockchain of the owner, as its header states it, and the size in bytes of the blockchain file.
// It checks that the cache holds these blocks as the owner has them, and that the size is the size of one header and of these blocks, as the header states it.
// A blockchain that a reason is set for has a file from that reason on.
func testCacheHeld(t *testing.T, name string, cache *BlockchainCache, owner *Backend) (height, size uint64) {
	t.Helper()
	_, size = testCacheFile(t, cache, owner.peerPublicKey)

	header, found, err := cache.Store.ReadBlockchainHeader(owner.peerPublicKey)
	if err != nil {
		t.Fatalf("%s: reading the header: %v", name, err)
	} else if found {
		if height = header.Height; header.Size != size {
			t.Fatalf("%s: the header states the size %d, the blockchain file has %d", name, header.Size, size)
		}
	}

	testCacheExpect(t, name, cache, owner, 0, height)

	if expected := blockchainfile.HeaderSize + testBlocksSize(t, owner, height); size != expected {
		t.Fatalf("%s: the copy of %d blocks has the size %d, one header and its blocks have %d", name, height, size, expected)
	}

	return height, size
}

// TestBlockchainCacheLimitBlockchain checks the max size of one cached blockchain. A copy takes a further block while it has room for a block of the maximum size:
// a blockchain above the limit is cached from block 0 on up to the limit, and the download continues with a higher limit.
func TestBlockchainCacheLimitBlockchain(t *testing.T) {
	testRootPeers(t)

	count := uint64(12 + mathrand.Intn(8))

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, 0)
	testBlockchainAppendSize(t, owner, int(count), 20000, 32000)
	t.Logf("blockchain of %d blocks, %d bytes", count, testBlocksSize(t, owner, count))

	cache := testBlockchainCache(t, backend)
	peer := testConnect(backend, network, owner, networkOwner)
	testCacheKeep(t, cache, owner.peerPublicKey)

	// update sets the limit, updates the copy and checks it. It returns the count of blocks the copy holds.
	update := func(name string, limit uint64) (height uint64) {
		t.Helper()

		cache.MaxBlockchainSize = limit
		peer.BlockchainVersion, peer.BlockchainHeight = 0, count
		cache.SeenBlockchainVersion(peer)

		height, size := testCacheHeld(t, name, cache, owner)
		t.Logf("%s: limit %d, the copy holds %d blocks, %d bytes", name, limit, height, size)

		if height > 0 && size > limit {
			t.Fatalf("%s: the copy has %d bytes, above the limit of %d", name, size, limit)
		} else if height > 0 && height < count && limit-size >= blockchain.MaxBlockRoom {
			t.Fatalf("%s: the copy holds %d of %d blocks and has room for %d bytes", name, height, count, limit-size)
		} else if total := cache.Store.Size(); total != size {
			t.Fatalf("%s: size of the store %d, of its one copy %d", name, total, size)
		}

		return height
	}

	if height := update("limit below the room of a block", blockchain.MaxBlockRoom-1); height != 0 {
		t.Fatalf("limit below the room of a block: the copy holds %d blocks", height)
	}

	height1 := update("limit of 3 blocks", 3*blockchain.MaxBlockRoom+uint64(mathrand.Intn(blockchain.MaxBlockRoom)))
	if height1 == 0 || height1 >= count {
		t.Fatalf("limit of 3 blocks: the copy holds %d of %d blocks", height1, count)
	}

	if height := update("same limit again", cache.MaxBlockchainSize); height != height1 {
		t.Fatalf("same limit again: the copy holds %d blocks, before %d", height, height1)
	}

	height2 := update("limit of 7 blocks", 7*blockchain.MaxBlockRoom)
	if height2 <= height1 || height2 >= count {
		t.Fatalf("limit of 7 blocks: the copy holds %d of %d blocks, before %d", height2, count, height1)
	}

	if height := update("limit above the size of the blockchain", testCacheMaxBlockchainSize); height != count {
		t.Fatalf("limit above the size of the blockchain: the copy holds %d of %d blocks", height, count)
	}

	// A copy above a lower limit keeps its blocks and takes no further one.
	testBlockchainAppendSize(t, owner, 1, 20000, 32000)

	cache.MaxBlockchainSize = 2 * blockchain.MaxBlockRoom
	peer.BlockchainVersion, peer.BlockchainHeight = 0, count+1
	cache.SeenBlockchainVersion(peer)

	if height, _ := testCacheHeld(t, "limit below the size of the copy", cache, owner); height != count {
		t.Fatalf("limit below the size of the copy: the copy holds %d blocks, expected %d", height, count)
	}
}

// TestBlockchainCacheLimitTotal checks the max size of all cached blockchains. A copy takes a further block while the cache has room for a block of the maximum size.
// The room of a copy that is deleted is available again. Downloads reserve their room, so that together they stay within the limit.
func TestBlockchainCacheLimitTotal(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	owner1, networkOwner1 := testBackendLive(t, 0)
	owner2, networkOwner2 := testBackendLive(t, 0)
	testBlockchainAppendSize(t, owner1, 6, 26000, 32000)
	testBlockchainAppendSize(t, owner2, 6, 26000, 32000)

	cache := testBlockchainCache(t, backend)
	cache.MaxSize = 8*blockchain.MaxBlockRoom + uint64(mathrand.Intn(blockchain.MaxBlockRoom))
	t.Logf("blockchains of %d and %d bytes, limit %d", testBlocksSize(t, owner1, 6), testBlocksSize(t, owner2, 6), cache.MaxSize)

	peer1 := testConnect(backend, network, owner1, networkOwner1)
	peer2 := testConnect(backend, network, owner2, networkOwner2)
	peer1.BlockchainVersion, peer1.BlockchainHeight = 0, 6
	peer2.BlockchainVersion, peer2.BlockchainHeight = 0, 6

	testCacheKeep(t, cache, owner1.peerPublicKey)
	testCacheWait(t, "first blockchain", peer1, 10*time.Second)

	height1, size1 := testCacheHeld(t, "first blockchain", cache, owner1)
	if height1 != 6 || cache.Store.Size() != size1 {
		t.Fatalf("first blockchain: the copy holds %d of 6 blocks, %d bytes; size of the store %d", height1, size1, cache.Store.Size())
	}

	// The second blockchain is cached while the cache has room for a block of the maximum size.
	testCacheKeep(t, cache, owner2.peerPublicKey)
	testCacheWait(t, "second blockchain", peer2, 10*time.Second)

	height2, size2 := testCacheHeld(t, "second blockchain", cache, owner2)
	if height2 == 0 || height2 >= 6 {
		t.Fatalf("second blockchain: the copy holds %d of 6 blocks", height2)
	} else if total := cache.Store.Size(); total != size1+size2 || total > cache.MaxSize || cache.MaxSize-total >= blockchain.MaxBlockRoom {
		t.Fatalf("second blockchain: size of the store %d, of the copies %d and %d, limit %d", total, size1, size2, cache.MaxSize)
	}

	// A full cache downloads nothing.
	cache.SeenBlockchainVersion(peer2)
	if height, _ := testCacheHeld(t, "full cache", cache, owner2); height != height2 {
		t.Fatalf("full cache: the copy holds %d blocks, before %d", height, height2)
	}

	// The first copy is deleted when its reason has ended. The second copy is completed.
	if err := cache.Drop(owner1.peerPublicKey); err != nil {
		t.Fatal(err)
	}
	cache.expire(time.Now())

	if total := cache.Store.Size(); total != size2 {
		t.Fatalf("first copy deleted: size of the store %d, of the copy left %d", total, size2)
	}

	cache.SeenBlockchainVersion(peer2)
	if height, size := testCacheHeld(t, "room available again", cache, owner2); height != 6 || cache.Store.Size() != size {
		t.Fatalf("room available again: the copy holds %d of 6 blocks, %d bytes; size of the store %d", height, size, cache.Store.Size())
	}

	// Room that is reserved is not available to another download.
	if cache.sizeReserved != 0 {
		t.Fatalf("%d bytes are reserved while no download runs", cache.sizeReserved)
	}

	cache.MaxSize = cache.Store.Size() + 12*blockchain.MaxBlockRoom + uint64(mathrand.Intn(blockchain.MaxBlockRoom))
	publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	header := blockchain.NewBlockchainHeader(publicKey, 0)

	if count := cache.reserve(header, 10); count != 10 {
		t.Fatalf("room for 12 blocks: reserved for %d of 10", count)
	} else if count := cache.reserve(header, 10); count != 2 {
		t.Fatalf("room for 2 blocks left: reserved for %d of 10", count)
	} else if count := cache.reserve(header, 1); count != 0 {
		t.Fatalf("no room left: reserved for %d", count)
	} else if cache.hasRoom(header) {
		t.Fatalf("no room left: the cache has room")
	}

	cache.release(10)
	if count := cache.reserve(header, 20); count != 10 {
		t.Fatalf("room for 10 blocks released: reserved for %d of 20", count)
	}

	cache.release(12)
	if cache.sizeReserved != 0 {
		t.Fatalf("%d bytes are reserved after all were released", cache.sizeReserved)
	}

	// The copy itself has room for fewer blocks than the cache.
	header.Size = cache.MaxBlockchainSize - 3*blockchain.MaxBlockRoom - 1
	cache.MaxSize = 0
	if count := cache.reserve(header, 10); count != 3 {
		t.Fatalf("copy with room for 3 blocks: reserved for %d of 10", count)
	}
	cache.release(3)
}

// TestBlockchainCacheDownloads checks the max count of blockchains downloaded at the same time. With a max count of 1 the second download starts when the first has ended.
// The first owner is a socket that does not answer: its download ends when the block request times out.
func TestBlockchainCacheDownloads(t *testing.T) {
	testRootPeers(t)

	previous := transferTimeoutFirst
	transferTimeoutFirst = 500 * time.Millisecond
	t.Cleanup(func() { transferTimeoutFirst = previous })

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, 3)
	cache := testBlockchainCache(t, backend)
	cache.downloads = make(chan struct{}, 1)

	silent, _, _ := testPeerSocket(t, backend, network)
	peer := testConnect(backend, network, owner, networkOwner)
	testCacheKeep(t, cache, silent.PublicKey)
	testCacheKeep(t, cache, owner.peerPublicKey)

	silent.BlockchainVersion, silent.BlockchainHeight = 0, 5
	silent.remoteBlockchainUpdate(true)

	for end := time.Now().Add(5 * time.Second); len(cache.downloads) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the first download did not start")
		}
	}

	// The second download waits for the first one.
	peer.BlockchainVersion, peer.BlockchainHeight = 0, 3
	peer.remoteBlockchainUpdate(true)
	time.Sleep(time.Second)

	if !testCacheRunning(silent) || !testCacheRunning(peer) {
		t.Fatalf("after 1 second: first update running %t, second update running %t", testCacheRunning(silent), testCacheRunning(peer))
	}
	testCacheExpect(t, "first download running", cache, owner, 0, 0)

	testCacheWait(t, "first download", silent, 10*time.Second)
	testCacheWait(t, "second download", peer, 10*time.Second)
	testCacheExpect(t, "first download ended", cache, owner, 0, 3)

	if len(cache.downloads) != 0 {
		t.Fatalf("%d downloads are counted while none runs", len(cache.downloads))
	}

	// With a max count of 0 nothing is downloaded.
	cache.downloads = make(chan struct{})
	testBlockchainAppend(t, owner, 2)

	peer.BlockchainVersion, peer.BlockchainHeight = 0, 5
	peer.remoteBlockchainUpdate(true)
	testCacheWait(t, "max count of 0", peer, 10*time.Second)
	testCacheExpect(t, "max count of 0", cache, owner, 0, 3)
}

// testBlockRaw returns the block of the blockchain of the backend.
func testBlockRaw(t *testing.T, backend *Backend, number uint64) (raw []byte) {
	t.Helper()

	raw, status, err := backend.UserBlockchain.GetBlockRaw(number)
	if err != nil || status != blockchain.StatusOK {
		t.Fatalf("reading block %d: status %d (%v)", number, status, err)
	}

	return raw
}

// testCacheBlocks checks the blocks that the cache stores of the blockchain of the owner: the version, the block ranges, their count, the height and the size in the header,
// and that each block stored is the block of the owner. Without a block range the cache stores no block of the blockchain.
func testCacheBlocks(t *testing.T, name string, cache *BlockchainCache, owner *Backend, version uint64, ranges ...protocol.BlockRange) {
	t.Helper()

	header, found, err := cache.Store.ReadBlockchainHeader(owner.peerPublicKey)
	if err != nil {
		t.Fatalf("%s: reading the header: %v", name, err)
	} else if len(ranges) == 0 {
		if found {
			t.Fatalf("%s: the cache stores the blocks %v of version %d, expected nothing", name, header.Blocks, header.Version)
		}
		return
	} else if !found {
		t.Fatalf("%s: the cache stores nothing, expected the blocks %v of version %d", name, ranges, version)
	} else if header.Version != version || !slices.Equal(header.Blocks, ranges) {
		t.Fatalf("%s: the cache stores the blocks %v of version %d, expected %v of version %d", name, header.Blocks, header.Version, ranges, version)
	}

	count, size, height := uint64(0), uint64(0), uint64(0)
	for _, blocks := range ranges {
		for number := blocks.Offset; number < blocks.Offset+blocks.Limit; number++ {
			raw, found := cache.Store.ReadBlock(owner.peerPublicKey, version, number)
			if !found || !bytes.Equal(raw, testBlockRaw(t, owner, number)) {
				t.Fatalf("%s: block %d found %t in the cache, or it differs from the block of the owner", name, number, found)
			}
			size += uint64(len(raw))
		}
		count += blocks.Limit
	}
	if ranges[0].Offset == 0 {
		height = ranges[0].Limit
	}

	if header.Count != count || header.Height != height {
		t.Fatalf("%s: header with the count %d and the height %d, expected %d and %d", name, header.Count, header.Height, count, height)
	}

	// The size is the size of the blockchain file: the blocks, and one header or more. The file lies in the directory of the cache or in a sub directory.
	if header.Size <= size || (header.Size-size)%blockchainfile.HeaderSize != 0 {
		t.Fatalf("%s: header with the size %d, the blocks have %d bytes", name, header.Size, size)
	} else if _, fileSize := testCacheFile(t, cache, owner.peerPublicKey); fileSize != 0 && fileSize != header.Size {
		t.Fatalf("%s: header with the size %d, the blockchain file has %d bytes", name, header.Size, fileSize)
	}
}

// testGetBlockSent records the block ranges of the Get Block requests that the backend sends. The function returned returns them and starts anew.
func testGetBlockSent(backend *Backend) (sent func() []protocol.BlockRange) {
	var mutex sync.Mutex
	var requested []protocol.BlockRange

	backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		if packet.Command != protocol.CommandGetBlock {
			return
		}

		if msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *packet}); err == nil && msg.Control == protocol.GetBlockControlRequestStart {
			mutex.Lock()
			requested = append(requested, msg.TargetBlocks...)
			mutex.Unlock()
		}
	}

	return func() []protocol.BlockRange {
		mutex.Lock()
		defer mutex.Unlock()

		result := requested
		requested = nil

		return result
	}
}

// TestBlockchainCacheStoreBlock checks that the blockchain cache stores single blocks of a blockchain while a reason is set for it, in any order, and indexes them for search.
// The peer reports the count of the blocks stored, with COMPLETE_BLOCKS if they are the blocks 0 to count-1. A block is stored while the blocks stored of the blockchain and the cache
// have room for a block of the maximum size. A block of a higher version replaces the blocks stored, and a block of a lower version is refused.
func TestBlockchainCacheStoreBlock(t *testing.T) {
	backend := testListingBackend(t, 0)
	owner := testListingBackend(t, 3)
	other := testListingBackend(t, 2)
	cache := testBlockchainCache(t, backend)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	publicKey := owner.peerPublicKey

	// Block 3 of the owner holds a file. Blocks 4 and 5 follow it.
	file := blockchain.BlockRecordFile{Hash: protocol.HashData([]byte("test")), ID: uuid.New(), Size: 4, Tags: []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, "storeblock.txt")}}
	if _, _, status := owner.UserBlockchain.AddFiles([]blockchain.BlockRecordFile{file}); status != blockchain.StatusOK {
		t.Fatalf("adding the file: status %d", status)
	}
	testBlockchainAppend(t, owner, 2)
	searchCount := func() int { return len(backend.SearchIndex.Search("storeblock")) }

	var blocks [6][]byte
	for n := range blocks {
		blocks[n] = testBlockRaw(t, owner, uint64(n))
	}

	// expect checks the blocks that the cache stores, and what the peer reports and serves of the blockchain.
	expect := func(name string, version uint64, flags uint8, ranges ...protocol.BlockRange) {
		t.Helper()

		testCacheBlocks(t, name, cache, owner, version, ranges...)

		count := uint64(0)
		for _, blocks := range ranges {
			count += blocks.Limit
		}

		versionStored, countStored, flagsStored, found := backend.storedBlockchain(publicKey)
		if found != (count > 0) || found && (versionStored != version || countStored != count || flagsStored != flags) {
			t.Fatalf("%s: the peer reports found %t, version %d, count %d, flags %#x, expected version %d, count %d, flags %#x", name, found, versionStored, countStored, flagsStored, version, count, flags)
		}

		if stored, _ := backend.storedBlocks(publicKey, version); !slices.Equal(stored, ranges) {
			t.Fatalf("%s: the peer serves the blocks %v, expected %v", name, stored, ranges)
		}

		if cache.sizeReserved != 0 {
			t.Fatalf("%s: %d bytes are reserved in the cache", name, cache.sizeReserved)
		}
	}

	store := func(name string, raw []byte) {
		t.Helper()

		if err := cache.storeBlock(publicKey, raw, cacheReasonURI); err != nil {
			t.Fatalf("%s: not stored: %v", name, err)
		}
	}

	refuse := func(name string, raw []byte) {
		t.Helper()

		if err := cache.storeBlock(publicKey, raw, cacheReasonURI); err == nil {
			t.Fatalf("%s: block stored", name)
		}
	}

	// Without a reason no block is stored. A reason that has ended is none.
	refuse("no reason", blocks[3])

	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{cacheReasonURI: {Since: time.Now().Add(-3 * time.Hour), Last: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	refuse("reason that has ended", blocks[3])
	expect("no reason", 0, 0)

	// A reason that keeps the blocks stored.
	testCacheKeepBlocks(t, cache, publicKey)
	if isKept, isCopy := cache.isKept(publicKey); !isKept || isCopy {
		t.Fatalf("reason that keeps the blocks stored: kept %t, for the copy %t", isKept, isCopy)
	}

	store("block 3", blocks[3])
	expect("block 3", 0, 0, testRanges(3, 1)...)

	if count := searchCount(); count != 1 {
		t.Fatalf("block 3: %d search results for its file, expected 1", count)
	}
	if _, read := backend.storedBlocks(publicKey, 0); read == nil {
		t.Fatalf("block 3: the peer serves no block")
	} else if raw, found := read(3); !found || !bytes.Equal(raw, blocks[3]) {
		t.Fatalf("block 3: served block found %t, or it differs", found)
	} else if _, found := read(0); found {
		t.Fatalf("block 3: block 0 is served")
	}

	refuse("block stored a second time", blocks[3])
	refuse("block of another owner", testBlockRaw(t, other, 1))
	refuse("data that is not a block", make([]byte, 200))
	expect("blocks refused", 0, 0, testRanges(3, 1)...)

	// A block is stored while the blockchain file of the blockchain has room for a block of the maximum size and a header, 32,768 and 1,024 bytes, and while the cache has.
	const room = 32768 + 1024
	cache.MaxBlockchainSize = blockchainfile.HeaderSize + uint64(len(blocks[3])) + room - 1
	refuse("blocks of the blockchain without room for a block of the maximum size", blocks[5])
	cache.MaxBlockchainSize++
	store("blocks of the blockchain with room for a block of the maximum size", blocks[5])
	cache.MaxBlockchainSize = testCacheMaxBlockchainSize
	expect("block 5", 0, 0, testRanges(3, 1, 5, 1)...)

	cache.MaxSize = cache.Store.Size() + room - 1
	refuse("cache without room for a block of the maximum size", blocks[0])
	cache.MaxSize++
	store("cache with room for a block of the maximum size", blocks[0])
	cache.MaxSize = 0
	expect("block 0", 0, 0, testRanges(0, 1, 3, 1, 5, 1)...)

	store("block 2", blocks[2])
	store("block 1", blocks[1])
	expect("blocks 0 to 3 and block 5", 0, 0, testRanges(0, 4, 5, 1)...)

	// The blocks stored are the blocks 0 to count-1.
	store("block 4", blocks[4])
	expect("all blocks", 0, protocol.BlockchainFlagCompleteBlocks, testRanges(0, 6)...)

	// A block of a higher version replaces the blocks stored. A block of a lower version is refused.
	owner.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, owner, 3)

	store("block of a higher version", testBlockRaw(t, owner, 2))
	expect("block of a higher version", 1, protocol.BlockchainFlagCompleteFiles, testRanges(2, 1)...)

	if count := searchCount(); count != 0 {
		t.Fatalf("block of a higher version: %d search results for the file of the version before", count)
	}
	for n := range blocks {
		if _, found := cache.Store.ReadBlock(publicKey, 0, uint64(n)); found {
			t.Fatalf("block of a higher version: block %d of the version before is stored", n)
		}
	}

	refuse("block of a lower version", blocks[3])
	expect("block of a lower version", 1, protocol.BlockchainFlagCompleteFiles, testRanges(2, 1)...)

	// The reason has ended: the blocks are deleted.
	cache.expire(time.Now().Add(2 * time.Hour))
	expect("reason ended", 0, 0)
	refuse("block after the reason ended", testBlockRaw(t, owner, 2))
}

// TestBlockchainCacheStoreBlockReason checks the reason of a block that is stored: it is set with the block if its setting is on, as a reason that keeps the blocks stored.
// With the setting off, a block is stored while another reason is set for the blockchain, and the reason of the block is not set.
func TestBlockchainCacheStoreBlockReason(t *testing.T) {
	backend := testListingBackend(t, 0)
	owner := testListingBackend(t, 4)
	cache := testBlockchainCache(t, backend)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	publicKey := owner.peerPublicKey

	// The setting is off, and no reason is set: the block is refused, and the blockchain has no file.
	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 0), cacheReasonURI); err == nil {
		t.Fatalf("setting off, no reason: block stored")
	} else if len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("setting off, no reason: the blockchain has a file")
	}

	// The setting is off, and another reason is set: the block is stored, and its reason is not set.
	testCacheKeep(t, cache, publicKey)

	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 0), cacheReasonURI); err != nil {
		t.Fatalf("setting off, another reason: %v", err)
	} else if reasons := testCacheReasons(t, cache, publicKey); len(reasons) != 1 || !reasons[cacheReasonRequested].Copy {
		t.Fatalf("setting off, another reason: reasons %v", reasons)
	}
	testCacheBlocks(t, "setting off, another reason", cache, owner, 0, testRanges(0, 1)...)

	if err := cache.Store.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	}

	// The setting is on: the block is stored, and the reason is set with it.
	backend.Config.CacheURI = true
	start := time.Now().Truncate(time.Second)

	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 2), cacheReasonURI); err != nil {
		t.Fatalf("setting on: %v", err)
	}
	testCacheBlocks(t, "setting on", cache, owner, 0, testRanges(2, 1)...)

	reasons := testCacheReasons(t, cache, publicKey)
	if reason := reasons[cacheReasonURI]; len(reasons) != 1 || reason.Copy || reason.Since.Before(start) || !reason.Last.Equal(reason.Since) {
		t.Fatalf("setting on: reasons %v", reasons)
	} else if isKept, isCopy := cache.isKept(publicKey); !isKept || isCopy {
		t.Fatalf("setting on: kept %t, for the copy %t", isKept, isCopy)
	}

	// A block that is refused leaves the reason as it is. A further block that is stored sets it again.
	stored := blockchain.MultiReason{Since: start.Add(-30 * time.Minute), Last: start.Add(-20 * time.Minute)}
	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{cacheReasonURI: stored}); err != nil {
		t.Fatal(err)
	}

	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 2), cacheReasonURI); err == nil {
		t.Fatalf("block that is stored: stored again")
	} else if reason := testCacheReasons(t, cache, publicKey)[cacheReasonURI]; !reason.Last.Equal(stored.Last) {
		t.Fatalf("block refused: reason last set %s, expected it as stored", reason.Last)
	}

	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 3), cacheReasonURI); err != nil {
		t.Fatalf("further block: %v", err)
	} else if reason := testCacheReasons(t, cache, publicKey)[cacheReasonURI]; !reason.Since.Equal(stored.Since) || reason.Last.Before(start) || reason.Copy {
		t.Fatalf("further block: reason first set %s, last set %s", reason.Since, reason.Last)
	}
	testCacheBlocks(t, "further block", cache, owner, 0, testRanges(2, 2)...)

	// A reason without settings is not set: its block is stored while another reason is set.
	if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 1), 7); err != nil {
		t.Fatalf("reason without settings: %v", err)
	} else if reasons := testCacheReasons(t, cache, publicKey); len(reasons) != 1 {
		t.Fatalf("reason without settings: reasons %v", reasons)
	}
}

// TestBlockchainCacheKeepBlocks checks the two kinds of reason, through the packet workers of three backends on the loopback address.
// A reason that keeps the blocks stored starts no download: the cache stores the blocks that are handed to it, and another peer is served those blocks and is told which ones they are.
// A reason that asks for the copy downloads the blocks that are not stored.
func TestBlockchainCacheKeepBlocks(t *testing.T) {
	testRootPeers(t)

	height := uint64(6 + mathrand.Intn(4))
	single := 1 + uint64(mathrand.Intn(int(height)-2))
	t.Logf("blockchain of %d blocks, block %d is stored on its own", height, single)

	owner, networkOwner := testBackendLive(t, int(height))
	backend, network := testBackendLive(t, 0)
	requester, networkRequester := testBackendLive(t, 0)

	cache := testBlockchainCache(t, backend)
	peerOwner := testConnect(backend, network, owner, networkOwner)
	peer := testConnect(requester, networkRequester, backend, network)
	publicKey := owner.peerPublicKey
	sent := testGetBlockSent(backend)

	// report passes a message of the owner that reports its blockchain and waits for the update. It returns the block ranges that were requested from the owner.
	report := func(name string, version, reportHeight uint64) []protocol.BlockRange {
		t.Helper()

		sent()
		peerOwner.BlockchainVersion, peerOwner.BlockchainHeight = version, reportHeight
		peerOwner.remoteBlockchainUpdate(true)
		testCacheWait(t, name, peerOwner, 10*time.Second)

		return sent()
	}

	// fetch requests the single block from the owner and hands it to the cache.
	fetch := func(name string) {
		t.Helper()

		blocks, err := testBlockRequest(t, name, peerOwner, publicKey, 0, protocol.BlockRange{Offset: single, Limit: 1}, 10*time.Second)
		if err != nil || len(blocks) != 1 {
			t.Fatalf("%s: %d blocks received (%v)", name, len(blocks), err)
		} else if err := cache.storeBlock(publicKey, blocks[0], cacheReasonURI); err != nil {
			t.Fatalf("%s: not stored: %v", name, err)
		}

		testCacheBlocks(t, name, cache, owner, 0, testRanges(single, 1)...)
	}

	// A reason that keeps the blocks stored: the blockchain is not downloaded.
	testCacheKeepBlocks(t, cache, publicKey)
	if requested := report("reason that keeps the blocks stored", 0, height); len(requested) != 0 {
		t.Fatalf("reason that keeps the blocks stored: blocks %v requested", requested)
	}
	testCacheBlocks(t, "reason that keeps the blocks stored", cache, owner, 0)

	fetch("single block")

	if requested := report("single block stored", 0, height); len(requested) != 0 {
		t.Fatalf("single block stored: blocks %v requested", requested)
	}
	testCacheBlocks(t, "single block stored, blockchain reported", cache, owner, 0, testRanges(single, 1)...)

	// Another peer requests blocks: the single block is served.
	blocks, err := testBlockRequest(t, "all blocks requested", peer, publicKey, 0, protocol.BlockRange{Offset: 0, Limit: height}, 10*time.Second)
	if err != nil || len(blocks) != 1 || !bytes.Equal(blocks[0], testBlockRaw(t, owner, single)) {
		t.Fatalf("all blocks requested: %d blocks received (%v), expected block %d", len(blocks), err, single)
	}
	if _, err := testBlockRequest(t, "blocks before the single block requested", peer, publicKey, 0, protocol.BlockRange{Offset: 0, Limit: single}, 10*time.Second); err != errTransferNotAvailable {
		t.Fatalf("blocks before the single block requested: %v, expected %v", err, errTransferNotAvailable)
	}
	if _, err := testBlockRequest(t, "other version requested", peer, publicKey, 1, protocol.BlockRange{Offset: single, Limit: 1}, 10*time.Second); err != errTransferNotAvailable {
		t.Fatalf("other version requested: %v, expected %v", err, errTransferNotAvailable)
	}

	testWait(t, "request for stored data", 10*time.Second, func() {
		version, stored, _, err := peer.SwarmRequestStored(publicKey, testRanges(0, height), nil)
		if err != nil || version != 0 || !slices.Equal(stored, testRanges(single, 1)) {
			t.Errorf("request for stored data: version %d, blocks %v (%v), expected block %d", version, stored, err, single)
		}
	})

	if version, count, flags, found := backend.storedBlockchain(publicKey); !found || version != 0 || count != 1 || flags != protocol.BlockchainFlagCompleteFiles {
		t.Fatalf("single block stored: the peer reports found %t, version %d, count %d, flags %#x", found, version, count, flags)
	}

	// The owner reports a height that the block stored is not below: the block is deleted.
	if requested := report("height at the block stored", 0, single); len(requested) != 0 {
		t.Fatalf("height at the block stored: blocks %v requested", requested)
	}
	testCacheBlocks(t, "height at the block stored", cache, owner, 0)

	report("height above the block again", 0, height)
	fetch("single block again")
	sent()

	// A reason that asks for the copy is set: the blocks that are not stored are downloaded at once.
	testCacheKeep(t, cache, publicKey)
	testCacheWait(t, "reason that asks for the copy", peerOwner, 10*time.Second)
	testCacheExpect(t, "reason that asks for the copy", cache, owner, 0, height)

	if requested := sent(); !slices.Equal(requested, testRanges(0, single, single+1, height-single-1)) {
		t.Fatalf("reason that asks for the copy: blocks %v requested, expected the blocks before and after block %d", requested, single)
	}
	if version, count, flags, found := backend.storedBlockchain(publicKey); !found || version != 0 || count != height || flags != protocol.BlockchainFlagCompleteBlocks|protocol.BlockchainFlagCompleteFiles {
		t.Fatalf("copy: the peer reports found %t, version %d, count %d, flags %#x", found, version, count, flags)
	}

	// The reason that asks for the copy ends. The blocks stay for the other reason, and no further block is downloaded.
	if err := cache.Drop(publicKey); err != nil {
		t.Fatal(err)
	}
	cache.expire(time.Now())
	testCacheExpect(t, "reason that asks for the copy ended", cache, owner, 0, height)

	testBlockchainAppend(t, owner, 2)
	if requested := report("blockchain grows", 0, height+2); len(requested) != 0 {
		t.Fatalf("blockchain grows: blocks %v requested", requested)
	}
	testCacheExpect(t, "blockchain grows", cache, owner, 0, height)

	// A new version of the blockchain: the blocks stored are deleted.
	owner.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, owner, 2)
	if requested := report("new version", 1, 2); len(requested) != 0 {
		t.Fatalf("new version: blocks %v requested", requested)
	}
	testCacheBlocks(t, "new version", cache, owner, 1)
}

// TestBlockchainCacheDownloadGaps checks the download of a copy of which single blocks are stored: the blocks that are not stored are requested, range by range.
// A block that does not match a block stored next to it is refused: the block stored stays, and the download ends at the block refused.
func TestBlockchainCacheDownloadGaps(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	owner1, networkOwner1 := testBackendLive(t, 8)
	owner2, networkOwner2 := testBackendLive(t, 8)
	cache := testBlockchainCache(t, backend)
	peer1 := testConnect(backend, network, owner1, networkOwner1)
	peer2 := testConnect(backend, network, owner2, networkOwner2)
	sent := testGetBlockSent(backend)

	peer1.BlockchainVersion, peer1.BlockchainHeight = 0, 8
	peer2.BlockchainVersion, peer2.BlockchainHeight = 0, 8

	// download stores the blocks in the cache, sets a reason that asks for the copy and waits for the download.
	download := func(name string, peer *PeerInfo, blocks ...[]byte) {
		t.Helper()

		header := blockchain.NewBlockchainHeader(peer.PublicKey, 0)
		for _, raw := range blocks {
			if _, err := cache.Store.IngestBlock(header, raw); err != nil {
				t.Fatalf("%s: block not stored: %v", name, err)
			}
		}

		testCacheKeep(t, cache, peer.PublicKey)
		testCacheWait(t, name, peer, 10*time.Second)
	}

	// Blocks 2 and 5 are stored.
	download("blocks 2 and 5 stored", peer1, testBlockRaw(t, owner1, 2), testBlockRaw(t, owner1, 5))
	testCacheExpect(t, "blocks 2 and 5 stored", cache, owner1, 0, 8)

	if requested := sent(); !slices.Equal(requested, testRanges(0, 2, 3, 2, 6, 2)) {
		t.Fatalf("blocks 2 and 5 stored: blocks %v requested, expected the blocks 0 to 1, 3 to 4 and 6 to 7", requested)
	}

	// A block 3 that its owner signed with another hash of the block before it is stored. Block 2 of the owner is refused, and the download ends at it.
	altered := bytes.Clone(testBlockRaw(t, owner2, 3))
	altered[64] ^= 0xff
	copy(altered[0:64], ed25519.Sign(owner2.peerPrivateKey, altered[64:]))

	download("block 3 with another hash of the block before it", peer2, altered)

	expect := func(name string) {
		t.Helper()

		header, found, err := cache.Store.ReadBlockchainHeader(owner2.peerPublicKey)
		if err != nil || !found || !slices.Equal(header.Blocks, testRanges(0, 2, 3, 1)) || header.Height != 2 || header.Count != 3 {
			t.Fatalf("%s: header found %t (%v) with the blocks %v, expected blocks 0, 1 and 3", name, found, err, header.Blocks)
		} else if raw, found := cache.Store.ReadBlock(owner2.peerPublicKey, 0, 3); !found || !bytes.Equal(raw, altered) {
			t.Fatalf("%s: block 3 found %t, or it differs from the block stored first", name, found)
		}
	}

	expect("block 3 with another hash of the block before it")
	if requested := sent(); !slices.Equal(requested, testRanges(0, 3)) {
		t.Fatalf("block 3 with another hash of the block before it: blocks %v requested, expected the blocks 0 to 2", requested)
	}

	// The next update requests block 2 again.
	cache.SeenBlockchainVersion(peer2)
	expect("next update")
	if requested := sent(); !slices.Equal(requested, testRanges(2, 1)) {
		t.Fatalf("next update: blocks %v requested, expected block 2", requested)
	}
}

// TestBlockchainCacheDirectory checks a blockchain cache that starts with blockchain files in its directory: the blocks and the reasons of a blockchain are those of its file,
// which lies in the directory or in a sub directory of it. A blockchain file without a reason, as one that was exported, is deleted when the reasons are checked.
func TestBlockchainCacheDirectory(t *testing.T) {
	backend := testListingBackend(t, 0)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	directory := t.TempDir()
	cache := testBlockchainCacheDirectory(t, backend, directory)

	var owners [3]*Backend
	for n := range owners {
		owners[n] = testListingBackend(t, 3)
	}

	// The cache stores the blocks 0 and 1 of the first two blockchains, with a reason.
	var stored [2]blockchain.MultiReason

	for n, owner := range owners[:2] {
		testCacheKeepBlocks(t, cache, owner.peerPublicKey)
		for number := uint64(0); number < 2; number++ {
			if err := cache.storeBlock(owner.peerPublicKey, testBlockRaw(t, owner, number), cacheReasonURI); err != nil {
				t.Fatal(err)
			}
		}

		var found bool
		if stored[n], found = testCacheReasons(t, cache, owner.peerPublicKey)[cacheReasonURI]; !found {
			t.Fatalf("blockchain %d: reason not found", n)
		}
	}

	// The files are closed. The file of the second blockchain is moved into a sub directory.
	cache.Store.Close()

	var paths [3]string
	for n, owner := range owners {
		paths[n], _ = testCacheFile(t, cache, owner.peerPublicKey)
	}

	sub := filepath.Join(directory, "sub directory")
	if err := os.Mkdir(sub, os.ModePerm); err != nil {
		t.Fatal(err)
	} else if err = os.Rename(paths[1], filepath.Join(sub, filepath.Base(paths[1]))); err != nil {
		t.Fatal(err)
	}
	paths[1] = filepath.Join(sub, filepath.Base(paths[1]))

	// The file of the third blockchain holds a block and no reason.
	if file, err := blockchainfile.Open(paths[2], owners[2].peerPublicKey, true); err != nil {
		t.Fatal(err)
	} else if err = file.Append(testBlockRaw(t, owners[2], 0), nil); err != nil {
		t.Fatal(err)
	} else if err = file.Close(); err != nil {
		t.Fatal(err)
	}

	// fileSizes returns the size of the files that exist.
	fileSizes := func() (size uint64) {
		for _, path := range paths {
			if info, err := os.Stat(path); err == nil {
				size += uint64(info.Size())
			} else if !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
		}
		return size
	}

	// The cache starts with the three files.
	cache = testBlockchainCacheDirectory(t, backend, directory)

	if stored := len(cache.Store.PublicKeys()); stored != 3 || cache.Store.Size() != fileSizes() {
		t.Fatalf("cache started: %d blockchains of %d bytes, expected 3 of %d bytes", stored, cache.Store.Size(), fileSizes())
	}

	for n, owner := range owners[:2] {
		publicKey := owner.peerPublicKey

		// The dates of a reason are stored in seconds.
		if reason, found := testCacheReasons(t, cache, publicKey)[cacheReasonURI]; !found || reason.Since.Unix() != stored[n].Since.Unix() || reason.Last.Unix() != stored[n].Last.Unix() {
			t.Fatalf("blockchain %d: reason found %t, first set %s, last set %s, expected %s and %s", n, found, reason.Since, reason.Last, stored[n].Since, stored[n].Last)
		} else if isKept, isCopy := cache.isKept(publicKey); !isKept || isCopy {
			t.Fatalf("blockchain %d: kept %t, for the copy %t", n, isKept, isCopy)
		}

		testCacheBlocks(t, "cache started", cache, owner, 0, testRanges(0, 2)...)

		if _, read := backend.storedBlocks(publicKey, 0); read == nil {
			t.Fatalf("blockchain %d: the peer serves no block", n)
		} else if raw, found := read(1); !found || !bytes.Equal(raw, testBlockRaw(t, owner, 1)) {
			t.Fatalf("blockchain %d: served block found %t, or it differs", n, found)
		}

		// A further block is stored in the file where it lies.
		if err := cache.storeBlock(publicKey, testBlockRaw(t, owner, 2), cacheReasonURI); err != nil {
			t.Fatalf("blockchain %d: storing a further block: %v", n, err)
		}

		info, err := os.Stat(paths[n])
		if expected := blockchainfile.HeaderSize + testBlocksSize(t, owner, 3); err != nil || uint64(info.Size()) != expected {
			t.Fatalf("blockchain %d: file with a further block: %v, expected %d bytes", n, err, expected)
		}
	}

	if _, size := testCacheFile(t, cache, owners[1].peerPublicKey); size != 0 {
		t.Fatalf("the blockchain whose file lies in the sub directory has a file in the directory")
	} else if cache.Store.Size() != fileSizes() {
		t.Fatalf("further blocks stored: size of the store %d, of the files %d", cache.Store.Size(), fileSizes())
	}

	// The blockchain without a reason is not kept: it takes no block, and its file is deleted when the reasons are checked.
	if isKept, _ := cache.isKept(owners[2].peerPublicKey); isKept {
		t.Fatalf("blockchain file without a reason: the blockchain is kept")
	} else if err := cache.storeBlock(owners[2].peerPublicKey, testBlockRaw(t, owners[2], 1), cacheReasonURI); err == nil {
		t.Fatalf("blockchain file without a reason: a block was stored")
	}
	testCacheBlocks(t, "blockchain file without a reason", cache, owners[2], 0, testRanges(0, 1)...)

	cache.expire(time.Now())

	if _, err := os.Stat(paths[2]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reasons checked: the blockchain file without a reason exists (%v)", err)
	} else if stored := len(cache.Store.PublicKeys()); stored != 2 || cache.Store.Size() != fileSizes() {
		t.Fatalf("reasons checked: %d blockchains of %d bytes, expected 2 of %d bytes", stored, cache.Store.Size(), fileSizes())
	}
	testCacheBlocks(t, "reasons checked", cache, owners[2], 0)
	testCacheBlocks(t, "reasons checked", cache, owners[0], 0, testRanges(0, 3)...)
	testCacheBlocks(t, "reasons checked", cache, owners[1], 0, testRanges(0, 3)...)

	// The reasons have ended: the files are deleted, also the one in the sub directory.
	cache.expire(time.Now().Add(time.Hour))

	if stored := len(cache.Store.PublicKeys()); stored != 0 || cache.Store.Size() != 0 || fileSizes() != 0 {
		t.Fatalf("reasons ended: %d blockchains of %d bytes, files of %d bytes", stored, cache.Store.Size(), fileSizes())
	}
}

// TestBlockchainCachePermanent checks a blockchain file of the cache that is marked as permanent: the blockchain is kept without a reason and without an end,
// and the mark asks for the copy of the blockchain as a reason set with Keep does. The mark stays when the owner starts a new blockchain version.
// Without the mark and without a reason the file is deleted.
func TestBlockchainCachePermanent(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, 4)
	publicKey := owner.peerPublicKey
	directory := t.TempDir()
	path := filepath.Join(directory, blockchainfile.FileName(publicKey))

	// mark sets or removes the mark of the file while the cache does not have it open.
	mark := func(permanent bool) {
		t.Helper()

		file, err := blockchainfile.Open(path, publicKey, true)
		if err != nil {
			t.Fatal(err)
		} else if err = file.SetPermanent(permanent); err != nil {
			t.Fatal(err)
		} else if err = file.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// A file without a block that is marked as permanent lies in the directory when the cache starts.
	mark(true)
	cache := testBlockchainCacheDirectory(t, backend, directory)
	peer := testConnect(backend, network, owner, networkOwner)
	sent := testGetBlockSent(backend)

	// expect checks that the blockchain is kept for its copy, without a reason, and that its file is marked.
	expect := func(name string) {
		t.Helper()

		if isKept, isCopy := cache.isKept(publicKey); !isKept || !isCopy {
			t.Fatalf("%s: kept %t, for the copy %t", name, isKept, isCopy)
		} else if reasons, permanent, err := cache.Store.ReadReasons(publicKey); err != nil || len(reasons) != 0 || !permanent {
			t.Fatalf("%s: %d reasons, permanent %t (%v)", name, len(reasons), permanent, err)
		}
	}

	expect("cache started")

	// The file stays when the reasons are checked, at any time.
	cache.expire(time.Now().Add(100 * 365 * 24 * time.Hour))
	expect("reasons checked")

	if _, size := testCacheFile(t, cache, publicKey); size != blockchainfile.HeaderSize {
		t.Fatalf("reasons checked: blockchain file of %d bytes, expected a header", size)
	}

	// The blockchain is downloaded when its owner reports it.
	peer.BlockchainVersion, peer.BlockchainHeight = 0, 4
	cache.SeenBlockchainVersion(peer)
	testCacheExpect(t, "owner reports its blockchain", cache, owner, 0, 4)

	if requested := sent(); !slices.Equal(requested, testRanges(0, 4)) {
		t.Fatalf("owner reports its blockchain: blocks %v requested, expected one request for all blocks", requested)
	}

	// A reason that is set and ends leaves the copy. A reason set for a file that is marked starts no update, since the mark asks for the copy already.
	if err := cache.set(publicKey, cacheReasonRequested, true); err != nil {
		t.Fatal(err)
	} else if testCacheRunning(peer) {
		t.Fatalf("reason set: an update of the copy is running")
	} else if err = cache.Drop(publicKey); err != nil {
		t.Fatal(err)
	}

	cache.expire(time.Now().Add(2 * time.Hour))
	expect("reason ended")
	testCacheExpect(t, "reason ended", cache, owner, 0, 4)

	// A new version replaces the copy. The file keeps the mark.
	owner.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, owner, 2)

	peer.BlockchainVersion, peer.BlockchainHeight = 1, 2
	cache.SeenBlockchainVersion(peer)
	testCacheExpect(t, "new version", cache, owner, 1, 2)
	expect("new version")

	cache.Store.Close()
	if file, err := blockchainfile.Open(path, publicKey, false); err != nil {
		t.Fatal(err)
	} else if permanent, version, count := file.Permanent(), file.Version(), file.Count(); file.Close() != nil || !permanent || version != 1 || count != 2 {
		t.Fatalf("new version: file permanent %t with %d blocks of the version %d", permanent, count, version)
	}

	// The mark is removed: the file is deleted when the reasons are checked.
	mark(false)
	cache = testBlockchainCacheDirectory(t, backend, directory)

	if isKept, _ := cache.isKept(publicKey); isKept {
		t.Fatalf("mark removed: the blockchain is kept")
	}

	cache.expire(time.Now())
	testCacheExpect(t, "mark removed", cache, owner, 0, 0)

	if _, size := testCacheFile(t, cache, publicKey); size != 0 || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("mark removed: blockchain file of %d bytes, %d blockchains in the store", size, len(cache.Store.PublicKeys()))
	}
}

// TestBlockchainCacheRebuilt checks a blockchain file of the cache that does not hold a block it lists. When that is met, the file is rebuilt from its blocks:
// the block is no longer stored and no longer found by search, the other blocks are, and the block is downloaded again with the next update.
func TestBlockchainCacheRebuilt(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, 2)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	cache := testBlockchainCache(t, backend)
	publicKey := owner.peerPublicKey

	// The blocks 2 and 3 of the owner hold a file each.
	for _, name := range []string{"rebuiltlost.txt", "rebuiltkept.txt"} {
		file := blockchain.BlockRecordFile{Hash: protocol.HashData([]byte(name)), ID: uuid.New(), Size: 4, Tags: []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, name)}}
		if _, _, status := owner.UserBlockchain.AddFiles([]blockchain.BlockRecordFile{file}); status != blockchain.StatusOK {
			t.Fatalf("adding the file: status %d", status)
		}
	}
	searchCount := func(term string) int { return len(backend.SearchIndex.Search(term)) }

	peer := testConnect(backend, network, owner, networkOwner)
	testCacheKeep(t, cache, publicKey)
	sent := testGetBlockSent(backend)

	peer.BlockchainVersion, peer.BlockchainHeight = 0, 4
	cache.SeenBlockchainVersion(peer)
	testCacheExpect(t, "copy", cache, owner, 0, 4)
	sent()

	if lost, kept := searchCount("rebuiltlost"), searchCount("rebuiltkept"); lost != 1 || kept != 1 {
		t.Fatalf("copy: %d and %d search results for the files, expected 1 each", lost, kept)
	}

	// A byte of block 2 changes in the file while it is closed.
	cache.Store.Close()

	path, _ := testCacheFile(t, cache, publicKey)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	data[blockchainfile.HeaderSize+testBlocksSize(t, owner, 2)+uint64(mathrand.Intn(len(testBlockRaw(t, owner, 2))))] ^= byte(1 + mathrand.Intn(255))
	if err := os.WriteFile(path, data, 0666); err != nil {
		t.Fatal(err)
	}

	// The block is not found when it is read. The blocks left are indexed for search again.
	if _, found := cache.Store.ReadBlock(publicKey, 0, 2); found {
		t.Fatalf("byte changed: the block was found")
	}

	for end := time.Now().Add(5 * time.Second); searchCount("rebuiltlost") != 0 || searchCount("rebuiltkept") != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("file rebuilt: %d and %d search results for the files, expected 0 and 1", searchCount("rebuiltlost"), searchCount("rebuiltkept"))
		}
	}

	testCacheBlocks(t, "file rebuilt", cache, owner, 0, testRanges(0, 2, 3, 1)...)

	if _, size := testCacheFile(t, cache, publicKey); size != blockchainfile.HeaderSize+testBlocksSize(t, owner, 4)-uint64(len(testBlockRaw(t, owner, 2))) || cache.Store.Size() != size {
		t.Fatalf("file rebuilt: blockchain file of %d bytes, size of the store %d", size, cache.Store.Size())
	}

	// The block is downloaded again.
	cache.SeenBlockchainVersion(peer)
	testCacheExpect(t, "next update", cache, owner, 0, 4)

	if requested := sent(); !slices.Equal(requested, testRanges(2, 1)) {
		t.Fatalf("next update: blocks %v requested, expected block 2", requested)
	} else if lost, kept := searchCount("rebuiltlost"), searchCount("rebuiltkept"); lost != 1 || kept != 1 {
		t.Fatalf("next update: %d and %d search results for the files, expected 1 each", lost, kept)
	}
}

// TestBlockchainCacheInit checks the start of the blockchain cache: it takes the blockchain files of the directory of the setting BlockchainGlobal and the limits of the settings,
// and it checks the reasons at start, so that a blockchain file without a reason is deleted. Without a directory, or with one that cannot be used, the peer has no cache.
func TestBlockchainCacheInit(t *testing.T) {
	directory := t.TempDir()
	kept, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	last := time.Now()

	// Two blockchain files without a block, one of them with a reason.
	for _, publicKey := range []ed25519.PublicKey{kept, other} {
		file, err := blockchainfile.Open(filepath.Join(directory, blockchainfile.FileName(publicKey)), publicKey, true)
		if err != nil {
			t.Fatal(err)
		}

		if publicKey.Equal(kept) {
			if err = file.SetLocal(blockchainfile.Local{Reasons: []blockchainfile.Reason{{Number: cacheReasonRequested, Since: last, Last: last}}}); err != nil {
				t.Fatal(err)
			}
		}

		if err = file.Close(); err != nil {
			t.Fatal(err)
		}
	}

	backend := testListingBackend(t, 0)
	backend.Config = &Config{BlockchainGlobal: directory, CacheMaxBlockchainSize: 500000, CacheMaxSize: 900000, CacheMaxDownloads: 3, CacheRequestedHours: 1}
	backend.initBlockchainCache()

	cache := backend.GlobalBlockchainCache
	if cache == nil {
		t.Fatal("the peer has no blockchain cache")
	}
	t.Cleanup(cache.Store.Close)

	if cache.BlockchainDirectory != directory || cache.MaxBlockchainSize != 500000 || cache.MaxSize != 900000 || cap(cache.downloads) != 3 || cache.Store.FilterBlockchainRebuilt == nil {
		t.Fatalf("cache of the directory '%s' with the limits %d and %d, %d downloads at the same time", cache.BlockchainDirectory, cache.MaxBlockchainSize, cache.MaxSize, cap(cache.downloads))
	}

	// The reasons are checked at start.
	for end := time.Now().Add(5 * time.Second); len(cache.Store.PublicKeys()) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d blockchains in the cache, expected the one with a reason", len(cache.Store.PublicKeys()))
		}
	}

	if reason, found := testCacheReasons(t, cache, kept)[cacheReasonRequested]; !found || reason.Last.Unix() != last.Unix() {
		t.Fatalf("reason of the blockchain file: found %t, last set %s", found, reason.Last)
	} else if _, size := testCacheFile(t, cache, other); size != 0 {
		t.Fatalf("the blockchain file without a reason exists")
	}

	// No directory, and a directory that cannot be created: its path is the one of a file.
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte{1}, 0666); err != nil {
		t.Fatal(err)
	}

	for _, setting := range []string{"", path} {
		backend := testListingBackend(t, 0)
		backend.Config = &Config{BlockchainGlobal: setting, LogTarget: 3}
		backend.initBlockchainCache()

		if backend.GlobalBlockchainCache != nil {
			t.Fatalf("setting '%s': the peer has a blockchain cache", setting)
		}
	}
}

// TestBlockchainCacheFile checks the reason File. A download sets it for the blockchain of the file record, with a file that the warehouse stores data of. It keeps the blocks that are stored of the blockchain
// and has no end: it is removed once the warehouse stores no file that was downloaded for the blockchain, when the reasons that have ended are removed.
func TestBlockchainCacheFile(t *testing.T) {
	backend := testListingBackend(t, 0)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	cache := testBlockchainCache(t, backend)
	backend.Config.CacheURI = true

	ownerKey, ownerPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	start := time.Now().Truncate(time.Second)

	// download stores a file in the warehouse and downloads it for the blockchain: the warehouse stores it whole, and the download returns without a peer.
	download := func(blockchainPublicKey ed25519.PublicKey) (hash []byte) {
		t.Helper()

		hash = testSwarmDownloaded(t, backend)
		if err := backend.FileDownload(testDownloadRecord(blockchainPublicKey, hash, 1000), testDownloadVersion, testDownloadBlock, nil, 1, nil); err != nil {
			t.Fatalf("download of a file that is stored: %v", err)
		}

		return hash
	}

	// expect fails the test unless the reasons of the blockchain are the ones with the numbers, and the cache stores the count of blocks of it.
	expect := func(name string, blockchainPublicKey ed25519.PublicKey, count uint64, numbers ...uint8) {
		t.Helper()

		reasons := testCacheReasons(t, cache, blockchainPublicKey)
		for _, number := range numbers {
			if _, ok := reasons[number]; !ok || len(reasons) != len(numbers) {
				t.Fatalf("%s: reasons %v, expected the reasons %v", name, reasons, numbers)
			}
		}
		if len(numbers) == 0 && (len(reasons) != 0 || slices.ContainsFunc(cache.Store.PublicKeys(), func(publicKey ed25519.PublicKey) bool { return publicKey.Equal(blockchainPublicKey) })) {
			t.Fatalf("%s: reasons %v, or the blockchain has a blockchain file", name, reasons)
		}

		if _, stored, _, _ := backend.storedBlockchain(blockchainPublicKey); stored != count {
			t.Fatalf("%s: %d blocks stored, expected %d", name, stored, count)
		}
	}

	// The blocks 0 to 2 of the blockchain were requested for a URI. A file is downloaded for the blockchain: the reason File is set, as one that keeps the blocks stored.
	testCacheStore(t, cache, ownerPrivateKey, 0, testRanges(0, 3)...)
	testCacheKeepBlocks(t, cache, ownerKey)

	hash1 := download(ownerKey)
	expect("file downloaded", ownerKey, 3, cacheReasonURI, cacheReasonFile)

	if reason := testCacheReasons(t, cache, ownerKey)[cacheReasonFile]; reason.Copy || reason.Since.Before(start) || reason.Since.After(time.Now()) {
		t.Fatalf("file downloaded: reason %+v", reason)
	} else if isKept, isCopy := cache.isKept(ownerKey); !isKept || isCopy {
		t.Fatalf("file downloaded: kept %t, for the copy %t", isKept, isCopy)
	}

	// The reason URI ends after its hour. The reason File has no end.
	cache.expire(start.Add(2 * time.Hour))
	expect("URI ended", ownerKey, 3, cacheReasonFile)

	cache.expire(start.Add(100 * 365 * 24 * time.Hour))
	expect("100 years later", ownerKey, 3, cacheReasonFile)

	// A second file is downloaded for the blockchain, and the first one is deleted: the reason stays.
	hash2 := download(ownerKey)
	if status, err := backend.UserWarehouse.DeleteFile(hash1); status != warehouse.StatusOK {
		t.Fatalf("deleting file 1: status %d: %v", status, err)
	}
	cache.expire(time.Now())
	expect("first file deleted", ownerKey, 3, cacheReasonFile)

	// A further fragment of the file is stored, which a peer sent: the blockchain is stored for the file already, and the reason is left as it was set.
	before := blockchain.MultiReason{Since: start.Add(-2 * time.Hour), Last: start.Add(-time.Hour)}
	if err := cache.Store.WriteReasons(ownerKey, map[uint8]blockchain.MultiReason{cacheReasonFile: before}); err != nil {
		t.Fatal(err)
	}

	senderKey, _, _ := ed25519.GenerateKey(rand.Reader)
	fragment := &fileDownload{backend: backend, blockchainPublicKey: ownerKey, fileID: testDownloadID(ownerKey, hash2), version: testDownloadVersion, blockNumber: testDownloadBlock, hash: hash2}
	if err := fragment.join(&fileSource{peer: &PeerInfo{Backend: backend, PublicKey: senderKey}}); err != nil {
		t.Fatalf("further fragment: %v", err)
	}
	if reason := testCacheReasons(t, cache, ownerKey)[cacheReasonFile]; !reason.Since.Equal(before.Since) || !reason.Last.Equal(before.Last) {
		t.Fatalf("further fragment: reason first set %s, last set %s, expected it as it was set", reason.Since, reason.Last)
	}

	// The reason is not stored, and the file is downloaded for the blockchain again: the reason is set with the call, for the file that is stored.
	if err := cache.Store.WriteReasons(ownerKey, map[uint8]blockchain.MultiReason{cacheReasonMet: {Since: start, Last: start}}); err != nil {
		t.Fatal(err)
	} else if err = backend.FileDownload(testDownloadRecord(ownerKey, hash2, 1000), testDownloadVersion, testDownloadBlock, nil, 1, nil); err != nil {
		t.Fatalf("second download of the file: %v", err)
	}
	expect("downloaded again", ownerKey, 3, cacheReasonMet, cacheReasonFile)

	cache.expire(start.Add(2 * time.Hour))
	expect("Met ended", ownerKey, 3, cacheReasonFile)

	// A backend without a warehouse does not know the files: the reason stays.
	wh := backend.UserWarehouse
	backend.UserWarehouse = nil
	cache.expire(time.Now())
	expect("no warehouse", ownerKey, 3, cacheReasonFile)
	backend.UserWarehouse = wh

	// A file is downloaded for a blockchain that the cache stores no block of, with the setting of the reason URI off: the reason File is set, and a block that is requested for a URI is stored.
	backend.Config.CacheURI = false

	hash3 := download(otherKey)
	expect("blockchain without a block", otherKey, 0, cacheReasonFile)

	if err := cache.storeBlock(otherKey, testBlocksVersion(otherPrivateKey, 0, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("block for a URI: %v", err)
	}
	expect("block for a URI", otherKey, 1, cacheReasonFile)

	// The last file of each blockchain is deleted: the reason is removed, and the blockchain file with it.
	// A blockchain that no file was downloaded for keeps the reason that is set for it.
	plainKey, plainPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	testCacheStore(t, cache, plainPrivateKey, 0, testRanges(0, 2)...)
	testCacheKeepBlocks(t, cache, plainKey)

	for _, hash := range [][]byte{hash2, hash3} {
		if status, err := backend.UserWarehouse.DeleteFile(hash); status != warehouse.StatusOK {
			t.Fatalf("deleting a file: status %d: %v", status, err)
		}
	}
	expect("files deleted, reasons not checked", ownerKey, 3, cacheReasonFile)

	cache.expire(time.Now())
	expect("files deleted", ownerKey, 0)
	expect("files deleted", otherKey, 0)
	expect("blockchain without a file", plainKey, 2, cacheReasonURI)

	if err := cache.Store.DeleteBlockchain(plainKey); err != nil {
		t.Fatal(err)
	}

	// A file of the own blockchain: no reason is set.
	download(backend.peerPublicKey)
	if count := len(cache.Store.PublicKeys()); count != 0 {
		t.Fatalf("file of the own blockchain: %d blockchain files", count)
	}
}
