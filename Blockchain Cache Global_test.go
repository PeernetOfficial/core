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
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/search"
	"github.com/PeernetOfficial/core/store"
	"github.com/enfipy/locker"
)

// testCacheMaxBlockchainSize is the max size of one cached blockchain in the tests, in bytes.
const testCacheMaxBlockchainSize = 256 * blockchain.MaxBlockRoom

// testBlockchainCache gives the backend an empty blockchain cache in a new directory. Up to 4 blockchains are downloaded at the same time.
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

// testReason is the reason for which the tests keep a blockchain in the cache.
const testReason = 1

// testCacheKeep sets a reason to keep the blockchain in the cache for an hour.
func testCacheKeep(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey) {
	t.Helper()

	if err := cache.Keep(publicKey, testReason, time.Now().Add(time.Hour)); err != nil {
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

// testCacheReported sets a filter that counts the blockchains reported to the client. It returns the counter.
func testCacheReported(backend *Backend) (count *int) {
	count = new(int)
	backend.Filters.BlockchainReported = func(peer *PeerInfo) { *count++ }

	return count
}

// TestBlockchainCacheReasons checks that the blockchain cache keeps a copy of a blockchain while a reason is set for it:
// a blockchain without a reason is reported to the client and not downloaded, a reason that is set starts the download,
// and the copy is deleted and removed from the search index when the last reason has ended.
func TestBlockchainCacheReasons(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height-1))
	cache := testBlockchainCache(t, backend)
	backend.SearchIndex = &search.SearchIndexStore{Database: store.NewMemoryStore()}
	reported := testCacheReported(backend)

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

	// report passes a message of the owner that reports its blockchain, waits for the update and checks the count of reports to the client and the copy.
	report := func(name string, isUpdate bool, expectReported int, expectHeight uint64) {
		t.Helper()

		peer.BlockchainVersion, peer.BlockchainHeight = 0, height
		peer.remoteBlockchainUpdate(isUpdate)
		testCacheWait(t, name, peer, 10*time.Second)

		if *reported != expectReported {
			t.Fatalf("%s: %d reports to the client, expected %d", name, *reported, expectReported)
		}
		testCacheExpect(t, name, cache, owner, 0, expectHeight)
	}

	// Without a reason the blockchain is reported and not downloaded.
	report("no reason, change", true, 1, 0)
	report("no reason, no change", false, 1, 0)

	peer.blockchainCacheMutex.Lock()
	peer.blockchainCacheReported = time.Now().Add(-blockchainCacheRetry)
	peer.blockchainCacheMutex.Unlock()

	report("no reason, last report long ago", false, 2, 0)
	report("no reason, no change again", false, 2, 0)

	// A reason is set while the owner is in the peer list: the copy is downloaded at once.
	start := time.Now().Truncate(time.Second)
	until1 := start.Add(time.Hour)

	if err := cache.Keep(publicKey, 1, until1); err != nil {
		t.Fatal(err)
	}
	testCacheWait(t, "reason set", peer, 10*time.Second)
	testCacheExpect(t, "reason set", cache, owner, 0, height)

	if count := searchCount(); count != 1 {
		t.Fatalf("reason set: %d search results for the file, expected 1", count)
	}

	if since, until, found := cache.Reason(publicKey, 1); !found || !until.Equal(until1) || since.Before(start) || since.After(time.Now()) {
		t.Fatalf("reason set: found %t, set %s, ends %s", found, since, until)
	} else if _, _, found := cache.Reason(publicKey, 2); found {
		t.Fatalf("reason set: another reason found")
	}

	// A reason that is set again keeps the time it was set and takes the new end.
	since1 := start.Add(-time.Hour)
	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{1: {Since: since1, Until: until1}}); err != nil {
		t.Fatal(err)
	}

	until1 = start.Add(90 * time.Minute)
	until2 := start.Add(2 * time.Hour)

	if err := cache.Keep(publicKey, 1, until1); err != nil {
		t.Fatal(err)
	} else if err := cache.Keep(publicKey, 2, until2); err != nil {
		t.Fatal(err)
	}

	if since, until, found := cache.Reason(publicKey, 1); !found || !since.Equal(since1) || !until.Equal(until1) {
		t.Fatalf("reason set again: found %t, set %s, ends %s", found, since, until)
	} else if _, until, found := cache.Reason(publicKey, 2); !found || !until.Equal(until2) {
		t.Fatalf("second reason: found %t, ends %s", found, until)
	}

	// One of two reasons is ended: the copy stays.
	if err := cache.Drop(publicKey, 1); err != nil {
		t.Fatal(err)
	} else if _, _, found := cache.Reason(publicKey, 1); found {
		t.Fatalf("reason ended: it is found")
	}

	cache.expire(time.Now())
	testCacheExpect(t, "one of two reasons ended", cache, owner, 0, height)

	if reasons, _, err := cache.Store.ReadReasons(publicKey); err != nil || len(reasons) != 1 || !reasons[2].Until.Equal(until2) {
		t.Fatalf("one of two reasons ended: %d reasons stored (%v), expected the second one", len(reasons), err)
	}

	cache.expire(until2.Add(-time.Second))
	testCacheExpect(t, "before the end of the last reason", cache, owner, 0, height)

	if count := searchCount(); count != 1 || deleted != 0 {
		t.Fatalf("before the end of the last reason: %d search results for the file, %d blockchains deleted", count, deleted)
	}

	// The last reason has ended: the copy is deleted and removed from the search index.
	cache.expire(until2)
	testCacheExpect(t, "last reason ended", cache, owner, 0, 0)

	if count := searchCount(); count != 0 || deleted != 1 {
		t.Fatalf("last reason ended: %d search results for the file, %d blockchains deleted, expected 0 and 1", count, deleted)
	}

	if _, size := testCacheFile(t, cache, publicKey); size != 0 || len(cache.Store.PublicKeys()) != 0 || cache.Store.Size() != 0 {
		t.Fatalf("last reason ended: blockchain file of %d bytes, %d blockchains in the store of %d bytes", size, len(cache.Store.PublicKeys()), cache.Store.Size())
	}

	report("no reason left, change", true, 3, 0)

	// A reason that is set after it ended is a new one. The reason that ended is still stored.
	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{testReason: {Since: start.Add(-2 * time.Hour), Until: start.Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	testCacheKeep(t, cache, publicKey)
	testCacheWait(t, "reason set anew", peer, 10*time.Second)
	testCacheExpect(t, "reason set anew", cache, owner, 0, height)

	if since, _, found := cache.Reason(publicKey, testReason); !found || since.Before(start) {
		t.Fatalf("reason set anew: found %t, set %s", found, since)
	}

	// A blockchain has room for 8 reasons. The 9th is refused, and the reasons set stay.
	for reason := uint8(2); reason <= blockchain.MaxReasons; reason++ {
		if err := cache.Keep(publicKey, reason, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("reason %d: %v", reason, err)
		}
	}

	if err := cache.Keep(publicKey, blockchain.MaxReasons+1, time.Now().Add(time.Hour)); err == nil {
		t.Fatalf("a 9th reason was set")
	} else if reasons, _, err := cache.Store.ReadReasons(publicKey); err != nil || len(reasons) != blockchain.MaxReasons {
		t.Fatalf("9th reason refused: %d reasons stored (%v), expected 8", len(reasons), err)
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

	if err := cache.Keep(misnamed, testReason, time.Now().Add(time.Hour)); err == nil {
		t.Fatalf("blockchain file of another public key: a reason was set")
	}

	cache.expire(time.Now().Add(24 * time.Hour))

	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, content) {
		t.Fatalf("blockchain file of another public key: the file changed or is gone (%v)", err)
	}
	testCacheExpect(t, "every reason ended", cache, owner, 0, 0)
}

// TestBlockchainCacheKeepReported checks that a reason which the client sets when the blockchain of a peer is reported to it starts the download of the copy.
// A reason that has ended when it is set starts none.
func TestBlockchainCacheKeepReported(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backend, network := testBackendLive(t, 0)
	owner, networkOwner := testBackendLive(t, int(height))
	cache := testBlockchainCache(t, backend)
	peer := testConnect(backend, network, owner, networkOwner)

	until := time.Now()
	backend.Filters.BlockchainReported = func(reported *PeerInfo) {
		if reported != peer || reported.BlockchainVersion != 0 || reported.BlockchainHeight != height {
			t.Errorf("reported peer %x, version %d, height %d", reported.PublicKey, reported.BlockchainVersion, reported.BlockchainHeight)
		}
		if err := cache.Keep(reported.PublicKey, testReason, until); err != nil {
			t.Error(err)
		}
	}

	peer.BlockchainVersion, peer.BlockchainHeight = 0, height
	peer.remoteBlockchainUpdate(true)
	testCacheWait(t, "reason that has ended", peer, 10*time.Second)
	testCacheExpect(t, "reason that has ended", cache, owner, 0, 0)

	until = time.Now().Add(time.Hour)
	peer.remoteBlockchainUpdate(true)
	testCacheWait(t, "reason set at the report", peer, 10*time.Second)
	testCacheExpect(t, "reason set at the report", cache, owner, 0, height)

	// A blockchain of another peer is kept for a reason of its own.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	keptOther, _ := cache.isKept(other)
	keptOwner, copyOwner := cache.isKept(owner.peerPublicKey)
	if keptOther || !keptOwner || !copyOwner {
		t.Fatalf("kept: other blockchain %t, blockchain of the owner %t, for its copy %t", keptOther, keptOwner, copyOwner)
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

	if err := cache.Keep(owner1.peerPublicKey, testReason, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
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
	if err := cache.Drop(owner1.peerPublicKey, testReason); err != nil {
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

		if err := cache.StoreBlock(publicKey, raw); err != nil {
			t.Fatalf("%s: not stored: %v", name, err)
		}
	}

	refuse := func(name string, raw []byte) {
		t.Helper()

		if err := cache.StoreBlock(publicKey, raw); err == nil {
			t.Fatalf("%s: block stored", name)
		}
	}

	// Without a reason no block is stored. A reason that has ended is none.
	refuse("no reason", blocks[3])

	if err := cache.Store.WriteReasons(publicKey, map[uint8]blockchain.MultiReason{testReason: {Since: time.Now().Add(-2 * time.Hour), Until: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	refuse("reason that has ended", blocks[3])
	expect("no reason", 0, 0)

	// A reason that keeps the blocks stored.
	if err := cache.KeepBlocks(publicKey, testReason, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	} else if isKept, isCopy := cache.isKept(publicKey); !isKept || isCopy {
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
	expect("block of a higher version", 1, 0, testRanges(2, 1)...)

	if count := searchCount(); count != 0 {
		t.Fatalf("block of a higher version: %d search results for the file of the version before", count)
	}
	for n := range blocks {
		if _, found := cache.Store.ReadBlock(publicKey, 0, uint64(n)); found {
			t.Fatalf("block of a higher version: block %d of the version before is stored", n)
		}
	}

	refuse("block of a lower version", blocks[3])
	expect("block of a lower version", 1, 0, testRanges(2, 1)...)

	// The reason has ended: the blocks are deleted.
	cache.expire(time.Now().Add(2 * time.Hour))
	expect("reason ended", 0, 0)
	refuse("block after the reason ended", testBlockRaw(t, owner, 2))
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
		} else if err := cache.StoreBlock(publicKey, blocks[0]); err != nil {
			t.Fatalf("%s: not stored: %v", name, err)
		}

		testCacheBlocks(t, name, cache, owner, 0, testRanges(single, 1)...)
	}

	// A reason that keeps the blocks stored: the blockchain is not downloaded.
	if err := cache.KeepBlocks(publicKey, testReason, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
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

	if version, count, flags, found := backend.storedBlockchain(publicKey); !found || version != 0 || count != 1 || flags != 0 {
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
	if err := cache.Keep(publicKey, testReason+1, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	testCacheWait(t, "reason that asks for the copy", peerOwner, 10*time.Second)
	testCacheExpect(t, "reason that asks for the copy", cache, owner, 0, height)

	if requested := sent(); !slices.Equal(requested, testRanges(0, single, single+1, height-single-1)) {
		t.Fatalf("reason that asks for the copy: blocks %v requested, expected the blocks before and after block %d", requested, single)
	}
	if version, count, flags, found := backend.storedBlockchain(publicKey); !found || version != 0 || count != height || flags != protocol.BlockchainFlagCompleteBlocks {
		t.Fatalf("copy: the peer reports found %t, version %d, count %d, flags %#x", found, version, count, flags)
	}

	// The reason that asks for the copy ends. The blocks stay for the other reason, and no further block is downloaded.
	if err := cache.Drop(publicKey, testReason+1); err != nil {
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
	until := time.Now().Add(time.Hour)
	var since [2]time.Time

	for n, owner := range owners[:2] {
		if err := cache.KeepBlocks(owner.peerPublicKey, testReason, until); err != nil {
			t.Fatal(err)
		}
		for number := uint64(0); number < 2; number++ {
			if err := cache.StoreBlock(owner.peerPublicKey, testBlockRaw(t, owner, number)); err != nil {
				t.Fatal(err)
			}
		}

		var found bool
		if since[n], _, found = cache.Reason(owner.peerPublicKey, testReason); !found {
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
		if sinceRead, untilRead, found := cache.Reason(publicKey, testReason); !found || sinceRead.Unix() != since[n].Unix() || untilRead.Unix() != until.Unix() {
			t.Fatalf("blockchain %d: reason found %t, set %s, ends %s, expected %s and %s", n, found, sinceRead, untilRead, since[n], until)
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
		if err := cache.StoreBlock(publicKey, testBlockRaw(t, owner, 2)); err != nil {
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
	} else if err := cache.StoreBlock(owners[2].peerPublicKey, testBlockRaw(t, owners[2], 1)); err == nil {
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
	cache.expire(until.Add(time.Second))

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
	if err := cache.Keep(publicKey, testReason, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	} else if testCacheRunning(peer) {
		t.Fatalf("reason set: an update of the copy is running")
	} else if err = cache.Drop(publicKey, testReason); err != nil {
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
	until := time.Now().Add(time.Hour)

	// Two blockchain files without a block, one of them with a reason.
	for _, publicKey := range []ed25519.PublicKey{kept, other} {
		file, err := blockchainfile.Open(filepath.Join(directory, blockchainfile.FileName(publicKey)), publicKey, true)
		if err != nil {
			t.Fatal(err)
		}

		if publicKey.Equal(kept) {
			if err = file.SetLocal(blockchainfile.Local{Reasons: []blockchainfile.Reason{{Number: testReason, Since: time.Now(), Until: until}}}); err != nil {
				t.Fatal(err)
			}
		}

		if err = file.Close(); err != nil {
			t.Fatal(err)
		}
	}

	backend := testListingBackend(t, 0)
	backend.Config = &Config{BlockchainGlobal: directory, CacheMaxBlockchainSize: 500000, CacheMaxSize: 900000, CacheMaxDownloads: 3}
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

	if _, untilRead, found := cache.Reason(kept, testReason); !found || untilRead.Unix() != until.Unix() {
		t.Fatalf("reason of the blockchain file: found %t, ends %s", found, untilRead)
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
