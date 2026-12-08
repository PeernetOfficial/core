/*
File Name:  Blockchain Cache Global.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/enfipy/locker"
)

// blockchainCacheRetry is the time after which the blockchain cache checks again whether it holds all blocks of the blockchain of a peer,
// and requests the missing ones. A change of the version or height that the peer reports is checked at once.
const blockchainCacheRetry = 10 * time.Minute

// blockchainCacheExpire is the interval at which the blockchain cache removes the reasons that have ended and deletes the copies that no reason is left for.
const blockchainCacheExpire = time.Hour

// blockchainCacheFlush is the interval at which the blockchain cache flushes the blockchain files to disk that were written.
const blockchainCacheFlush = 5 * time.Minute

// The blockchain cache stores blocks of the blockchains of other peers. They may be any blocks of a blockchain. Each blockchain is stored in a blockchain file.
// The blocks of a blockchain are kept while a reason is set for it. The client sets the reasons: Keep asks for the copy of the blockchain, which the cache downloads from block 0 on,
// and KeepBlocks keeps the blocks that are stored, see StoreBlock. The blockchain file of a blockchain that no reason is left for is deleted.
// A blockchain file that is marked as permanent is kept without a reason and without an end, and the mark asks for the copy of the blockchain as a reason set with Keep does.
type BlockchainCache struct {
	BlockchainDirectory string // The directory of the blockchain files.
	MaxBlockchainSize   uint64 // Max size of the blockchain file of one cached blockchain in bytes.
	MaxSize             uint64 // Max size of the blockchain files of all cached blockchains in bytes. 0 = unlimited.

	Store    *blockchain.MultiStore
	peerLock *locker.Locker

	downloads chan struct{} // Holds one entry per blockchain that is downloaded. Its capacity is the max count of blockchains downloaded at the same time.

	sizeMutex    sync.Mutex // Mutex for sizeReserved.
	sizeReserved uint64     // Size in bytes that running downloads have reserved in the cache.

	reasonsMutex sync.Mutex // Mutex for reading and writing the reasons in the store, and for deleting a blockchain file.

	backend *Backend
}

// initBlockchainCache opens the blockchain cache. The search index must be initialized before.
func (backend *Backend) initBlockchainCache() {
	if backend.Config.BlockchainGlobal == "" {
		return
	}

	backend.GlobalBlockchainCache = &BlockchainCache{
		backend:             backend,
		BlockchainDirectory: backend.Config.BlockchainGlobal,
		MaxBlockchainSize:   backend.Config.CacheMaxBlockchainSize,
		MaxSize:             backend.Config.CacheMaxSize,
		downloads:           make(chan struct{}, backend.Config.CacheMaxDownloads),
	}

	store, err := blockchain.InitMultiStore(backend.Config.BlockchainGlobal)
	if err != nil {
		backend.LogError("initBlockchainCache", "initializing the blockchain files in '%s': %s", backend.Config.BlockchainGlobal, err.Error())
		backend.GlobalBlockchainCache = nil
		return
	}
	backend.GlobalBlockchainCache.Store = store

	backend.GlobalBlockchainCache.peerLock = locker.Initialize()

	backend.GlobalBlockchainCache.Store.FilterStatisticUpdate = backend.Filters.GlobalBlockchainCacheStatistic
	backend.GlobalBlockchainCache.Store.FilterBlockchainDelete = backend.Filters.GlobalBlockchainCacheDelete
	backend.GlobalBlockchainCache.Store.FilterBlockchainRebuilt = backend.GlobalBlockchainCache.rebuilt

	go backend.GlobalBlockchainCache.autoExpire()
	go backend.GlobalBlockchainCache.autoFlush()
}

// autoFlush flushes the blockchain files to disk that were written, every 5 minutes. A block that is lost before it is flushed is missing in the copy and is downloaded again.
func (cache *BlockchainCache) autoFlush() {
	for {
		time.Sleep(blockchainCacheFlush)

		if err := cache.Store.Flush(); err != nil {
			cache.backend.LogError("autoFlush", "flushing the blockchain files: %s\n", err.Error())
		}
	}
}

// rebuilt is called after the blockchain file of a blockchain was rebuilt from its blocks: blocks that were stored may be missing. The blocks stored are indexed for search again.
// It waits for a running update of the copy to end.
func (cache *BlockchainCache) rebuilt(publicKey ed25519.PublicKey) {
	go func() {
		cache.peerLock.Lock(string(publicKey))
		defer cache.peerLock.Unlock(string(publicKey))

		cache.backend.SearchIndex.UnindexBlockchain(publicKey)

		header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
		if err != nil || !found {
			return
		}

		for _, blocks := range header.Blocks {
			for n := uint64(0); n < blocks.Limit; n++ {
				if raw, found := cache.Store.ReadBlock(publicKey, header.Version, blocks.Offset+n); found {
					cache.backend.SearchIndex.IndexNewBlock(publicKey, header.Version, blocks.Offset+n, raw)
				}
			}
		}
	}()
}

// Keep sets a reason for which the blockchain is kept in the cache, until the given time. A reason is a number; its meaning is the client's.
// The reason asks for the copy of the blockchain: the cache downloads its blocks from block 0 on from the owner, while the copy and the cache have room.
// Setting a reason that has not ended changes the time it ends and leaves the time it was set.
// If no reason asked for the copy before and the owner of the blockchain is in the peer list, the copy is updated at once.
func (cache *BlockchainCache) Keep(publicKey ed25519.PublicKey, reason uint8, until time.Time) (err error) {
	return cache.keep(publicKey, reason, until, true)
}

// KeepBlocks sets a reason for which the blocks of the blockchain that are stored are kept in the cache, until the given time. See StoreBlock for storing a block.
// The reason starts no download. As with Keep, a reason is a number, and setting one that has not ended changes the time it ends and leaves the time it was set.
func (cache *BlockchainCache) KeepBlocks(publicKey ed25519.PublicKey, reason uint8, until time.Time) (err error) {
	return cache.keep(publicKey, reason, until, false)
}

// keep sets a reason for the blockchain until the given time. isCopy is whether the reason asks for the copy of the blockchain, see Keep; otherwise it keeps the blocks that are stored, see KeepBlocks.
func (cache *BlockchainCache) keep(publicKey ed25519.PublicKey, reason uint8, until time.Time, isCopy bool) (err error) {
	now := time.Now()

	cache.reasonsMutex.Lock()

	reasons, permanent, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		cache.reasonsMutex.Unlock()
		return err
	}

	copyBefore := permanent
	for _, existing := range reasons {
		copyBefore = copyBefore || existing.Copy && existing.Until.After(now)
	}

	since := now
	if existing, ok := reasons[reason]; ok && existing.Until.After(now) {
		since = existing.Since
	}
	reasons[reason] = blockchain.MultiReason{Since: since, Until: until, Copy: isCopy}

	err = cache.Store.WriteReasons(publicKey, reasons)
	cache.reasonsMutex.Unlock()

	if err != nil {
		return err
	}

	if isCopy && !copyBefore && until.After(now) {
		if peer := cache.backend.PeerlistLookup(publicKey); peer != nil {
			peer.blockchainCacheUpdate(true)
		}
	}

	return nil
}

// Drop ends a reason for which the blockchain is kept in the cache.
func (cache *BlockchainCache) Drop(publicKey ed25519.PublicKey, reason uint8) (err error) {
	now := time.Now()

	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	reasons, _, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		return err
	}

	existing, ok := reasons[reason]
	if !ok || !existing.Until.After(now) {
		return nil
	}
	reasons[reason] = blockchain.MultiReason{Since: existing.Since, Until: now, Copy: existing.Copy}

	return cache.Store.WriteReasons(publicKey, reasons)
}

// Reason returns the time a reason for which the blockchain is kept in the cache was set, and the time it ends. A reason is found until it ends.
func (cache *BlockchainCache) Reason(publicKey ed25519.PublicKey, reason uint8) (since, until time.Time, found bool) {
	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	reasons, _, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		return since, until, false
	}

	existing, ok := reasons[reason]
	if !ok || !existing.Until.After(time.Now()) {
		return since, until, false
	}

	return existing.Since, existing.Until, true
}

// isKept returns whether a reason is set for the blockchain that has not ended, and whether such a reason asks for the copy of the blockchain.
// A blockchain file that is marked as permanent counts as a reason that asks for the copy.
func (cache *BlockchainCache) isKept(publicKey ed25519.PublicKey) (isKept, isCopy bool) {
	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	reasons, permanent, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		return false, false
	}

	isKept, isCopy = permanent, permanent

	now := time.Now()
	for _, existing := range reasons {
		if existing.Until.After(now) {
			isKept = true
			isCopy = isCopy || existing.Copy
		}
	}

	return isKept, isCopy
}

// autoExpire removes the reasons that have ended and deletes the blockchain files that no reason is left for, at start and every hour.
func (cache *BlockchainCache) autoExpire() {
	for {
		cache.expire(time.Now())

		time.Sleep(blockchainCacheExpire)
	}
}

// expire removes the reasons that have ended at the time now. The blockchain file of a blockchain that no reason is left for is deleted, and its blocks are removed from the search index.
func (cache *BlockchainCache) expire(now time.Time) {
	for _, publicKey := range cache.Store.PublicKeys() {
		cache.expireBlockchain(publicKey, now)
	}
}

// expireBlockchain removes the reasons of the blockchain that have ended at the time now. If no reason is left, it deletes the blockchain file and removes its blocks from the search index.
// A blockchain file that is marked as permanent stays. It waits for a running update of the copy to end.
func (cache *BlockchainCache) expireBlockchain(publicKey ed25519.PublicKey, now time.Time) {
	cache.peerLock.Lock(string(publicKey))
	defer cache.peerLock.Unlock(string(publicKey))

	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	// A blockchain file whose reasons cannot be read is left as it is.
	reasons, permanent, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		cache.backend.LogError("expireBlockchain", "reading the reasons of blockchain %x: %s\n", publicKey, err.Error())
		return
	}

	ended := false
	for reason, existing := range reasons {
		if !existing.Until.After(now) {
			delete(reasons, reason)
			ended = true
		}
	}

	if len(reasons) == 0 && !permanent {
		if err := cache.Store.DeleteBlockchain(publicKey); err != nil {
			cache.backend.LogError("expireBlockchain", "deleting the blockchain file of blockchain %x: %s\n", publicKey, err.Error())
			return
		}

		cache.backend.SearchIndex.UnindexBlockchain(publicKey)
	} else if ended {
		if err := cache.Store.WriteReasons(publicKey, reasons); err != nil {
			cache.backend.LogError("expireBlockchain", "writing the reasons of blockchain %x: %s\n", publicKey, err.Error())
		}
	}
}

// SeenBlockchainVersion shall be called with information about another peer's blockchain. It updates what the cache stores of the blockchain if a reason is set to keep it.
// If the reported version number is newer, all existing blocks are immediately deleted.
// If a reason asks for the copy, it requests the blocks below the height the peer reports that the cache does not hold yet, while the copy and the cache have room for them.
func (cache *BlockchainCache) SeenBlockchainVersion(peer *PeerInfo) {
	cache.peerLock.Lock(string(peer.PublicKey))
	defer cache.peerLock.Unlock(string(peer.PublicKey))

	isKept, isCopy := cache.isKept(peer.PublicKey)
	if !isKept {
		return
	}

	version, height := peer.BlockchainVersion, peer.BlockchainHeight

	header, found, err := cache.Store.ReadBlockchainHeader(peer.PublicKey)
	if err != nil {
		return
	}

	if found && (header.Version > version || header.Version == version && blocksEnd(header.Blocks) > height) {
		// The cache holds a newer version than the peer reports, or a block at or above the height that it reports.
		cache.deleteBlockchain(header)
		return
	} else if found && header.Version < version {
		// A new version of the blockchain: Delete the existing blocks first.
		cache.deleteBlockchain(header)
		found = false
	}

	if !isCopy {
		return
	}

	if !found {
		header = blockchain.NewBlockchainHeader(peer.PublicKey, version)
	}

	if header.Missing(height).Limit > 0 && cache.hasRoom(header) {
		cache.download(peer, header, height)
	}
}

// blocksEnd returns the block number after the highest block of the block ranges, which are in ascending order. It is 0 without a block.
func blocksEnd(blocks []protocol.BlockRange) uint64 {
	if len(blocks) == 0 {
		return 0
	}

	return blocks[len(blocks)-1].Offset + blocks[len(blocks)-1].Limit
}

// deleteBlockchain deletes the blocks stored of the blockchain from the cache and from the search index. The caller holds the lock of the blockchain.
func (cache *BlockchainCache) deleteBlockchain(header *blockchain.MultiBlockchainHeader) {
	if err := cache.Store.DeleteBlocks(header.PublicKey); err != nil {
		cache.backend.LogError("deleteBlockchain", "deleting the blocks of blockchain %x: %s\n", header.PublicKey, err.Error())
	}

	cache.backend.SearchIndex.UnindexBlockchain(header.PublicKey)
}

// StoreBlock stores a block of the blockchain in the cache and indexes it for search. It may be any block of the blockchain; see blockchain.MultiStore.IngestBlock for the checks.
// A block is stored while a reason is set for the blockchain, see Keep and KeepBlocks, and while the blockchain file of the blockchain and the cache have room for a block of the maximum size.
// A block of a higher version than the blocks stored replaces them. A block of a lower version is refused.
// It waits for a running update of the copy to end.
func (cache *BlockchainCache) StoreBlock(publicKey ed25519.PublicKey, raw []byte) (err error) {
	cache.peerLock.Lock(string(publicKey))
	defer cache.peerLock.Unlock(string(publicKey))

	if isKept, _ := cache.isKept(publicKey); !isKept {
		return errors.New("no reason is set to keep the blockchain")
	}

	// The version of the block is the one that its owner signed.
	block, _, err := blockchain.DecodeBlockRaw(raw, publicKey)
	if err != nil {
		return err
	}

	header, found, err := cache.Store.ReadBlockchainHeader(publicKey)
	if err != nil {
		return err
	} else if found && header.Version < block.BlockchainVersion {
		cache.deleteBlockchain(header)
		found = false
	}

	if !found {
		header = blockchain.NewBlockchainHeader(publicKey, block.BlockchainVersion)
	}

	if cache.reserve(header, 1) == 0 {
		return errors.New("no room for a further block")
	}
	defer cache.release(1)

	decoded, err := cache.Store.IngestBlock(header, raw)
	if err != nil {
		return err
	}

	cache.backend.SearchIndex.IndexNewBlockDecoded(publicKey, header.Version, decoded.Number, decoded.RecordsDecoded)

	return nil
}

// hasRoom returns whether the copy and the cache have room for a block of the maximum size. The room that a block takes in a blockchain file is its size and the size of a header.
func (cache *BlockchainCache) hasRoom(header *blockchain.MultiBlockchainHeader) bool {
	cache.sizeMutex.Lock()
	defer cache.sizeMutex.Unlock()

	return cache.room(header, 1) > 0
}

// room returns the count of blocks of the maximum size, up to the given count, that the copy and the cache have room for. The caller holds sizeMutex.
func (cache *BlockchainCache) room(header *blockchain.MultiBlockchainHeader, count uint64) uint64 {
	if header.Size >= cache.MaxBlockchainSize {
		return 0
	} else if room := (cache.MaxBlockchainSize - header.Size) / blockchain.MaxBlockRoom; count > room {
		count = room
	}

	if cache.MaxSize > 0 {
		used := cache.Store.Size() + cache.sizeReserved

		if used >= cache.MaxSize {
			return 0
		} else if room := (cache.MaxSize - used) / blockchain.MaxBlockRoom; count > room {
			count = room
		}
	}

	return count
}

// reserve reserves room in the cache for blocks of the maximum size, up to the given count. It returns the count of blocks it reserved room for.
// The copy has room for them as well. The caller releases the room with release.
func (cache *BlockchainCache) reserve(header *blockchain.MultiBlockchainHeader, count uint64) uint64 {
	cache.sizeMutex.Lock()
	defer cache.sizeMutex.Unlock()

	count = cache.room(header, count)
	cache.sizeReserved += count * blockchain.MaxBlockRoom

	return count
}

// release releases the room in the cache that was reserved for the count of blocks.
func (cache *BlockchainCache) release(count uint64) {
	cache.sizeMutex.Lock()
	defer cache.sizeMutex.Unlock()

	cache.sizeReserved -= count * blockchain.MaxBlockRoom
}

// download requests the blocks below the given height that are not stored from the peer and stores them.
// It waits until fewer blockchains are downloaded than the max count at the same time.
// Each request is for one range of blocks that are not stored, see blockchain.MultiBlockchainHeader.Missing, and for as many blocks of it as the copy and the cache have room for
// at the maximum block size; the download ends when there is room for none.
func (cache *BlockchainCache) download(peer *PeerInfo, header *blockchain.MultiBlockchainHeader, height uint64) {
	// With a max count of 0 nothing is downloaded.
	if cap(cache.downloads) == 0 {
		return
	}

	cache.downloads <- struct{}{}
	defer func() { <-cache.downloads }()

	for {
		missing := header.Missing(height)
		if missing.Limit == 0 {
			return
		}

		count := cache.reserve(header, missing.Limit)
		if count == 0 {
			return
		}

		isComplete := cache.downloadBlocks(peer, header, protocol.BlockRange{Offset: missing.Offset, Limit: count})
		cache.release(count)

		if !isComplete {
			return
		}
	}
}

// downloadBlocks requests the block range from the peer and stores its blocks. It returns whether all of them were stored.
// The download ends at the first block that is not stored, see blockchain.MultiStore.IngestBlock.
func (cache *BlockchainCache) downloadBlocks(peer *PeerInfo, header *blockchain.MultiBlockchainHeader, target protocol.BlockRange) (isComplete bool) {
	stored := uint64(0)

	err := peer.BlockDownload(peer.PublicKey, header.Version, []protocol.BlockRange{target}, func(data []byte, blockNumber uint64) (err error) {
		decoded, err := cache.Store.IngestBlock(header, data)
		if err != nil {
			return err
		}
		stored++

		// index it for search
		cache.backend.SearchIndex.IndexNewBlockDecoded(peer.PublicKey, header.Version, decoded.Number, decoded.RecordsDecoded)
		return nil
	})

	return err == nil && stored == target.Limit
}

// remoteBlockchainUpdate shall be called for each message of the peer that reports its blockchain version and height.
// It reports the blockchain of the peer to the client if the version or height changed (isUpdate), or if the last report was longer ago than blockchainCacheRetry.
// It starts updating the copy of the blockchain in the blockchain cache if the version or height changed,
// or if the last update was started longer ago than blockchainCacheRetry. One update runs at a time per peer.
// This function is called in the Go routine of the packet worker and therefore must not stall.
func (peer *PeerInfo) remoteBlockchainUpdate(isUpdate bool) {
	cache := peer.Backend.GlobalBlockchainCache
	if cache == nil || peer.BlockchainVersion == 0 && peer.BlockchainHeight == 0 {
		return
	}

	peer.blockchainCacheMutex.Lock()
	peer.blockchainCacheChanged = peer.blockchainCacheChanged || isUpdate
	isReport := isUpdate || time.Since(peer.blockchainCacheReported) >= blockchainCacheRetry
	if isReport {
		peer.blockchainCacheReported = time.Now()
	}
	peer.blockchainCacheMutex.Unlock()

	// The client sets the reasons for which the blockchain is kept before the update starts.
	if isReport {
		peer.Backend.Filters.BlockchainReported(peer)
	}

	peer.blockchainCacheUpdate(false)
}

// blockchainCacheUpdate starts updating the copy of the blockchain of the peer in the blockchain cache if a change of the version or height is noted,
// or if the last update was started longer ago than blockchainCacheRetry. isUpdate notes a change. One update runs at a time per peer.
func (peer *PeerInfo) blockchainCacheUpdate(isUpdate bool) {
	cache := peer.Backend.GlobalBlockchainCache
	if cache == nil || peer.BlockchainVersion == 0 && peer.BlockchainHeight == 0 {
		return
	}

	peer.blockchainCacheMutex.Lock()
	defer peer.blockchainCacheMutex.Unlock()

	if peer.blockchainCacheChanged = peer.blockchainCacheChanged || isUpdate; peer.blockchainCacheRunning {
		return
	} else if !peer.blockchainCacheChanged && time.Since(peer.blockchainCacheLast) < blockchainCacheRetry {
		return
	}

	peer.blockchainCacheRunning = true

	go func() {
		for {
			peer.blockchainCacheMutex.Lock()
			peer.blockchainCacheChanged = false
			peer.blockchainCacheLast = time.Now()
			peer.blockchainCacheMutex.Unlock()

			cache.SeenBlockchainVersion(peer)

			// A change that was reported while the update ran is processed right after it.
			peer.blockchainCacheMutex.Lock()
			if !peer.blockchainCacheChanged {
				peer.blockchainCacheRunning = false
				peer.blockchainCacheMutex.Unlock()
				return
			}
			peer.blockchainCacheMutex.Unlock()
		}
	}()
}
