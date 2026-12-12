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

// Reasons for which the blockchain cache keeps blocks of a blockchain. The number of a reason is stored in the blockchain file.
const (
	cacheReasonRequested = 1 // The user asked for the blockchain. The reason asks for the copy of the blockchain.
	cacheReasonNeighbour = 2 // This peer is among the closest peers that it knows to the owner of the blockchain. The reason asks for the copy of the blockchain.
	cacheReasonMet       = 3 // The owner of the blockchain reported it in a message. The reason asks for the copy of the blockchain.
	cacheReasonURI       = 4 // Blocks of the blockchain were requested to find the file record that a URI names. The reason keeps the blocks that are stored.
	cacheReasonKeyword   = 5 // Blocks of the blockchain were requested for the results of a keyword search. The reason keeps the blocks that are stored.
	cacheReasonFile      = 6 // The warehouse stores data of a file that was downloaded for a file record of the blockchain. The reason keeps the blocks that are stored.
)

// cacheNeighbourCount is the count of closest peers to the owner of a blockchain that keep it as neighbours.
const cacheNeighbourCount = 20

// cacheNeighbourDay is the time for which the blockchain of a neighbour is kept after the last report of its owner. For each such time that it has been kept as neighbour,
// it is kept that time longer, up to the time of the setting CacheNeighbourHours.
const cacheNeighbourDay = 24 * time.Hour

// ErrCacheRequestedOff is returned by Keep if the setting CacheRequested is off.
var ErrCacheRequestedOff = errors.New("blockchain cache: keeping a blockchain that the user asked for is switched off")

// blockchainCacheFlush is the interval at which the blockchain cache flushes the blockchain files to disk that were written.
const blockchainCacheFlush = 5 * time.Minute

// The blockchain cache stores blocks of the blockchains of other peers. They may be any blocks of a blockchain. Each blockchain is stored in a blockchain file.
// The blocks of a blockchain are kept while a reason is set for it. The cache sets the reasons, see cacheReasonX. Each reason is switched on or off in the settings, with the time in hours
// for which it keeps a blockchain; a time of 0 keeps it without an end. A reason asks for the copy of the blockchain, which the cache downloads from block 0 on,
// or it keeps the blocks that are stored, see storeBlock. The reason File has no settings: it is set with a file that is downloaded for a file record of the blockchain,
// and is removed once the warehouse stores no such file, see downloaded. After a new version of the blockchain the file records of those files are searched for again, see Backend.fileRecordsSearch.
// The blockchain file of a blockchain that no reason is left for is deleted.
// A blockchain file that is marked as permanent is kept without a reason and without an end, and the mark asks for the copy of the blockchain as a reason does.
type BlockchainCache struct {
	BlockchainDirectory string // The directory of the blockchain files.
	MaxBlockchainSize   uint64 // Max size of the blockchain file of one cached blockchain in bytes.
	MaxSize             uint64 // Max size of the blockchain files of all cached blockchains in bytes. 0 = unlimited.

	Store    *blockchain.MultiStore
	peerLock *locker.Locker

	downloads chan struct{} // Holds one entry per blockchain that is downloaded. Its capacity is the max count of blockchains downloaded at the same time.

	sizeMutex    sync.Mutex // Mutex for sizeReserved.
	sizeReserved uint64     // Size in bytes that running downloads have reserved in the cache.

	reasonsMutex sync.Mutex // Mutex for reading and writing the reasons in the store, for deleting a blockchain file, and for requested.

	// requested are the blockchains that the reason Requested is stored for: each one that it was set for since the start, and all of them once the reasons were checked at start, see expire.
	requested map[[ed25519.PublicKeySize]byte]struct{}

	backend *Backend
}

// initBlockchainCache opens the blockchain cache. The search index and the warehouse must be initialized before.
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

	// A ledger of the warehouse that was lost is set anew before the reasons are checked: the reason File ends for a blockchain that the ledger lists no file of.
	backend.fileRecordsRebuild()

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

// Keep keeps the blockchain in the cache as one that the user asked for, for the time of the setting CacheRequestedHours from now on. It returns ErrCacheRequestedOff if the setting CacheRequested is off.
// The cache downloads the blocks of the blockchain from block 0 on from its owner, while the copy and the cache have room. An owner that is not in the peer list is looked up.
// The swarm of the blockchain is joined while it is kept so and a block of it is stored, see Backend.swarmCacheJoins.
func (cache *BlockchainCache) Keep(publicKey ed25519.PublicKey) (err error) {
	if publicKey.Equal(cache.backend.peerPublicKey) {
		return errors.New("the own blockchain is not kept in the blockchain cache")
	} else if isOn, _, _ := cache.reasonSetting(cacheReasonRequested); !isOn {
		return ErrCacheRequestedOff
	}

	if err = cache.set(publicKey, cacheReasonRequested, true); err != nil {
		return err
	}

	// The copy is downloaded once the owner reports its blockchain. An owner that is not in the peer list is looked up.
	go cache.backend.FindNode(publicKey, cache.backend.nodesDHT.TimeoutSearch)

	return nil
}

// Drop ends keeping the blockchain in the cache as one that the user asked for, see Keep.
func (cache *BlockchainCache) Drop(publicKey ed25519.PublicKey) (err error) {
	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	reasons, _, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		return err
	} else if _, ok := reasons[cacheReasonRequested]; !ok {
		return nil
	}
	delete(reasons, cacheReasonRequested)

	if err = cache.Store.WriteReasons(publicKey, reasons); err != nil {
		return err
	}
	cache.noteRequested(publicKey, false)

	return nil
}

// noteRequested notes whether the reason Requested is stored for the blockchain. The caller holds reasonsMutex.
func (cache *BlockchainCache) noteRequested(publicKey ed25519.PublicKey, isStored bool) {
	if !isStored {
		delete(cache.requested, publicKey2Array(publicKey))
		return
	}

	if cache.requested == nil {
		cache.requested = make(map[[ed25519.PublicKeySize]byte]struct{})
	}
	cache.requested[publicKey2Array(publicKey)] = struct{}{}
}

// requestedBlockchains returns the blockchains that the reason Requested is stored for, see requested. The reason of a blockchain may have ended, see isRequested.
func (cache *BlockchainCache) requestedBlockchains() (publicKeys []ed25519.PublicKey) {
	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	for blockchainKey := range cache.requested {
		publicKeys = append(publicKeys, ed25519.PublicKey(blockchainKey[:]))
	}

	return publicKeys
}

// isRequested returns whether the blockchain is kept as one that the user asked for, see Keep: the reason Requested is set for it and has not ended.
func (cache *BlockchainCache) isRequested(publicKey ed25519.PublicKey) bool {
	cache.reasonsMutex.Lock()
	defer cache.reasonsMutex.Unlock()

	reasons, _, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		return false
	}

	reason, ok := reasons[cacheReasonRequested]

	return ok && cache.reasonLive(cacheReasonRequested, reason, time.Now())
}

// reported sets the reasons for which the blockchain of a peer that reports it is kept: Neighbour if this peer is among the closest peers to the peer, out of the peers in the routing table,
// and Met. Each one is set if its setting is on.
func (cache *BlockchainCache) reported(peer *PeerInfo) {
	if isOn, _, _ := cache.reasonSetting(cacheReasonNeighbour); isOn && cache.backend.nodesDHT.IsAmongClosest(cacheNeighbourCount, peer.PublicKey) {
		if err := cache.set(peer.PublicKey, cacheReasonNeighbour, true); err != nil {
			cache.backend.LogError("reported", "keeping blockchain %x as neighbour: %s\n", peer.PublicKey, err.Error())
		}
	}

	if isOn, _, _ := cache.reasonSetting(cacheReasonMet); isOn {
		if err := cache.set(peer.PublicKey, cacheReasonMet, true); err != nil {
			cache.backend.LogError("reported", "keeping blockchain %x as peer met: %s\n", peer.PublicKey, err.Error())
		}
	}
}

// set sets a reason for the blockchain. isCopy is whether the reason asks for the copy of the blockchain; otherwise it keeps the blocks that are stored.
// Setting a reason that has not ended leaves the time it was first set. See reasonEnd for the time a reason ends.
// If no reason asked for the copy before and the owner of the blockchain is in the peer list, the copy is updated at once.
func (cache *BlockchainCache) set(publicKey ed25519.PublicKey, number uint8, isCopy bool) (err error) {
	now := time.Now()

	cache.reasonsMutex.Lock()

	reasons, permanent, err := cache.Store.ReadReasons(publicKey)
	if err != nil {
		cache.reasonsMutex.Unlock()
		return err
	}

	copyBefore := permanent
	for existingNumber, existing := range reasons {
		copyBefore = copyBefore || existing.Copy && cache.reasonLive(existingNumber, existing, now)
	}

	since := now
	if existing, ok := reasons[number]; ok && cache.reasonLive(number, existing, now) {
		since = existing.Since
	}
	reasons[number] = blockchain.MultiReason{Since: since, Last: now, Copy: isCopy}

	if err = cache.Store.WriteReasons(publicKey, reasons); err == nil && number == cacheReasonRequested {
		cache.noteRequested(publicKey, true)
	}
	cache.reasonsMutex.Unlock()

	if err != nil {
		return err
	}

	if isCopy && !copyBefore {
		if peer := cache.backend.PeerlistLookup(publicKey); peer != nil {
			peer.blockchainCacheUpdate(true)
		}
	}

	return nil
}

// reasonSetting returns the settings of a reason: whether it is on, and the time in hours for which it keeps a blockchain. found is false for a reason without settings.
func (cache *BlockchainCache) reasonSetting(number uint8) (isOn bool, hours uint16, found bool) {
	config := cache.backend.Config

	switch number {
	case cacheReasonRequested:
		return config.CacheRequested, config.CacheRequestedHours, true
	case cacheReasonNeighbour:
		return config.CacheNeighbour, config.CacheNeighbourHours, true
	case cacheReasonMet:
		return config.CacheMet, config.CacheMetHours, true
	case cacheReasonURI:
		return config.CacheURI, config.CacheURIHours, true
	case cacheReasonKeyword:
		return config.CacheKeyword, config.CacheKeywordHours, true
	}

	return false, 0, false
}

// reasonEnd returns the time at which a reason ends. hasEnd is false for a reason that is kept without an end: the time of its setting is 0, or it is the reason File.
// A reason ends the time of its setting after it was last set. Neighbour ends cacheNeighbourDay after it was last set, and that time later for each such time between the time it was first set
// and the time it was last set, at most the time of its setting after it was last set. The settings are read each time: a change of a setting holds for the reasons that are stored.
// A reason without settings has ended.
func (cache *BlockchainCache) reasonEnd(number uint8, reason blockchain.MultiReason) (end time.Time, hasEnd bool) {
	if number == cacheReasonFile {
		return end, false
	}

	_, hours, found := cache.reasonSetting(number)
	if !found {
		return reason.Last, true
	} else if hours == 0 {
		return end, false
	}
	duration := time.Duration(hours) * time.Hour

	if number == cacheReasonNeighbour {
		if grown := cacheNeighbourDay * (1 + max(0, reason.Last.Sub(reason.Since))/cacheNeighbourDay); grown < duration {
			duration = grown
		}
	}

	return reason.Last.Add(duration), true
}

// reasonLive returns whether a reason has not ended at the time now.
func (cache *BlockchainCache) reasonLive(number uint8, reason blockchain.MultiReason, now time.Time) bool {
	end, hasEnd := cache.reasonEnd(number, reason)

	return !hasEnd || end.After(now)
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
	for number, reason := range reasons {
		if cache.reasonLive(number, reason, now) {
			isKept = true
			isCopy = isCopy || reason.Copy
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

// downloaded sets the reason File for the blockchain: the warehouse stores data of a file that was downloaded for a file record of the blockchain, see Backend.FileDownload.
// The reason keeps the blocks that are stored of the blockchain, among them the ones that were requested to find the file record. It has no end:
// it is removed once the warehouse stores no file that was downloaded for the blockchain, when the reasons that have ended are removed, see expireBlockchain.
func (cache *BlockchainCache) downloaded(publicKey ed25519.PublicKey) (err error) {
	return cache.set(publicKey, cacheReasonFile, false)
}

// isDownloaded returns whether the warehouse stores a file that was downloaded for the blockchain. A backend without a warehouse does not know the files: it returns true.
func (cache *BlockchainCache) isDownloaded(publicKey ed25519.PublicKey) bool {
	wh := cache.backend.UserWarehouse

	return wh == nil || wh.HasBlockchain(publicKey)
}

// expireBlockchain removes the reasons of the blockchain that have ended at the time now, and the reason File if the warehouse stores no file that was downloaded for the blockchain.
// If no reason is left, it deletes the blockchain file and removes its blocks from the search index.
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
	for number, reason := range reasons {
		if !cache.reasonLive(number, reason, now) || number == cacheReasonFile && !cache.isDownloaded(publicKey) {
			delete(reasons, number)
			ended = true
		}
	}

	_, isRequested := reasons[cacheReasonRequested]
	cache.noteRequested(publicKey, isRequested)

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
// A file record that a file in the warehouse was downloaded for is missing if its block is of another version, or at or above the height, see Backend.fileRecordsMissing.
func (cache *BlockchainCache) SeenBlockchainVersion(peer *PeerInfo) {
	cache.peerLock.Lock(string(peer.PublicKey))
	defer cache.peerLock.Unlock(string(peer.PublicKey))

	version, height := peer.BlockchainVersion, peer.BlockchainHeight

	cache.backend.fileRecordsMissing(peer.PublicKey, time.Now(), version, func(recordVersion, blockNumber uint64) bool {
		return recordVersion != version || blockNumber >= height
	})

	isKept, isCopy := cache.isKept(peer.PublicKey)
	if !isKept {
		return
	}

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

// storeBlock stores a block of the blockchain that was requested for the reason, and indexes it for search. It may be any block of the blockchain; see blockchain.MultiStore.IngestBlock for the checks.
// A block is stored if the setting of the reason is on, or while another reason is set for the blockchain, and while the blockchain file of the blockchain and the cache have room for a block of the maximum size.
// If the setting of the reason is on, the reason is set with the block that is stored: it keeps the blocks that are stored.
// A block of a higher version than the blocks stored replaces them. A block of a lower version is refused.
// With a block of a higher version than the one of a file record that a file in the warehouse was downloaded for, that file record is missing, see Backend.fileRecordsMissing.
// It waits for a running update of the copy to end.
func (cache *BlockchainCache) storeBlock(publicKey ed25519.PublicKey, raw []byte, number uint8) (err error) {
	cache.peerLock.Lock(string(publicKey))
	defer cache.peerLock.Unlock(string(publicKey))

	isOn, _, _ := cache.reasonSetting(number)

	if isKept, _ := cache.isKept(publicKey); !isKept && !isOn {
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

		cache.backend.fileRecordsMissing(publicKey, time.Now(), block.BlockchainVersion, func(recordVersion, blockNumber uint64) bool {
			return recordVersion < block.BlockchainVersion
		})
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

	if isOn {
		return cache.set(publicKey, number, false)
	}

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
// It sets the reasons for which the blockchain of the peer is kept, see reported, if the version or height changed (isUpdate), or if the last time was longer ago than blockchainCacheRetry.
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

	// The reasons for which the blockchain is kept are set before the update starts.
	if isReport {
		cache.reported(peer)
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
