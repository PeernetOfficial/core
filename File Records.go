/*
File Name:  File Records.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The file records of the files that were downloaded, after a new version of their blockchain (whitepaper § Blockchain; § Swarm).

The ledger of the warehouse lists for each downloaded file the file records that it was downloaded for, each with the version of the blockchain and the block that holds it, see warehouse.AddRecord.
A file record is marked as missing in the ledger once its block is not a block of the blockchain any more, see fileRecordsMissing: the owner of the blockchain reports another version,
or a height at or below the block, a block of a higher version is stored in the blockchain cache, or the lookup before a Join reports the owner with a higher version.
The file records that are missing are searched for again, at once and then every hour: one lookup for the blockchain, then a search for each File ID in the blocks of the peers that store data of it.
The blocks that are read are stored. A file record that is found with the hash of the file is set to its new version and block.

A file record is gone once a search read the version that the owner of the blockchain states, up to the height that it states, and found no file record with the File ID,
or found one with another hash. After 3 days as gone it is removed from the ledger, and the file is deleted once no file record names it, see DeleteFileUnused.
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/warehouse"
)

// fileRecordSearch is the interval at which the file records that are missing are searched for again.
const fileRecordSearch = time.Hour

// fileRecordGrace is the time after which a file record that is gone from its blockchain is removed from the ledger: the file is then deleted if no other file record names it.
// It starts with the first search that showed the file record as gone.
const fileRecordGrace = 3 * 24 * time.Hour

// fileRecordsRebuild sets the ledger of the warehouse anew if its file was missing or not decoded at start, see warehouse.LedgerLost: from the file records in the blocks that the blockchain cache stores.
// Each block of each blockchain with a file record is read once. A file that the warehouse stores data of is listed with each file record that has its hash, in the version and the block stored.
// A downloaded file whose file record is in no block stored is not listed again: it stays in the warehouse.
// It is called at start once the blockchain cache is open, before the reasons to keep its blockchains are checked: the reason File is kept for a blockchain that the ledger lists a file of.
func (backend *Backend) fileRecordsRebuild() {
	wh, cache := backend.UserWarehouse, backend.GlobalBlockchainCache
	if wh == nil || cache == nil || !wh.LedgerLost() {
		return
	}

	added, err := wh.RebuildLedger(func(add func(hash []byte, record warehouse.FileRecord)) {
		cache.Store.IterateBlockchains(func(header *blockchain.MultiBlockchainHeader) {
			if header.Stats.CountFileRecords == 0 {
				return
			}

			for _, blocks := range header.Blocks {
				for number := blocks.Offset; number-blocks.Offset < blocks.Limit; number++ {
					raw, found := cache.Store.ReadBlock(header.PublicKey, header.Version, number)
					if !found {
						continue
					}

					block, _, err := blockchain.DecodeBlockRaw(raw, header.PublicKey)
					if err != nil {
						continue
					}

					for _, record := range block.RecordsDecoded {
						if file, ok := record.(blockchain.BlockRecordFile); ok {
							add(file.Hash, warehouse.FileRecord{Blockchain: header.PublicKey, FileID: file.ID, Version: header.Version, Block: number})
						}
					}
				}
			}
		})
	})

	if err != nil {
		backend.LogError("fileRecordsRebuild", "setting the ledger of the warehouse anew, %d file records added: %s\n", added, err.Error())
	} else if added > 0 {
		backend.LogError("fileRecordsRebuild", "the ledger of the warehouse was missing or not decoded. It was set anew from the blockchain cache: %d file records\n", added)
	}
}

// fileRecordsWake ends the wait for the next search for the file records that are missing: they are searched for at once.
func (backend *Backend) fileRecordsWake() {
	select {
	case backend.fileRecords <- struct{}{}:
	default:
	}
}

// autoFileRecords searches for the file records that are missing, see fileRecordsDue: every hour, and at once when file records are marked as missing.
func (backend *Backend) autoFileRecords() {
	timer := time.NewTimer(fileRecordSearch)
	defer timer.Stop()

	for {
		backend.fileRecordsDue(time.Now())

		timer.Reset(fileRecordSearch)

		select {
		case <-backend.fileRecords:
		case <-timer.C:
		}
	}
}

// fileRecordsMissing marks file records of the blockchain that a file was downloaded for as missing since the time now: those whose block, of the version and with the block number, is outdated.
// A file record that is missing already keeps its time. If one is marked, they are searched for at once, see autoFileRecords.
//
// It is called with what is known of the blockchain as its owner signed it:
// the version and the height that the owner reports in its messages make each block of another version outdated, and each block at or above the height;
// a block of a higher version, and the blockchain record of the owner with a higher version, make each block of a lower version outdated.
func (backend *Backend) fileRecordsMissing(blockchainPublicKey ed25519.PublicKey, now time.Time, outdated func(version, blockNumber uint64) bool) {
	wh := backend.UserWarehouse
	if wh == nil || !wh.HasBlockchain(blockchainPublicKey) {
		return
	}

	marked := false

	if _, err := wh.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if record.Missing.IsZero() && outdated(record.Version, record.Block) {
			record.Missing = now
			marked = true
		}
		return record, true
	}); err != nil {
		backend.LogError("fileRecordsMissing", "marking the file records of blockchain %x as missing: %s\n", blockchainPublicKey, err.Error())
		return
	}

	if marked {
		backend.fileRecordsWake()
	}
}

// fileRecordsDue searches for the file records that are missing or gone at the time now, one blockchain after the other, see fileRecordsSearch.
func (backend *Backend) fileRecordsDue(now time.Time) {
	if backend.UserWarehouse == nil {
		return
	}

	for _, blockchainPublicKey := range backend.UserWarehouse.MissingBlockchains() {
		backend.fileRecordsSearch(blockchainPublicKey, now)
	}
}

// fileRecordKey names a file record of a file in the ledger: the hash of the file and the File ID.
type fileRecordKey struct {
	hash   [32]byte
	fileID uuid.UUID
}

// fileRecordResult is the result of the search for a file record.
type fileRecordResult struct {
	found       bool   // The file record was found with the hash of the file.
	version     uint64 // Found: version of the blockchain.
	blockNumber uint64 // Found: number of the block that holds the file record.
	gone        bool   // The blockchain has no such file record, see fileRecordResultOf.
}

// fileRecordsSearch searches for the file records of the blockchain that are missing or gone in the ledger. The peers that store data of the blockchain are looked up once and asked which blocks they store,
// see fileFindPeers. Each File ID is then searched for in the blocks that the peer stores itself and in the blocks of those peers, as FindFile does; the blocks that are requested are stored in the blockchain cache.
// The result of the search for each file record is the one of fileRecordResultOf, and is stored in the ledger at the time now, see fileRecordsApply.
func (backend *Backend) fileRecordsSearch(blockchainPublicKey ed25519.PublicKey, now time.Time) {
	targets := backend.fileRecordsTargets(blockchainPublicKey)
	if len(targets) == 0 {
		return
	}

	results := make(map[fileRecordKey]fileRecordResult)

	if sources, owner, err := backend.fileFindPeers(blockchainPublicKey, nil); err == nil {
		version, height, stated := backend.fileRecordsStated(blockchainPublicKey, sources, owner)

		for _, target := range targets {
			// The blocks that the peer stores itself are read first: among them the blocks that the searches before stored.
			list := sources
			if local := backend.fileFindLocal(blockchainPublicKey); local != nil {
				list = append([]*blockSource{local}, sources...)
			}

			found, err := backend.fileFindSources(blockchainPublicKey, nil, list, &fileTarget{isID: true, id: target.fileID})

			results[target] = fileRecordResultOf(found, err, target.hash[:], version, height, stated)
		}
	}

	backend.fileRecordsApply(blockchainPublicKey, results, now)
}

// fileRecordsTargets returns the file records of the blockchain that are searched for: those that are missing or gone in the ledger.
func (backend *Backend) fileRecordsTargets(blockchainPublicKey ed25519.PublicKey) (targets []fileRecordKey) {
	backend.UserWarehouse.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if !record.Missing.IsZero() || !record.Gone.IsZero() {
			targets = append(targets, fileRecordKey{hash: [32]byte(hash), fileID: record.FileID})
		}
		return record, true
	})

	return targets
}

// fileRecordsApply stores the results of a search for the file records of the blockchain that are missing or gone in the ledger, at the time now. A file record without a result was not searched for, or the search had no result.
//
// A file record that is found is set to its version and block, and is no longer missing or gone.
// A file record that is gone gets the time now as the time since which it is gone, unless one is stored: it stays missing.
// A file record that is gone since fileRecordGrace, and that this search did not find, is removed from the ledger. A file that no file record is left of is deleted from the warehouse
// unless the own blockchain names it, see DeleteFileUnused.
func (backend *Backend) fileRecordsApply(blockchainPublicKey ed25519.PublicKey, results map[fileRecordKey]fileRecordResult, now time.Time) {
	unlisted, err := backend.UserWarehouse.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		// A file record that was added again while the search ran was found by a download.
		if record.Missing.IsZero() && record.Gone.IsZero() {
			return record, true
		}

		result := results[fileRecordKey{hash: [32]byte(hash), fileID: record.FileID}]

		switch {
		case result.found:
			record.Version, record.Block, record.Missing, record.Gone = result.version, result.blockNumber, time.Time{}, time.Time{}

		case result.gone && record.Gone.IsZero():
			record.Gone = now
		}

		return record, record.Gone.IsZero() || now.Sub(record.Gone) < fileRecordGrace
	})
	if err != nil {
		backend.LogError("fileRecordsApply", "storing the file records of blockchain %x: %s\n", blockchainPublicKey, err.Error())
		return
	}

	for _, hash := range unlisted {
		if _, status, err := backend.DeleteFileUnused(hash); status != warehouse.StatusOK && status != warehouse.StatusFileNotFound {
			backend.LogError("fileRecordsApply", "deleting file %x, whose file record is gone from blockchain %x: status %d: %v\n", hash, blockchainPublicKey, status, err)
		}
	}
}

// fileRecordResultOf returns the result of the search for the file record of a file with the hash, from what the search in the blocks of the sources returned.
// version and height are those that the owner of the blockchain states, if stated is true.
// The file record is found if the search returned a file record with the hash. It is gone if the search returned a file record with another hash,
// or if it returned ErrFindFileNotFound, ran in the version that the owner states, and the sources store blocks up to the height that the owner states: each block that the search needs was read then.
// A search that ends in another way has neither result: the file record stays missing.
// So does a search that ran in a version below the one that the owner states, whatever it found: the blocks of that version are not the blockchain any more. It has neither result, unless the owner states the height 0: its blockchain has no file record then, and the file record is gone.
func fileRecordResultOf(found fileFound, err error, hash []byte, version, height uint64, stated bool) (result fileRecordResult) {
	switch isCurrent := !stated || found.version >= version; {
	case err == nil && isCurrent && bytes.Equal(found.file.Hash, hash):
		return fileRecordResult{found: true, version: found.version, blockNumber: found.blockNumber}

	case err == nil && isCurrent, err == ErrFindFileNotFound && stated && found.version == version && found.end >= height:
		return fileRecordResult{gone: true}

	case stated && height == 0 && found.version <= version:
		return fileRecordResult{gone: true}
	}

	return fileRecordResult{}
}

// fileRecordsStated returns the version and the height of the blockchain that its owner states, the highest version of: the one of the messages of the owner if it is in the peer list,
// the blocks that the owner stores if it is among the sources, which answered which blocks they store, and its blockchain record that a peer reported, which the owner signed in the last 24 hours.
// stated is false if none of them is known: the height of the blockchain is not known then.
func (backend *Backend) fileRecordsStated(blockchainPublicKey ed25519.PublicKey, sources []*blockSource, owner *BlockchainStoring) (version, height uint64, stated bool) {
	state := func(stateVersion, stateHeight uint64) {
		if !stated || stateVersion > version || stateVersion == version && stateHeight > height {
			version, height, stated = stateVersion, stateHeight, true
		}
	}

	if peer := backend.PeerlistLookup(blockchainPublicKey); peer != nil && (peer.BlockchainVersion != 0 || peer.BlockchainHeight != 0) {
		state(peer.BlockchainVersion, peer.BlockchainHeight)
	}

	for _, source := range sources {
		if source.peer != nil && source.peer.PublicKey.Equal(blockchainPublicKey) {
			state(source.version, blocksEnd(source.stored))
		}
	}

	if owner != nil && owner.CompleteBlocks {
		state(owner.Version, owner.Count)
	}

	return version, height, stated
}
