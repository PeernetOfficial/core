/*
File Name:  File Records.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The file records of the files that were downloaded, after a new version of their blockchain (whitepaper § Blockchain; § Swarm).

The ledger of the warehouse lists for each downloaded file the file records that it was downloaded for, each with the version of the blockchain and the block that holds it, see warehouse.AddRecord.
A file record is marked as missing in the ledger once its block is not a block of the blockchain any more, see fileRecordsMissing: the owner of the blockchain reports another version,
or a height at or below the block, a block of a higher version is stored in the blockchain cache, or the lookup before a Join reports the owner with a higher version.
While a file record is missing, its version in the ledger is the highest version of the blockchain that the peer learned of: the file record is found in a block of that version or of a higher one.

The file records of a blockchain that are missing are searched for once when one is marked, once more with each higher version of the blockchain that the peer learns of, and once at start:
one lookup for the blockchain, then a search for each File ID in the blocks that the peer stores and in the blocks of the peers that store data of the blockchain. The blocks that are read are stored.
A file record that is found with the hash of the file is set to its new version and block.

A peer keeps no file that it has no file record of. A file record that is missing since 3 days is searched for a last time. If it is not found, it is removed from the ledger,
and the file is deleted once no file record names it, see DeleteFileUnused. Nothing is removed by a search that reached no peer: it is repeated.
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"sync"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/warehouse"
)

// fileRecordGrace is the time after which a file record that is missing is removed from the ledger: the file is then deleted if no other file record names it.
// It starts when the file record is marked as missing, and is the time that the peer has to find the file record again in the new version of its blockchain.
const fileRecordGrace = 3 * 24 * time.Hour

// fileRecordCheck is the interval at which the ledger is checked for file records that are missing since fileRecordGrace: no packet is sent while there is none.
const fileRecordCheck = time.Hour

// fileRecords are the blockchains whose file records that are missing are searched for.
type fileRecords struct {
	sync.Mutex
	pending map[[ed25519.PublicKeySize]byte]struct{} // Blockchains that a search is due for, see fileRecordsMissing.
	wake    chan struct{}                            // Signals that a blockchain is pending.
}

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

// autoFileRecords searches for the file records that are missing, see fileRecordsDue: at start those of each blockchain, since a search that was due when the peer ended did not run,
// then those of a blockchain when a search becomes due for it, see fileRecordsMissing, and every hour those of the blockchains with a file record that is missing since fileRecordGrace.
func (backend *Backend) autoFileRecords() {
	timer := time.NewTimer(fileRecordCheck)
	defer timer.Stop()

	for isStart := true; ; isStart = false {
		backend.fileRecordsDue(time.Now(), isStart)

		timer.Reset(fileRecordCheck)

		select {
		case <-backend.fileRecords.wake:
		case <-timer.C:
		}
	}
}

// fileRecordsMissing marks file records of the blockchain that a file was downloaded for as missing since the time now: those whose block, of the version and with the block number, is outdated.
// A file record that is missing already keeps its time.
//
// It is called with what is known of the blockchain as its owner signed it, and with the version in it:
// the version and the height that the owner reports in its messages make each block of another version outdated, and each block at or above the height;
// a block of a higher version, and the blockchain record of the owner with a higher version, make each block of a lower version outdated.
//
// A file record that is missing is set to the version, if that one is higher than its own: it is the version from which on the file record is searched for, see fileRecordIsFound.
// The ledger keeps it, so that a block of a version before, which the peer or another peer may still store, does not bring the file record back.
//
// A search for the file records of the blockchain that are missing becomes due, see autoFileRecords, if a file record is marked, and if one that is missing is set to a higher version:
// the file record may be in the blocks of that version. A call with the same version, and one that states only another height, has no search follow:
// a block that is appended does not bring a file record back.
func (backend *Backend) fileRecordsMissing(blockchainPublicKey ed25519.PublicKey, now time.Time, version uint64, outdated func(version, blockNumber uint64) bool) {
	wh := backend.UserWarehouse
	if wh == nil {
		return
	}

	isDue := false

	if _, err := wh.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if record.Missing.IsZero() && outdated(record.Version, record.Block) {
			record.Missing = now
			isDue = true
		}
		if !record.Missing.IsZero() && version > record.Version {
			record.Version = version
			isDue = true
		}
		return record, true
	}); err != nil {
		backend.LogError("fileRecordsMissing", "marking the file records of blockchain %x as missing: %s\n", blockchainPublicKey, err.Error())
		return
	} else if !isDue {
		return
	}

	backend.fileRecords.Lock()
	if backend.fileRecords.pending == nil {
		backend.fileRecords.pending = make(map[[ed25519.PublicKeySize]byte]struct{})
	}
	backend.fileRecords.pending[publicKey2Array(blockchainPublicKey)] = struct{}{}
	backend.fileRecords.Unlock()

	select {
	case backend.fileRecords.wake <- struct{}{}:
	default:
	}
}

// fileRecordsDue searches for the file records that are missing, one blockchain after the other, see fileRecordsSearch: those of each blockchain that a search is due for,
// and those of each blockchain with a file record that is missing since fileRecordGrace at the time now. With all, those of each blockchain with a file record that is missing.
func (backend *Backend) fileRecordsDue(now time.Time, all bool) {
	if backend.UserWarehouse == nil {
		return
	}

	backend.fileRecords.Lock()
	due := backend.fileRecords.pending
	backend.fileRecords.pending = nil
	backend.fileRecords.Unlock()

	if due == nil {
		due = make(map[[ed25519.PublicKeySize]byte]struct{})
	}

	until := now.Add(-fileRecordGrace)
	if all {
		until = now
	}
	for _, blockchainPublicKey := range backend.UserWarehouse.MissingBlockchains(until) {
		due[publicKey2Array(blockchainPublicKey)] = struct{}{}
	}

	for blockchainKey := range due {
		backend.fileRecordsSearch(blockchainKey[:], now)
	}
}

// fileRecordKey names a file record of a file in the ledger: the hash of the file and the File ID.
type fileRecordKey struct {
	hash   [32]byte
	fileID uuid.UUID
}

// fileRecordFound is where a search found a file record: the version of the blockchain and the number of the block that holds it.
type fileRecordFound struct {
	version     uint64
	blockNumber uint64
}

// fileRecordsSearch searches for the file records of the blockchain that are missing in the ledger. The peers that store data of the blockchain are looked up once and asked which blocks they store,
// see fileFindPeers. Each File ID is then searched for in the blocks that the peer stores itself and in the blocks of those peers, as FindFile does; the blocks that are requested are stored in the blockchain cache.
// A file record is searched for from its version in the ledger on, and from the version that the owner of the blockchain states if that one is higher, see fileRecordIsFound.
// What the search found is stored in the ledger at the time now, see fileRecordsApply.
func (backend *Backend) fileRecordsSearch(blockchainPublicKey ed25519.PublicKey, now time.Time) {
	targets := backend.fileRecordsTargets(blockchainPublicKey)
	if len(targets) == 0 {
		return
	}

	sources, owner, reached, err := backend.fileFindPeers(blockchainPublicKey, nil)
	if err != nil {
		backend.LogError("fileRecordsSearch", "lookup for blockchain %x: %v\n", blockchainPublicKey, err)
		return
	}

	stated := backend.fileRecordsStated(blockchainPublicKey, sources, owner)
	found := make(map[fileRecordKey]fileRecordFound)

	for target, version := range targets {
		// The blocks that the peer stores itself are read first: among them the blocks that the searches before stored.
		list := sources
		if local := backend.fileFindLocal(blockchainPublicKey); local != nil {
			list = append([]*blockSource{local}, sources...)
		}

		result, err := backend.fileFindSources(blockchainPublicKey, nil, list, &fileTarget{isID: true, id: target.fileID})

		if fileRecordIsFound(result, err, target.hash[:], max(version, stated)) {
			found[target] = fileRecordFound{version: result.version, blockNumber: result.blockNumber}
		}
	}

	backend.fileRecordsApply(blockchainPublicKey, found, reached, now)
}

// fileRecordsTargets returns the file records of the blockchain that are searched for: those that are missing in the ledger, each with its version in the ledger.
func (backend *Backend) fileRecordsTargets(blockchainPublicKey ed25519.PublicKey) (targets map[fileRecordKey]uint64) {
	targets = make(map[fileRecordKey]uint64)

	backend.UserWarehouse.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if !record.Missing.IsZero() {
			targets[fileRecordKey{hash: [32]byte(hash), fileID: record.FileID}] = record.Version
		}
		return record, true
	})

	return targets
}

// fileRecordsApply stores in the ledger what a search for the file records of the blockchain that are missing found, at the time now. reached is whether the search reached a peer, see fileFindPeers.
//
// A file record that was found is set to its version and block, and is no longer missing.
// A file record that was not found and that is missing since fileRecordGrace is removed from the ledger, if the search reached a peer. A file that no file record is left of is deleted from the warehouse
// unless the own blockchain names it, see DeleteFileUnused. A search that reached no peer removes nothing: a peer without a connection keeps its files, and the search is repeated, see autoFileRecords.
func (backend *Backend) fileRecordsApply(blockchainPublicKey ed25519.PublicKey, found map[fileRecordKey]fileRecordFound, reached bool, now time.Time) {
	unlisted, err := backend.UserWarehouse.UpdateRecords(blockchainPublicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		// A file record that was added again while the search ran was found by a download.
		if record.Missing.IsZero() {
			return record, true
		}

		if result, ok := found[fileRecordKey{hash: [32]byte(hash), fileID: record.FileID}]; ok {
			record.Version, record.Block, record.Missing = result.version, result.blockNumber, time.Time{}
			return record, true
		}

		return record, !reached || now.Sub(record.Missing) < fileRecordGrace
	})
	if err != nil {
		backend.LogError("fileRecordsApply", "storing the file records of blockchain %x: %s\n", blockchainPublicKey, err.Error())
		return
	}

	for _, hash := range unlisted {
		if _, status, err := backend.DeleteFileUnused(hash); status != warehouse.StatusOK && status != warehouse.StatusFileNotFound {
			backend.LogError("fileRecordsApply", "deleting file %x, whose file record is missing in blockchain %x: status %d: %v\n", hash, blockchainPublicKey, status, err)
		}
	}
}

// fileRecordIsFound returns whether a search in the blocks of the sources found the file record of a file with the hash: it returned a file record, that one has the hash,
// and the search ran in the version given or in a higher one. A file record in a version below it is not found: the blocks of that version are not the blockchain any more.
func fileRecordIsFound(result fileFound, err error, hash []byte, version uint64) bool {
	return err == nil && bytes.Equal(result.file.Hash, hash) && result.version >= version
}

// fileRecordsStated returns the version of the blockchain that its owner states, the highest of: the one of the messages of the owner if it is in the peer list,
// the one of the blocks that the owner stores if it is among the sources, which answered which blocks they store, and the one of its blockchain record that a peer reported,
// which the owner signed in the last 24 hours. It is 0 if none of them is known.
func (backend *Backend) fileRecordsStated(blockchainPublicKey ed25519.PublicKey, sources []*blockSource, owner *BlockchainStoring) (version uint64) {
	if peer := backend.PeerlistLookup(blockchainPublicKey); peer != nil {
		version = peer.BlockchainVersion
	}

	for _, source := range sources {
		if source.peer != nil && source.peer.PublicKey.Equal(blockchainPublicKey) {
			version = max(version, source.version)
		}
	}

	if owner != nil {
		version = max(version, owner.Version)
	}

	return version
}
