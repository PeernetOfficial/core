/*
File Name:  Swarm.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The ledger of the files that were downloaded (whitepaper § Swarm). A file is downloaded for a file record of the blockchain of another peer, and the peer takes part in the swarm of that blockchain
while it stores data of the file. The warehouse stores for each such file the file records that it was downloaded for, and whether it stores the file whole,
in the file "swarm.json" in its directory:

{
  "files": [
    {
      "hash": "<hash of the file, 64 hex characters>",
      "whole": true,
      "records": [
        {
          "blockchain": "<Peer ID of the blockchain, 64 hex characters>",
          "file": "<File ID, UUID text form>",
          "version": 3,
          "block": 17,
          "missing": "2026-12-10T18:00:00Z",
          "gone": "2026-12-10T19:00:00Z"
        }
      ]
    }
  ]
}

A record names the file record by the blockchain and the File ID, and the block that holds it by the version of the blockchain and the block number.
"missing" is the time since which the file record is searched for again: the blocks that were stored of the blockchain were deleted for a new version. "gone" is the time of the first search
that showed that the blockchain has no such file record. A record has neither while its file record is in the block named.
The file is read when the warehouse is initialized and held in memory, by file and by blockchain. It is written whole with each change: to a new file, which is flushed to disk and then takes its place.
*/

package warehouse

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"uuid"
)

// swarmFileName is the name of the file with the ledger, in the directory of the warehouse.
const swarmFileName = "swarm.json"

// swarmFileDamaged is the name under which a file with the ledger that is not decoded is kept, in the directory of the warehouse.
const swarmFileDamaged = "swarm.json.damaged"

// blockchainKeySize is the size of the Peer ID of a blockchain in bytes.
const blockchainKeySize = 32

// swarmFileSync flushes the new file with the ledger to disk.
var swarmFileSync = (*os.File).Sync

// FileRecord is a file record that a file was downloaded for, as the ledger stores it.
type FileRecord struct {
	Blockchain []byte    // Peer ID of the blockchain of the file record
	FileID     uuid.UUID // File ID of the file record
	Version    uint64    // Version of the blockchain that the block is of
	Block      uint64    // Number of the block that holds the file record
	Missing    time.Time // Time since which the file record is searched for again, in seconds. Zero for a file record that is in the block named.
	Gone       time.Time // Time of the first search that showed that the blockchain has no such file record, in seconds. Zero for a file record that no search showed as gone.
}

// swarmFile is a file of the ledger.
type swarmFile struct {
	whole   bool         // Whether the warehouse stores the file whole. Otherwise it stores fragments of it.
	records []FileRecord // The file records that the file was downloaded for, in the order in which they were added. There is at least one.
}

// swarmJSON is the content of the file with the ledger.
type swarmJSON struct {
	Files []swarmJSONFile `json:"files"`
}

// swarmJSONFile is a file with the file records that it was downloaded for.
type swarmJSONFile struct {
	Hash    string            `json:"hash"`    // Hash of the file, in hex
	Whole   bool              `json:"whole"`   // Whether the warehouse stores the file whole
	Records []swarmJSONRecord `json:"records"` // The file records
}

// swarmJSONRecord is a file record that a file was downloaded for.
type swarmJSONRecord struct {
	Blockchain string `json:"blockchain"`        // Peer ID of the blockchain, in hex
	File       string `json:"file"`              // File ID, in UUID text form
	Version    uint64 `json:"version"`           // Version of the blockchain
	Block      uint64 `json:"block"`             // Number of the block that holds the file record
	Missing    string `json:"missing,omitempty"` // Time since which the file record is searched for again, RFC 3339 in UTC
	Gone       string `json:"gone,omitempty"`    // Time of the first search that showed the file record as gone, RFC 3339 in UTC
}

// swarmTime returns a time of a record as the file with the ledger states it: in seconds, in UTC. It is empty for the zero time.
func swarmTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}

	return value.UTC().Format(time.RFC3339)
}

// swarmTimeParse returns the time that the file with the ledger states for a record. The zero time is returned for an empty text.
func swarmTimeParse(text string) (value time.Time, err error) {
	if text == "" {
		return value, nil
	}

	return time.Parse(time.RFC3339, text)
}

// swarmSeconds returns the time in seconds, as a record stores it.
func swarmSeconds(value time.Time) time.Time {
	if value.IsZero() {
		return value
	}

	return time.Unix(value.Unix(), 0).UTC()
}

// swarmReset sets the ledger to one that lists no file. The caller holds the lock of the ledger.
func (wh *Warehouse) swarmReset() {
	wh.swarmFiles = make(map[[hashSize]byte]*swarmFile)
	wh.swarmBlockchains = make(map[[blockchainKeySize]byte]map[[hashSize]byte]struct{})
	wh.swarmRecords = make(map[[blockchainKeySize]byte]uint64)
}

// swarmRead reads the file with the ledger. lost is true if the warehouse has no such file, or if the file is not decoded: the ledger lists no file then.
// A file that is not decoded is kept under the name swarmFileDamaged, in place of one that was kept before: the ledger that is written next does not overwrite it.
// The caller holds the lock of the ledger.
func (wh *Warehouse) swarmRead() (lost bool, err error) {
	wh.swarmReset()

	path := filepath.Join(wh.Directory, swarmFileName)

	data, err := os.ReadFile(path)
	if err != nil && os.IsNotExist(err) {
		return true, nil
	} else if err != nil {
		return false, err
	}

	if err = wh.swarmDecode(data); err != nil {
		wh.swarmReset()

		if err = os.Rename(path, filepath.Join(wh.Directory, swarmFileDamaged)); err != nil {
			return false, err
		}

		return true, nil
	}

	return false, nil
}

// swarmDecode sets the ledger to the files that the content of the file with the ledger lists. The caller holds the lock of the ledger.
func (wh *Warehouse) swarmDecode(data []byte) (err error) {
	var content swarmJSON
	if err = json.Unmarshal(data, &content); err != nil {
		return fmt.Errorf("%s: %w", swarmFileName, err)
	}

	for _, file := range content.Files {
		hash, err := hex.DecodeString(file.Hash)
		if err != nil || len(hash) != hashSize {
			return fmt.Errorf("%s: invalid hash of a file '%s'", swarmFileName, file.Hash)
		}

		for _, recordA := range file.Records {
			blockchain, err := hex.DecodeString(recordA.Blockchain)
			if err != nil || len(blockchain) != blockchainKeySize {
				return fmt.Errorf("%s: invalid Peer ID of a blockchain '%s'", swarmFileName, recordA.Blockchain)
			}

			fileID, err := uuid.Parse(recordA.File)
			if err != nil {
				return fmt.Errorf("%s: invalid File ID '%s'", swarmFileName, recordA.File)
			}

			missing, err := swarmTimeParse(recordA.Missing)
			if err != nil {
				return fmt.Errorf("%s: invalid time '%s'", swarmFileName, recordA.Missing)
			}

			gone, err := swarmTimeParse(recordA.Gone)
			if err != nil {
				return fmt.Errorf("%s: invalid time '%s'", swarmFileName, recordA.Gone)
			}

			wh.swarmSet([hashSize]byte(hash), FileRecord{Blockchain: blockchain, FileID: fileID, Version: recordA.Version, Block: recordA.Block, Missing: missing, Gone: gone})
		}

		if entry := wh.swarmFiles[[hashSize]byte(hash)]; entry != nil {
			entry.whole = file.Whole
		}
	}

	return nil
}

// swarmSet sets the file record as one that the file was downloaded for. A file has each file record once, by its blockchain and File ID:
// a record that the file has is set to the version, the block and the times given. It returns whether the record is new for the file, and whether the ledger changed.
// The caller holds the lock of the ledger.
func (wh *Warehouse) swarmSet(hash [hashSize]byte, record FileRecord) (added, changed bool) {
	entry := wh.swarmFiles[hash]
	if entry == nil {
		entry = &swarmFile{}
		wh.swarmFiles[hash] = entry
	}

	record.Missing, record.Gone = swarmSeconds(record.Missing), swarmSeconds(record.Gone)

	for n := range entry.records {
		if existing := &entry.records[n]; bytes.Equal(existing.Blockchain, record.Blockchain) && existing.FileID == record.FileID {
			if existing.Version == record.Version && existing.Block == record.Block && existing.Missing.Equal(record.Missing) && existing.Gone.Equal(record.Gone) {
				return false, false
			}

			existing.Version, existing.Block, existing.Missing, existing.Gone = record.Version, record.Block, record.Missing, record.Gone
			return false, true
		}
	}

	record.Blockchain = bytes.Clone(record.Blockchain)
	entry.records = append(entry.records, record)

	blockchain := [blockchainKeySize]byte(record.Blockchain)
	if wh.swarmBlockchains[blockchain] == nil {
		wh.swarmBlockchains[blockchain] = make(map[[hashSize]byte]struct{})
	}
	wh.swarmBlockchains[blockchain][hash] = struct{}{}
	wh.swarmRecords[blockchain]++

	return true, true
}

// swarmUnset removes the file from the ledger. It returns false if the ledger does not list it. The caller holds the lock of the ledger.
func (wh *Warehouse) swarmUnset(hash [hashSize]byte) (removed bool) {
	entry, found := wh.swarmFiles[hash]
	if !found {
		return false
	}

	for _, record := range entry.records {
		blockchain := [blockchainKeySize]byte(record.Blockchain)

		if delete(wh.swarmBlockchains[blockchain], hash); len(wh.swarmBlockchains[blockchain]) == 0 {
			delete(wh.swarmBlockchains, blockchain)
		}
		if wh.swarmRecords[blockchain]--; wh.swarmRecords[blockchain] == 0 {
			delete(wh.swarmRecords, blockchain)
		}
	}
	delete(wh.swarmFiles, hash)

	return true
}

// swarmWrite writes the file with the ledger: the files in the order of their hash, each with its file records in the order in which they were added.
// It is written to a new file, which is flushed to disk and then takes the place of the file. The caller holds the lock of the ledger.
func (wh *Warehouse) swarmWrite() (err error) {
	content := swarmJSON{Files: make([]swarmJSONFile, 0, len(wh.swarmFiles))}

	for hash, entry := range wh.swarmFiles {
		file := swarmJSONFile{Hash: hex.EncodeToString(hash[:]), Whole: entry.whole, Records: make([]swarmJSONRecord, 0, len(entry.records))}
		for _, record := range entry.records {
			file.Records = append(file.Records, swarmJSONRecord{Blockchain: hex.EncodeToString(record.Blockchain), File: record.FileID.String(), Version: record.Version, Block: record.Block, Missing: swarmTime(record.Missing), Gone: swarmTime(record.Gone)})
		}

		content.Files = append(content.Files, file)
	}

	slices.SortFunc(content.Files, func(a, b swarmJSONFile) int {
		return bytes.Compare([]byte(a.Hash), []byte(b.Hash))
	})

	data, err := json.MarshalIndent(content, "", "  ")
	if err != nil {
		return err
	}

	path := filepath.Join(wh.Directory, swarmFileName)
	pathNew := path + ".new"

	file, err := os.Create(pathNew)
	if err != nil {
		return err
	}

	_, err = file.Write(append(data, '\n'))
	if err == nil {
		err = swarmFileSync(file)
	}
	if errClose := file.Close(); err == nil {
		err = errClose
	}
	if err == nil {
		err = os.Rename(pathNew, path)
	}

	// A new file that does not take the place of the file is removed.
	if err != nil {
		os.Remove(pathNew)
	}

	return err
}

// storesData returns whether the warehouse stores data of the file: the file whole, or a fragment of it. The caller holds the lock of the fragments.
func (wh *Warehouse) storesData(hash []byte, hashA string) bool {
	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		return true
	}

	_, ranges, _ := wh.storedRanges(hash, hashA)

	return len(ranges) > 0
}

// swarmInit reads the file with the ledger. It removes each file that the warehouse stores no data of, and sets for each file whether the warehouse stores it whole.
func (wh *Warehouse) swarmInit() (err error) {
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if wh.swarmLost, err = wh.swarmRead(); err != nil {
		return err
	}

	changed := false
	for hash, entry := range wh.swarmFiles {
		if !wh.storesData(hash[:], hex.EncodeToString(hash[:])) {
			changed = wh.swarmUnset(hash) || changed
		} else if _, _, status, _ := wh.FileExists(hash[:]); (status == StatusOK) != entry.whole {
			entry.whole = status == StatusOK
			changed = true
		}
	}

	if changed {
		return wh.swarmWrite()
	}

	return nil
}

// LedgerLost returns whether the file with the ledger was missing or not decoded when the warehouse was initialized. The ledger lists the files that were downloaded since then,
// until RebuildLedger sets it anew. A new warehouse has no such file. A file that was not decoded is kept as "swarm.json.damaged" in the directory of the warehouse.
func (wh *Warehouse) LedgerLost() bool {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	return wh.swarmLost
}

// RebuildLedger sets the ledger anew from the file records that the caller knows, after its file was lost, see LedgerLost. records is called once and calls add for each file record that it knows,
// with the hash of its file: a file record whose file the warehouse stores data of is added to the ledger as one that the file was downloaded for, as AddRecord does it. Each other one is ignored.
// records is not called if the warehouse stores no file. The file with the ledger is then written, once, and the ledger is no longer lost.
// It returns the count of file records that were added. The warehouse is locked while records runs.
func (wh *Warehouse) RebuildLedger(records func(add func(hash []byte, record FileRecord))) (added int, err error) {
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	stored, err := wh.storedHashes()
	if err != nil {
		return 0, err
	}

	if len(stored) > 0 {
		records(func(hash []byte, record FileRecord) {
			if len(hash) != hashSize || len(record.Blockchain) != blockchainKeySize {
				return
			} else if _, ok := stored[[hashSize]byte(hash)]; !ok {
				return
			}

			record.Missing, record.Gone = time.Time{}, time.Time{}

			if isNew, _ := wh.swarmSet([hashSize]byte(hash), record); isNew {
				added++
			}
		})
	}

	for hash, entry := range wh.swarmFiles {
		_, _, status, _ := wh.FileExists(hash[:])
		entry.whole = status == StatusOK
	}

	if err = wh.swarmWrite(); err != nil {
		return added, err
	}

	wh.swarmLost = false

	return added, nil
}

// storedHashes returns the hashes of the files that the warehouse stores data of: the files that are stored whole, and those that a fragment is stored of. The caller holds the lock of the fragments.
func (wh *Warehouse) storedHashes() (stored map[[hashSize]byte]struct{}, err error) {
	stored = make(map[[hashSize]byte]struct{})

	if err = wh.IterateFiles(func(hash []byte, size int64) bool {
		stored[[hashSize]byte(hash)] = struct{}{}
		return true
	}); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(filepath.Join(wh.Directory, fragmentsDirectory))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}

	for _, entry := range entries {
		hashA, isRanges := strings.CutSuffix(entry.Name(), fragmentsRangesExt)
		if hash, err := hex.DecodeString(hashA); isRanges && err == nil && len(hash) == hashSize {
			if _, ranges, _ := wh.storedRanges(hash, hashA); len(ranges) > 0 {
				stored[[hashSize]byte(hash)] = struct{}{}
			}
		}
	}

	return stored, nil
}

// AddRecord stores that the file was downloaded for the file record, which is named by its blockchain and its File ID, with the version and the number of the block that holds it.
// A file may be downloaded for several file records, of one blockchain or of several. added is false if the file has the file record already: it is then set to the version and the block given.
// The file record was found in that block: it is neither missing nor gone, whatever the record states.
// The warehouse has to store data of the file: the file whole, or a fragment of it. Otherwise StatusFileNotFound is returned.
// The file records of a file are removed when the file is deleted, see DeleteFile, DeleteFragments and DeleteWarehouse, and at start if the warehouse stores no data of the file.
// Return status codes: StatusInvalidHash, StatusInvalidBlockchain, StatusFileNotFound, StatusErrorWriteFile, StatusOK
func (wh *Warehouse) AddRecord(hash []byte, record FileRecord) (added bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	} else if len(record.Blockchain) != blockchainKeySize {
		return false, StatusInvalidBlockchain, errors.New("invalid Peer ID of the blockchain")
	}

	hashKey := [hashSize]byte(hash)
	record.Missing, record.Gone = time.Time{}, time.Time{}

	// The lock of the fragments is held from the check of the file on: the file is not deleted in between.
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if !wh.storesData(hash, hashA) {
		return false, StatusFileNotFound, os.ErrNotExist
	}
	_, _, statusWhole, _ := wh.FileExists(hash)

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	// The file as the ledger lists it is set again if the ledger is not written.
	var before *swarmFile
	if entry := wh.swarmFiles[hashKey]; entry != nil {
		before = &swarmFile{whole: entry.whole, records: slices.Clone(entry.records)}
	}

	added, changed := wh.swarmSet(hashKey, record)

	if entry := wh.swarmFiles[hashKey]; entry.whole != (statusWhole == StatusOK) {
		entry.whole = statusWhole == StatusOK
		changed = true
	}

	if !changed {
		return false, StatusOK, nil
	}

	if err = wh.swarmWrite(); err != nil {
		wh.swarmUnset(hashKey)
		if before != nil {
			for _, record := range before.records {
				wh.swarmSet(hashKey, record)
			}
			wh.swarmFiles[hashKey].whole = before.whole
		}

		return false, StatusErrorWriteFile, err
	}

	return added, StatusOK, nil
}

// swarmWhole sets that the warehouse stores the file whole, if the ledger lists the file, and writes the ledger.
// The value in memory is set also if the ledger is not written: it is written with the next change, and the value is set from the warehouse at start.
func (wh *Warehouse) swarmWhole(hash []byte) (err error) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	entry := wh.swarmFiles[[hashSize]byte(hash)]
	if entry == nil {
		return nil
	}

	entry.whole = true

	return wh.swarmWrite()
}

// FileRecords returns the file records that the file was downloaded for, in the order in which they were added, and whether the warehouse stores the file whole.
// listed is false if the ledger does not list the file.
func (wh *Warehouse) FileRecords(hash []byte) (records []FileRecord, whole, listed bool) {
	if len(hash) != hashSize {
		return nil, false, false
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	entry := wh.swarmFiles[[hashSize]byte(hash)]
	if entry == nil {
		return nil, false, false
	}

	for _, record := range entry.records {
		record.Blockchain = bytes.Clone(record.Blockchain)
		records = append(records, record)
	}

	return records, entry.whole, true
}

// FileBlockchains returns the blockchains of the file records that the file was downloaded for, each one once by its Peer ID, in the order in which they were added.
func (wh *Warehouse) FileBlockchains(hash []byte) (blockchains [][]byte) {
	records, _, _ := wh.FileRecords(hash)

	for _, record := range records {
		if !slices.ContainsFunc(blockchains, func(blockchain []byte) bool { return bytes.Equal(blockchain, record.Blockchain) }) {
			blockchains = append(blockchains, record.Blockchain)
		}
	}

	return blockchains
}

// Blockchains returns the blockchains that a file was downloaded for, each one once by its Peer ID, in any order.
func (wh *Warehouse) Blockchains() (blockchains [][]byte) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	for blockchain := range wh.swarmBlockchains {
		blockchains = append(blockchains, blockchain[:])
	}

	return blockchains
}

// HasBlockchain returns whether a file was downloaded for a file record of the blockchain with the Peer ID.
func (wh *Warehouse) HasBlockchain(blockchainPublicKey []byte) bool {
	if len(blockchainPublicKey) != blockchainKeySize {
		return false
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	return len(wh.swarmBlockchains[[blockchainKeySize]byte(blockchainPublicKey)]) > 0
}

// UpdateRecords calls the function with each file record of the blockchain with the Peer ID that a file was downloaded for, and stores what it returns: the version, the block and the times of the record.
// A record that the function does not keep is removed. A file whose last record is removed leaves the ledger: its hash is returned, and the warehouse stores the file as before.
// The function is called while the ledger is locked. The ledger is written once if a record changed; if it is not written, no change is stored.
func (wh *Warehouse) UpdateRecords(blockchainPublicKey []byte, update func(hash []byte, record FileRecord) (updated FileRecord, keep bool)) (unlisted [][]byte, err error) {
	if len(blockchainPublicKey) != blockchainKeySize {
		return nil, errors.New("invalid Peer ID of the blockchain")
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	// The files of the blockchain as they are listed. Those that change are set again if the ledger is not written.
	var hashes [][hashSize]byte
	for hash := range wh.swarmBlockchains[[blockchainKeySize]byte(blockchainPublicKey)] {
		hashes = append(hashes, hash)
	}

	before := make(map[[hashSize]byte]*swarmFile)

	for _, hash := range hashes {
		entry := wh.swarmFiles[hash]
		changed := false
		var records []FileRecord

		for _, record := range entry.records {
			if !bytes.Equal(record.Blockchain, blockchainPublicKey) {
				records = append(records, record)
				continue
			}

			given := record
			given.Blockchain = bytes.Clone(record.Blockchain)

			updated, keep := update(bytes.Clone(hash[:]), given)
			if !keep {
				changed = true
				continue
			}

			updated.Missing, updated.Gone = swarmSeconds(updated.Missing), swarmSeconds(updated.Gone)
			if updated.Version != record.Version || updated.Block != record.Block || !updated.Missing.Equal(record.Missing) || !updated.Gone.Equal(record.Gone) {
				record.Version, record.Block, record.Missing, record.Gone = updated.Version, updated.Block, updated.Missing, updated.Gone
				changed = true
			}
			records = append(records, record)
		}

		if !changed {
			continue
		}

		before[hash] = entry
		wh.swarmReplace(hash, entry.whole, records)

		if len(records) == 0 {
			unlisted = append(unlisted, bytes.Clone(hash[:]))
		}
	}

	if len(before) == 0 {
		return nil, nil
	}

	if err = wh.swarmWrite(); err != nil {
		for hash, entry := range before {
			wh.swarmReplace(hash, entry.whole, entry.records)
		}

		return nil, err
	}

	return unlisted, nil
}

// swarmReplace sets the file records of the file to the given ones. A file without a file record is removed from the ledger. The caller holds the lock of the ledger.
func (wh *Warehouse) swarmReplace(hash [hashSize]byte, whole bool, records []FileRecord) {
	wh.swarmUnset(hash)

	for _, record := range records {
		wh.swarmSet(hash, record)
	}

	if entry := wh.swarmFiles[hash]; entry != nil {
		entry.whole = whole
	}
}

// MissingBlockchains returns the blockchains with a file record that is searched for again: one that is missing or gone. Each one is returned once by its Peer ID, in any order.
func (wh *Warehouse) MissingBlockchains() (blockchains [][]byte) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	var found [][blockchainKeySize]byte

	for _, entry := range wh.swarmFiles {
		for _, record := range entry.records {
			if record.Missing.IsZero() && record.Gone.IsZero() {
				continue
			}

			if blockchain := [blockchainKeySize]byte(record.Blockchain); !slices.Contains(found, blockchain) {
				found = append(found, blockchain)
				blockchains = append(blockchains, bytes.Clone(record.Blockchain))
			}
		}
	}

	return blockchains
}

// CountRecords returns the count of file records of the blockchain with the Peer ID that a file was downloaded for, of files that are stored whole or in fragments.
func (wh *Warehouse) CountRecords(blockchainPublicKey []byte) (count uint64) {
	if len(blockchainPublicKey) != blockchainKeySize {
		return 0
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	return wh.swarmRecords[[blockchainKeySize]byte(blockchainPublicKey)]
}

// CountWhole returns the count of file records of the blockchain with the Peer ID that a file was downloaded for which the warehouse stores whole.
// A file record is counted if the function returns true for it; it is called while the ledger is locked.
func (wh *Warehouse) CountWhole(blockchainPublicKey []byte, counts func(record FileRecord) bool) (count uint64) {
	if len(blockchainPublicKey) != blockchainKeySize {
		return 0
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	for hash := range wh.swarmBlockchains[[blockchainKeySize]byte(blockchainPublicKey)] {
		entry := wh.swarmFiles[hash]
		if !entry.whole {
			continue
		}

		for _, record := range entry.records {
			if bytes.Equal(record.Blockchain, blockchainPublicKey) && counts(record) {
				count++
			}
		}
	}

	return count
}

// swarmDeleted removes a file that data was deleted of from the ledger, if the warehouse stores no data of the file any more. The caller holds the lock of the fragments.
func (wh *Warehouse) swarmDeleted(hash []byte, hashA string) (status int, err error) {
	if wh.storesData(hash, hashA) {
		return StatusOK, nil
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if !wh.swarmUnset([hashSize]byte(hash)) {
		return StatusOK, nil
	}

	if err = wh.swarmWrite(); err != nil {
		return StatusErrorWriteFile, err
	}

	return StatusOK, nil
}

// swarmClear removes all files from the ledger.
func (wh *Warehouse) swarmClear() (err error) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if len(wh.swarmFiles) == 0 {
		return nil
	}

	wh.swarmFiles = make(map[[hashSize]byte]*swarmFile)
	wh.swarmBlockchains = make(map[[blockchainKeySize]byte]map[[hashSize]byte]struct{})
	wh.swarmRecords = make(map[[blockchainKeySize]byte]uint64)

	return wh.swarmWrite()
}
