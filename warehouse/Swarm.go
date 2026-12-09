/*
File Name:  Swarm.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Blockchains of the files that were downloaded (whitepaper § Swarm). A file is downloaded for a file record of a blockchain, and the peer takes part in the swarm of that blockchain while it stores data of the file.
The warehouse stores the blockchains that each file was downloaded for in the file "swarm.json" in its directory:

{
  "files": [
    {
      "hash": "<hash of the file, 64 hex characters>",
      "blockchains": ["<Peer ID of the blockchain, 64 hex characters>"]
    }
  ]
}

The file is read when the warehouse is initialized, and it is written whole with each change: to a new file, which is flushed to disk and then takes its place.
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
)

// swarmFileName is the name of the file with the blockchains of the files, in the directory of the warehouse.
const swarmFileName = "swarm.json"

// blockchainKeySize is the size of the Peer ID of a blockchain in bytes.
const blockchainKeySize = 32

// swarmFileSync flushes the new file with the blockchains of the files to disk.
var swarmFileSync = (*os.File).Sync

// swarmJSON is the content of the file with the blockchains of the files.
type swarmJSON struct {
	Files []swarmJSONFile `json:"files"`
}

// swarmJSONFile is a file with the blockchains that it was downloaded for.
type swarmJSONFile struct {
	Hash        string   `json:"hash"`        // Hash of the file, in hex
	Blockchains []string `json:"blockchains"` // Peer ID of each blockchain, in hex
}

// swarmRead reads the file with the blockchains of the files. A warehouse without the file has none. The caller holds the lock of the blockchains.
func (wh *Warehouse) swarmRead() (err error) {
	wh.swarmFiles = make(map[[hashSize]byte][][blockchainKeySize]byte)
	wh.swarmCounts = make(map[[blockchainKeySize]byte]int)

	data, err := os.ReadFile(filepath.Join(wh.Directory, swarmFileName))
	if err != nil && os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}

	var content swarmJSON
	if err = json.Unmarshal(data, &content); err != nil {
		return fmt.Errorf("%s: %w", swarmFileName, err)
	}

	for _, file := range content.Files {
		hash, err := hex.DecodeString(file.Hash)
		if err != nil || len(hash) != hashSize {
			return fmt.Errorf("%s: invalid hash of a file '%s'", swarmFileName, file.Hash)
		}

		for _, blockchainA := range file.Blockchains {
			blockchain, err := hex.DecodeString(blockchainA)
			if err != nil || len(blockchain) != blockchainKeySize {
				return fmt.Errorf("%s: invalid Peer ID of a blockchain '%s'", swarmFileName, blockchainA)
			}

			wh.swarmSet([hashSize]byte(hash), [blockchainKeySize]byte(blockchain))
		}
	}

	return nil
}

// swarmSet sets the blockchain as one that the file was downloaded for. It returns false if it is set already. The caller holds the lock of the blockchains.
func (wh *Warehouse) swarmSet(hash [hashSize]byte, blockchain [blockchainKeySize]byte) (added bool) {
	if slices.Contains(wh.swarmFiles[hash], blockchain) {
		return false
	}

	wh.swarmFiles[hash] = append(wh.swarmFiles[hash], blockchain)
	wh.swarmCounts[blockchain]++

	return true
}

// swarmUnset removes the blockchains that the file was downloaded for. It returns false if it has none. The caller holds the lock of the blockchains.
func (wh *Warehouse) swarmUnset(hash [hashSize]byte) (removed bool) {
	blockchains, found := wh.swarmFiles[hash]
	if !found {
		return false
	}

	for _, blockchain := range blockchains {
		if wh.swarmCounts[blockchain]--; wh.swarmCounts[blockchain] == 0 {
			delete(wh.swarmCounts, blockchain)
		}
	}
	delete(wh.swarmFiles, hash)

	return true
}

// swarmWrite writes the file with the blockchains of the files: the files in the order of their hash, each with its blockchains in the order in which they were added.
// It is written to a new file, which is flushed to disk and then takes the place of the file. The caller holds the lock of the blockchains.
func (wh *Warehouse) swarmWrite() (err error) {
	content := swarmJSON{Files: make([]swarmJSONFile, 0, len(wh.swarmFiles))}

	for hash, blockchains := range wh.swarmFiles {
		file := swarmJSONFile{Hash: hex.EncodeToString(hash[:]), Blockchains: make([]string, 0, len(blockchains))}
		for _, blockchain := range blockchains {
			file.Blockchains = append(file.Blockchains, hex.EncodeToString(blockchain[:]))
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

// swarmInit reads the file with the blockchains of the files, and removes each file that the warehouse stores no data of.
func (wh *Warehouse) swarmInit() (err error) {
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if err = wh.swarmRead(); err != nil {
		return err
	}

	removed := false
	for hash := range wh.swarmFiles {
		if !wh.storesData(hash[:], hex.EncodeToString(hash[:])) {
			removed = wh.swarmUnset(hash) || removed
		}
	}

	if removed {
		return wh.swarmWrite()
	}

	return nil
}

// AddBlockchain stores that the file was downloaded for a file record of the blockchain, which is given by its Peer ID. A file may be downloaded for several blockchains.
// added is false if the blockchain is stored for the file already. The warehouse has to store data of the file: the file whole, or a fragment of it. Otherwise StatusFileNotFound is returned.
// The blockchains of a file are removed when the file is deleted, see DeleteFile, DeleteFragments and DeleteWarehouse, and at start if the warehouse stores no data of the file.
// Return status codes: StatusInvalidHash, StatusInvalidBlockchain, StatusFileNotFound, StatusErrorWriteFile, StatusOK
func (wh *Warehouse) AddBlockchain(hash, blockchainPublicKey []byte) (added bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	} else if len(blockchainPublicKey) != blockchainKeySize {
		return false, StatusInvalidBlockchain, errors.New("invalid Peer ID of the blockchain")
	}

	hashKey, blockchain := [hashSize]byte(hash), [blockchainKeySize]byte(blockchainPublicKey)

	// The lock of the fragments is held from the check of the file on: the file is not deleted in between.
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if !wh.storesData(hash, hashA) {
		return false, StatusFileNotFound, os.ErrNotExist
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if !wh.swarmSet(hashKey, blockchain) {
		return false, StatusOK, nil
	}

	// A blockchain that is not written is not stored: the file keeps the blockchains that it had.
	if err = wh.swarmWrite(); err != nil {
		blockchains := wh.swarmFiles[hashKey]
		wh.swarmUnset(hashKey)
		for _, before := range blockchains[:len(blockchains)-1] {
			wh.swarmSet(hashKey, before)
		}

		return false, StatusErrorWriteFile, err
	}

	return true, StatusOK, nil
}

// FileBlockchains returns the blockchains that the file was downloaded for, each by its Peer ID, in the order in which they were added.
func (wh *Warehouse) FileBlockchains(hash []byte) (blockchains [][]byte) {
	if len(hash) != hashSize {
		return nil
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	for _, blockchain := range wh.swarmFiles[[hashSize]byte(hash)] {
		blockchains = append(blockchains, blockchain[:])
	}

	return blockchains
}

// Blockchains returns the blockchains that a file was downloaded for, each one once by its Peer ID, in any order.
func (wh *Warehouse) Blockchains() (blockchains [][]byte) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	for blockchain := range wh.swarmCounts {
		blockchains = append(blockchains, blockchain[:])
	}

	return blockchains
}

// HasBlockchain returns whether a file was downloaded for the blockchain with the Peer ID.
func (wh *Warehouse) HasBlockchain(blockchainPublicKey []byte) bool {
	if len(blockchainPublicKey) != blockchainKeySize {
		return false
	}

	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	return wh.swarmCounts[[blockchainKeySize]byte(blockchainPublicKey)] > 0
}

// swarmDeleted removes the blockchains of a file that data was deleted of, if the warehouse stores no data of the file any more. The caller holds the lock of the fragments.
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

// swarmClear removes the blockchains of all files.
func (wh *Warehouse) swarmClear() (err error) {
	wh.swarmMutex.Lock()
	defer wh.swarmMutex.Unlock()

	if len(wh.swarmFiles) == 0 {
		return nil
	}

	wh.swarmFiles = make(map[[hashSize]byte][][blockchainKeySize]byte)
	wh.swarmCounts = make(map[[blockchainKeySize]byte]int)

	return wh.swarmWrite()
}
