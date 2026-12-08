/*
File Name:  Multi.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Multi-blockchain store implementation.

Each blockchain is stored in a blockchain file, see the package blockchainfile. The file is named by the public key of the owner of the blockchain.
A new file is created in the directory of the store. Files are read from the directory and from its sub directories.
The first header of a file holds the reasons for which the blockchain is kept, and the statistics of its blocks.
*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/blockchainfile"
	"github.com/PeernetOfficial/core/protocol"
)

// MaxBlockSize is the maximum size of a block in bytes, including the header and signature.
const MaxBlockSize = blockchainfile.MaxBlockSize

// MaxBlockRoom is the room in bytes that a block of the maximum size takes in a blockchain file at most: the block, and a header that lists it.
const MaxBlockRoom = MaxBlockSize + blockchainfile.HeaderSize

// multiOpenFiles is the count of blockchain files that a multi store keeps open. The file that was used the longest time ago is closed.
const multiOpenFiles = 64

// multiFileSync flushes a blockchain file to disk.
var multiFileSync = (*blockchainfile.File).Sync

// multiKey is the public key of a blockchain as key of a map.
type multiKey [ed25519.PublicKeySize]byte

// MultiStore stores multiple blockchains.
type MultiStore struct {
	directory string // Directory of the blockchain files.

	mutex       sync.Mutex              // Mutex for the fields below and for the fields of a multiFile that it is named for. It is taken last: no other mutex is taken while it is held.
	blockchains map[multiKey]*multiFile // The blockchains of the store.
	open        map[multiKey]*multiFile // The blockchains whose file is open.
	written     map[multiKey]struct{}   // The blockchains whose file was written since the last flush to disk.
	used        uint64                  // Counts the uses of the files.
	size        int64                   // Size of all blockchain files in bytes.

	// callbacks
	FilterStatisticUpdate   func(multi *MultiStore, header *MultiBlockchainHeader, statsOld BlockchainStats)
	FilterBlockchainDelete  func(multi *MultiStore, header *MultiBlockchainHeader)
	FilterBlockchainRebuilt func(publicKey ed25519.PublicKey) // Called after the file of a blockchain was rebuilt from its blocks. Blocks that were stored before may be missing.
}

// multiFile is the blockchain file of one blockchain of a multi store.
type multiFile struct {
	path string // Path of the file.

	mutex   sync.Mutex           // Held while the file is used. Mutex for file, created and deleted.
	file    *blockchainfile.File // The open file, nil while it is closed.
	created bool                 // Whether the file was created for the caller that holds it. If that caller stores nothing in it, the file is deleted again.
	deleted bool                 // Whether the file was deleted. The blockchain is then no longer one of the store.

	// The fields below are under the mutex of the multi store.
	size  int64  // Size of the file as it is counted in the size of the store.
	users int    // Count of callers that use the file or wait for it. A file in use is not closed.
	used  uint64 // The last use of the file.
}

// InitMultiStore opens the multi store in the directory, or creates a new one. The blockchain files of the directory and of its sub directories are the blockchains of the store.
// No file is opened for it. Of two files of the same public key the first one found is taken.
func InitMultiStore(directory string) (multi *MultiStore, err error) {
	if err = os.MkdirAll(directory, os.ModePerm); err != nil {
		return nil, err
	}

	multi = &MultiStore{directory: directory, blockchains: make(map[multiKey]*multiFile), open: make(map[multiKey]*multiFile), written: make(map[multiKey]struct{})}

	err = filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		} else if entry.IsDir() {
			return nil
		}

		publicKey, valid := blockchainfile.FileNameKey(entry.Name())
		if !valid {
			return nil
		} else if _, ok := multi.blockchains[multiKey(publicKey)]; ok {
			return nil
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}

		multi.blockchains[multiKey(publicKey)] = &multiFile{path: path, size: info.Size()}
		multi.size += info.Size()

		return nil
	})
	if err != nil {
		return nil, err
	}

	return multi, nil
}

// acquire returns the blockchain file of the blockchain, open and locked for the caller, who calls release when done. With create, a blockchain that has no file gets one
// in the directory of the store. found is false if the blockchain has no file.
func (multi *MultiStore) acquire(publicKey ed25519.PublicKey, create bool) (entry *multiFile, found bool, err error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, false, errors.New("invalid public key")
	}
	key := multiKey(publicKey)

	for {
		multi.mutex.Lock()

		if entry = multi.blockchains[key]; entry == nil {
			if !create {
				multi.mutex.Unlock()
				return nil, false, nil
			}

			entry = &multiFile{path: filepath.Join(multi.directory, blockchainfile.FileName(publicKey)), created: true}
			multi.blockchains[key] = entry
		}

		multi.used++
		entry.users, entry.used = entry.users+1, multi.used
		multi.mutex.Unlock()

		entry.mutex.Lock()

		if entry.file == nil && !entry.deleted {
			// A file of the store that is gone from its directory is no longer a blockchain of the store. A new file that cannot be created is none either, and is an error.
			if entry.file, err = blockchainfile.Open(entry.path, publicKey, entry.created); err != nil {
				isGone := !entry.created && errors.Is(err, fs.ErrNotExist)

				if entry.deleted = entry.created || isGone; !isGone {
					multi.release(publicKey, entry)
					return nil, false, err
				}
			}
		}

		if !entry.deleted {
			return entry, true, nil
		}

		// The file was deleted while the caller waited for it.
		multi.release(publicKey, entry)

		if !create {
			return nil, false, nil
		}
	}
}

// release ends the use of a blockchain file that acquire returned. The size of the store follows the size of the file, and files above the count that is kept open are closed.
// A file that was rebuilt from its blocks has its statistics counted again, see rebuilt.
func (multi *MultiStore) release(publicKey ed25519.PublicKey, entry *multiFile) {
	key := multiKey(publicKey)
	isOpen, isRebuilt, size := false, false, int64(0)

	if entry.file != nil {
		// A file with a write that failed is opened again at its next use.
		if isRebuilt, size = entry.file.Rebuilt(), entry.file.Size(); entry.file.Failed() != nil {
			entry.file.Close()
			entry.file = nil
		}

		isOpen = entry.file != nil
	}

	isDeleted := entry.deleted
	entry.created = false
	entry.mutex.Unlock()

	multi.mutex.Lock()
	entry.users--

	if isDeleted {
		if multi.blockchains[key] == entry {
			delete(multi.blockchains, key)
			delete(multi.open, key)
			delete(multi.written, key)
			multi.size -= entry.size
		}
	} else {
		if size != 0 {
			multi.size, entry.size = multi.size+size-entry.size, size
		}

		if isOpen {
			multi.open[key] = entry
		} else {
			delete(multi.open, key)
		}
	}

	// The files to close are those above the count that were used the longest time ago and are not in use.
	closing := make(map[multiKey]*multiFile)

	for len(multi.open) > multiOpenFiles {
		var oldestKey multiKey
		var oldest *multiFile

		for openKey, openEntry := range multi.open {
			if openEntry.users == 0 && (oldest == nil || openEntry.used < oldest.used) {
				oldestKey, oldest = openKey, openEntry
			}
		}

		if oldest == nil {
			break
		}

		delete(multi.open, oldestKey)
		oldest.users++
		closing[oldestKey] = oldest
	}

	multi.mutex.Unlock()

	multi.closeFiles(closing)

	if isRebuilt {
		multi.rebuilt(publicKey)
	}
}

// closeFiles closes the blockchain files. The caller took them out of the files that are open and counted itself as a user of each, so that no other caller closes them.
// A file that another caller used in between is closed as well, and is opened again at its next use.
func (multi *MultiStore) closeFiles(closing map[multiKey]*multiFile) {
	for key, entry := range closing {
		entry.mutex.Lock()
		if entry.file != nil {
			entry.file.Close()
			entry.file = nil
		}

		multi.mutex.Lock()
		if entry.users--; multi.open[key] == entry {
			delete(multi.open, key)
		}
		multi.mutex.Unlock()

		entry.mutex.Unlock()
	}
}

// remove deletes the blockchain file. The caller holds the file and releases it after.
func (multi *MultiStore) remove(entry *multiFile) (err error) {
	if entry.file != nil {
		entry.file.Close()
		entry.file = nil
	}

	if err = os.Remove(entry.path); err == nil || errors.Is(err, fs.ErrNotExist) {
		entry.deleted, err = true, nil
	}

	return err
}

// noteWritten notes that the file of the blockchain was written, for the next flush to disk.
func (multi *MultiStore) noteWritten(publicKey ed25519.PublicKey) {
	multi.mutex.Lock()
	defer multi.mutex.Unlock()

	multi.written[multiKey(publicKey)] = struct{}{}
}

// Flush flushes the blockchain files to disk that were written since the last flush.
func (multi *MultiStore) Flush() (err error) {
	multi.mutex.Lock()
	written := multi.written
	multi.written = make(map[multiKey]struct{})
	multi.mutex.Unlock()

	for key := range written {
		entry, found, errFile := multi.acquire(key[:], false)
		if errFile == nil && found {
			errFile = multiFileSync(entry.file)
			multi.release(key[:], entry)
		}

		if errFile != nil && err == nil {
			err = errFile
		}
	}

	return err
}

// Close closes the blockchain files that are open. A file is opened again when it is used.
func (multi *MultiStore) Close() {
	multi.mutex.Lock()
	closing := make(map[multiKey]*multiFile)
	for key, entry := range multi.open {
		delete(multi.open, key)
		entry.users++
		closing[key] = entry
	}
	multi.mutex.Unlock()

	multi.closeFiles(closing)
}

// PublicKeys returns the public keys of the blockchains of the store. A blockchain is one of them from its first block or reason on, until its file is deleted.
func (multi *MultiStore) PublicKeys() (publicKeys []ed25519.PublicKey) {
	multi.mutex.Lock()
	defer multi.mutex.Unlock()

	for key := range multi.blockchains {
		publicKeys = append(publicKeys, bytes.Clone(key[:]))
	}

	return publicKeys
}

// Size returns the size of the blockchain files of the store in bytes.
func (multi *MultiStore) Size() uint64 {
	multi.mutex.Lock()
	defer multi.mutex.Unlock()

	return uint64(multi.size)
}

// This is a header for a single blockchain stored in a multi store.
type MultiBlockchainHeader struct {
	PublicKey ed25519.PublicKey // Public Key of the blockchain
	Height    uint64            // Count of blocks stored from block 0 on without a gap: the blocks 0 to Height-1. Height is exchanged as uint32 in the protocol, but stored as uint64.
	Version   uint64            // Version is always uint64.
	Size      uint64            // Size of the blockchain file in bytes. It is 0 for a blockchain without a file.
	Stats     BlockchainStats   // Statistics about the blockchain

	// The blocks stored. They may be any blocks of the blockchain.
	Blocks []protocol.BlockRange // Blocks stored, as block ranges in ascending order. Two block ranges are apart by at least one block.
	Count  uint64                // Count of blocks stored
}

// Keep statistics about blocks stored for a blockchain
type BlockchainStats struct {
	CountFileRecords uint64 // Count of file records in stored blocks
	SizeAllFiles     uint64 // Size of all files combined in stored blocks
}

// multiHeader returns the header of the blockchain of a blockchain file.
func multiHeader(file *blockchainfile.File) (header *MultiBlockchainHeader) {
	local := file.Local()

	header = &MultiBlockchainHeader{PublicKey: file.PublicKey(), Version: file.Version(), Size: uint64(file.Size())}
	header.Stats = BlockchainStats{CountFileRecords: local.CountFileRecords, SizeAllFiles: local.SizeAllFiles}

	for _, blocks := range file.Blocks() {
		header.Blocks = append(header.Blocks, protocol.BlockRange{Offset: blocks.Number, Limit: blocks.Count})
	}
	header.blocksCount()

	return header
}

// Reads a blockchains header if available. It is found if a block of the blockchain is stored.
func (multi *MultiStore) ReadBlockchainHeader(publicKey ed25519.PublicKey) (header *MultiBlockchainHeader, found bool, err error) {
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		return nil, false, err
	}
	defer multi.release(publicKey, entry)

	if entry.file.Count() == 0 {
		return nil, false, nil
	}

	return multiHeader(entry.file), true, nil
}

// blocksCount sets the count of blocks stored and the height from the block ranges stored.
func (header *MultiBlockchainHeader) blocksCount() {
	header.Count, header.Height = 0, 0

	for _, blocks := range header.Blocks {
		header.Count += blocks.Limit
	}

	if len(header.Blocks) > 0 && header.Blocks[0].Offset == 0 {
		header.Height = header.Blocks[0].Limit
	}
}

// IsStored returns whether the block with the number is stored.
func (header *MultiBlockchainHeader) IsStored(blockNumber uint64) bool {
	for _, blocks := range header.Blocks {
		if blockNumber >= blocks.Offset && blockNumber-blocks.Offset < blocks.Limit {
			return true
		}
	}

	return false
}

// Missing returns the first range of blocks below the given height that are not stored: the blocks from the height of the header on, up to the next block stored.
// Its limit is 0 if every block below the given height is stored.
func (header *MultiBlockchainHeader) Missing(height uint64) (missing protocol.BlockRange) {
	end := height
	for _, blocks := range header.Blocks {
		if blocks.Offset > header.Height {
			end = min(end, blocks.Offset)
			break
		}
	}

	if header.Height >= end {
		return protocol.BlockRange{}
	}

	return protocol.BlockRange{Offset: header.Height, Limit: end - header.Height}
}

// readFile reads a block from a blockchain file. A file that lists the block and does not hold it is rebuilt from its blocks.
func readFile(file *blockchainfile.File, blockNumber uint64) (raw []byte, err error) {
	if raw, err = file.Read(blockNumber); errors.Is(err, blockchainfile.ErrDamaged) {
		if errRebuild := file.Rebuild(); errRebuild != nil {
			return nil, errRebuild
		}
	}

	return raw, err
}

// ReadBlock reads a raw block
func (multi *MultiStore) ReadBlock(publicKey ed25519.PublicKey, version, blockNumber uint64) (raw []byte, found bool) {
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		return nil, false
	}
	defer multi.release(publicKey, entry)

	if entry.file.Version() != version {
		return nil, false
	}

	raw, err = readFile(entry.file, blockNumber)

	return raw, err == nil
}

// DeleteBlocks deletes the blocks of a blockchain from the store. The blockchain file stays without a block, with the reasons for which the blockchain is kept.
func (multi *MultiStore) DeleteBlocks(publicKey ed25519.PublicKey) (err error) {
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		return err
	}

	if entry.file.Count() == 0 {
		multi.release(publicKey, entry)
		return nil
	}

	header := multiHeader(entry.file)
	err = entry.file.Reset(entry.file.Version())
	multi.release(publicKey, entry)

	if err == nil && multi.FilterBlockchainDelete != nil {
		multi.FilterBlockchainDelete(multi, header)
	}

	return err
}

// DeleteBlockchain deletes a blockchain from the store: its blockchain file, with its blocks and the reasons for which it is kept.
func (multi *MultiStore) DeleteBlockchain(publicKey ed25519.PublicKey) (err error) {
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		return err
	}

	header := multiHeader(entry.file)
	err = multi.remove(entry)
	multi.release(publicKey, entry)

	if err == nil && header.Count > 0 && multi.FilterBlockchainDelete != nil {
		multi.FilterBlockchainDelete(multi, header)
	}

	return err
}

// multiReasonFlagCopy is the flag of a reason that asks for the copy of the blockchain. Without it, the reason keeps the blocks that are stored.
const multiReasonFlagCopy = 1 << 0

// MaxReasons is the maximum count of reasons for which a blockchain is kept.
const MaxReasons = blockchainfile.MaxReasons

// MultiReason is a reason for which a blockchain is kept in a multi store. The dates are stored in seconds.
type MultiReason struct {
	Since time.Time // Date the reason was set
	Last  time.Time // Date the reason was last set
	Copy  bool      // Whether the reason asks for the copy of the blockchain: the blocks from block 0 on. A reason without it keeps the blocks that are stored.
}

// ReadReasons reads the reasons for which the blockchain is kept. The key of the map is the reason. The map is empty if there is none.
// permanent is whether the blockchain file is marked as permanent: the blockchain is kept without a reason and without an end.
func (multi *MultiStore) ReadReasons(publicKey ed25519.PublicKey) (reasons map[uint8]MultiReason, permanent bool, err error) {
	reasons = make(map[uint8]MultiReason)

	entry, found, err := multi.acquire(publicKey, false)
	if err != nil {
		return nil, false, err
	} else if !found {
		return reasons, false, nil
	}
	defer multi.release(publicKey, entry)

	for _, reason := range entry.file.Local().Reasons {
		reasons[reason.Number] = MultiReason{Since: reason.Since, Last: reason.Last, Copy: reason.Flags&multiReasonFlagCopy != 0}
	}

	return reasons, entry.file.Permanent(), nil
}

// WriteReasons writes the reasons for which the blockchain is kept, up to MaxReasons. The key of the map is the reason.
// A blockchain that has no file gets one with its first reason.
func (multi *MultiStore) WriteReasons(publicKey ed25519.PublicKey, reasons map[uint8]MultiReason) (err error) {
	if len(reasons) > MaxReasons {
		return errors.New("count of reasons exceeds the maximum")
	}

	entry, found, err := multi.acquire(publicKey, len(reasons) > 0)
	if err != nil || !found {
		return err
	}
	defer multi.release(publicKey, entry)

	var numbers []int
	for reason := range reasons {
		numbers = append(numbers, int(reason))
	}
	sort.Ints(numbers)

	local := entry.file.Local()
	local.Reasons = nil

	for _, number := range numbers {
		reason := reasons[uint8(number)]

		var flags uint8
		if reason.Copy {
			flags |= multiReasonFlagCopy
		}

		local.Reasons = append(local.Reasons, blockchainfile.Reason{Number: uint8(number), Since: reason.Since, Last: reason.Last, Flags: flags})
	}

	multi.noteWritten(publicKey)

	return entry.file.SetLocal(local)
}

// NewBlockchainHeader returns the header of a blockchain of which no block is stored.
func NewBlockchainHeader(publicKey ed25519.PublicKey, version uint64) (header *MultiBlockchainHeader) {
	return &MultiBlockchainHeader{PublicKey: publicKey, Version: version}
}

// add adds the file records of the decoded block records to the statistics. It returns whether there was one.
func (stats *BlockchainStats) add(recordsDecoded []interface{}) (added bool) {
	for _, decodedR := range recordsDecoded {
		if file, ok := decodedR.(BlockRecordFile); ok {
			stats.SizeAllFiles += file.Size
			stats.CountFileRecords++

			added = true
		}
	}

	return added
}

// rebuilt is called after the blockchain file of the blockchain was rebuilt from its blocks. The statistics are counted again from the blocks, and the callbacks are called.
func (multi *MultiStore) rebuilt(publicKey ed25519.PublicKey) {
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		return
	}

	local := entry.file.Local()
	statsOld, stats := BlockchainStats{CountFileRecords: local.CountFileRecords, SizeAllFiles: local.SizeAllFiles}, BlockchainStats{}

	for _, blocks := range entry.file.Blocks() {
		for n := uint64(0); n < blocks.Count; n++ {
			if raw, err := entry.file.Read(blocks.Number + n); err == nil {
				if decoded, _, err := DecodeBlockRaw(raw, publicKey); err == nil {
					stats.add(decoded.RecordsDecoded)
				}
			}
		}
	}

	if stats != statsOld {
		local.CountFileRecords, local.SizeAllFiles = stats.CountFileRecords, stats.SizeAllFiles
		entry.file.SetLocal(local)
	}

	header := multiHeader(entry.file)
	multi.release(publicKey, entry)

	if stats != statsOld && multi.FilterStatisticUpdate != nil {
		multi.FilterStatisticUpdate(multi, header, statsOld)
	}

	if multi.FilterBlockchainRebuilt != nil {
		multi.FilterBlockchainRebuilt(publicKey)
	}
}

// Iterates over all blockchains stored in the cache of which a block is stored.
func (multi *MultiStore) IterateBlockchains(callback func(header *MultiBlockchainHeader)) {
	for _, publicKey := range multi.PublicKeys() {
		if header, found, _ := multi.ReadBlockchainHeader(publicKey); found {
			callback(header)
		}
	}
}

// IngestBlock ingests a block of the blockchain into the store and updates the blockchain header including the statistics. It may be any block of the blockchain.
// The block must be signed by the owner of the blockchain, be of the version of the header, be of the maximum size at most, and have a number that no block stored has.
// Blocks of the blockchain that are stored must be of that version as well; a blockchain file without a block takes the version. A blockchain that has no file gets one.
// The height of a blockchain is 64 bits, which makes 2^64-2 the highest block number.
// It is checked against the blocks next to it that are stored: it must contain the hash of the block before it, and the block after it must contain its hash.
// The first block contains 0 as hash.
func (multi *MultiStore) IngestBlock(header *MultiBlockchainHeader, raw []byte) (decoded *BlockDecoded, err error) {
	decoded, _, err = DecodeBlockRaw(raw, header.PublicKey)
	if err != nil {
		return nil, err
	} else if decoded.BlockchainVersion != header.Version {
		return nil, errors.New("block is of another blockchain version")
	} else if decoded.Number == math.MaxUint64 {
		return nil, errors.New("block number exceeds the highest one")
	}

	entry, _, err := multi.acquire(header.PublicKey, true)
	if err != nil {
		return nil, err
	}

	// A file that was created for a block that is then refused is deleted again.
	statsOld, isStats, err := multi.ingestBlock(entry.file, header, decoded, raw)
	if err == nil {
		*header = *multiHeader(entry.file)
	} else if entry.created {
		multi.remove(entry)
	}

	multi.release(header.PublicKey, entry)

	if err != nil {
		return nil, err
	}

	if isStats && multi.FilterStatisticUpdate != nil {
		multi.FilterStatisticUpdate(multi, header, statsOld)
	}

	return decoded, nil
}

// ingestBlock appends the block to the blockchain file after it is checked against the blocks stored, see IngestBlock. It returns the statistics from before, and whether they changed.
// The file refuses a block above the maximum size and a block with a number that it lists.
func (multi *MultiStore) ingestBlock(file *blockchainfile.File, header *MultiBlockchainHeader, decoded *BlockDecoded, raw []byte) (statsOld BlockchainStats, isStats bool, err error) {
	if file.Version() != header.Version {
		if file.Count() > 0 {
			return statsOld, false, errors.New("blocks of another blockchain version are stored")
		} else if err = file.Reset(header.Version); err != nil {
			return statsOld, false, err
		}
	}

	// The block before it, if it is stored. The first block contains 0 as hash.
	if decoded.Number == 0 {
		if !bytes.Equal(decoded.LastBlockHash, make([]byte, protocol.HashSize)) {
			return statsOld, false, errors.New("first block does not contain 0 as hash")
		}
	} else if file.Stored(decoded.Number - 1) {
		lastBlock, err := readFile(file, decoded.Number-1)
		if err != nil {
			return statsOld, false, errors.New("block before it is not found")
		} else if !bytes.Equal(decoded.LastBlockHash, protocol.HashData(lastBlock)) {
			return statsOld, false, errors.New("block does not contain the hash of the block before it")
		}
	}

	// The block after it, if it is stored.
	if file.Stored(decoded.Number + 1) {
		nextBlock, err := readFile(file, decoded.Number+1)
		if err != nil {
			return statsOld, false, errors.New("block after it is not found")
		}

		next, err := decodeBlock(nextBlock, header.PublicKey)
		if err != nil {
			return statsOld, false, err
		} else if !bytes.Equal(next.LastBlockHash, protocol.HashData(raw)) {
			return statsOld, false, errors.New("block after it does not contain the hash of the block")
		}
	}

	// The statistics are written with the block.
	local := file.Local()
	stats := BlockchainStats{CountFileRecords: local.CountFileRecords, SizeAllFiles: local.SizeAllFiles}
	statsOld = stats
	isStats = stats.add(decoded.RecordsDecoded)
	local.CountFileRecords, local.SizeAllFiles = stats.CountFileRecords, stats.SizeAllFiles

	multi.noteWritten(header.PublicKey)

	return statsOld, isStats, file.Append(raw, &local)
}
