/*
File Name:  Multi.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Multi-blockchain store implementation.

Keys used in the key-value store:
1. Key: Public key, Value: Header
2. Key: Public key + version + block number, Value: Block
3. Key: "format", Value: Format of the store
4. Key: Public key + "reasons", Value: Reasons for which the blockchain is kept
5. Key: "size", Value: Size of the blocks of all blockchains in bytes

*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/store"
)

// MaxBlockSize is the maximum size of a block in bytes, including the header and signature.
const MaxBlockSize = 32768

// multiFormat is the format of the multi store. A store in another format is emptied when it is opened.
const multiFormat = 1

// multiFormatKey is the key of the record that holds the format of the store.
var multiFormatKey = []byte("format")

// multiReasonsSuffix follows the public key in the key of the record that holds the reasons for which a blockchain is kept.
var multiReasonsSuffix = []byte("reasons")

// multiSizeKey is the key of the record that holds the size of the blocks of all blockchains in the store.
var multiSizeKey = []byte("size")

// MultiStore stores multiple blockchains.
type MultiStore struct {
	path     string      // Path of the blockchain on disk. Depends on key-value store whether a filename or folder.
	Database store.Store // The database storing the blockchain.

	sizeMutex sync.Mutex // Mutex for size.
	size      uint64     // Size of the blocks of all blockchains in bytes.

	// callbacks
	FilterStatisticUpdate  func(multi *MultiStore, header *MultiBlockchainHeader, statsOld BlockchainStats)
	FilterBlockchainDelete func(multi *MultiStore, header *MultiBlockchainHeader)
}

// InitMultiStore opens the multi store at the path, or creates a new one. See InitMultiStoreDatabase.
func InitMultiStore(path string) (multi *MultiStore, deleted []ed25519.PublicKey, err error) {
	// open existing blockchain file or create new one
	database, err := store.NewPogrebStore(path)
	if err != nil {
		return nil, nil, err
	}

	if multi, deleted, err = InitMultiStoreDatabase(database); err != nil {
		return nil, nil, err
	}
	multi.path = path

	return multi, deleted, nil
}

// InitMultiStoreDatabase initializes the multi store on the database.
// A database in another format is emptied. The public keys of the blockchains that were deleted that way are returned.
func InitMultiStoreDatabase(database store.Store) (multi *MultiStore, deleted []ed25519.PublicKey, err error) {
	multi = &MultiStore{Database: database}

	if format, found := database.Get(multiFormatKey); found && len(format) == 1 && format[0] == multiFormat {
		if size, found := database.Get(multiSizeKey); found && len(size) == 8 {
			multi.size = binary.LittleEndian.Uint64(size)
		}

		return multi, nil, nil
	}

	var keys [][]byte
	database.Iterate(func(key, value []byte) {
		keys = append(keys, bytes.Clone(key))
	})

	for _, key := range keys {
		database.Delete(key)

		if len(key) == ed25519.PublicKeySize {
			deleted = append(deleted, ed25519.PublicKey(key))
		}
	}

	if err = database.Set(multiFormatKey, []byte{multiFormat}); err != nil {
		return nil, nil, err
	}

	return multi, deleted, nil
}

/*
Header for blockchains:

Offset  Size   Info
0       8      Version of the blockchain
8       8      Count of block ranges that follow
16      8      Date first block added
24      8      Date last block added
32      8      Stats: Count of file records
40      8      Stats: Size of all files combined
48      8      Size of the blocks stored in bytes
56      16*n   Block ranges stored, in ascending order. Each is a block number and a count of blocks, 8 bytes each.

*/

const multiBlockchainHeaderSize = 56

// This is a header for a single blockchain stored in a multi store.
type MultiBlockchainHeader struct {
	PublicKey           ed25519.PublicKey // Public Key of the blockchain
	Height              uint64            // Count of blocks stored from block 0 on without a gap: the blocks 0 to Height-1. Height is exchanged as uint32 in the protocol, but stored as uint64.
	Version             uint64            // Version is always uint64.
	Size                uint64            // Size of the blocks stored in bytes
	DateFirstBlockAdded time.Time         // Date the first block was added
	DateLastBlockAdded  time.Time         // Date the last block was added
	Stats               BlockchainStats   // Statistics about the blockchain

	// The blocks stored. They may be any blocks of the blockchain.
	Blocks []protocol.BlockRange // Blocks stored, as block ranges in ascending order. Two block ranges are apart by at least one block.
	Count  uint64                // Count of blocks stored
}

// Keep statistics about blocks stored for a blockchain
type BlockchainStats struct {
	CountFileRecords uint64 // Count of file records in stored blocks
	SizeAllFiles     uint64 // Size of all files combined in stored blocks
}

func decodeBlockchainHeader(publicKey ed25519.PublicKey, buffer []byte) (header *MultiBlockchainHeader, err error) {
	if len(buffer) < multiBlockchainHeaderSize {
		return nil, errors.New("invalid header length")
	}

	header = &MultiBlockchainHeader{PublicKey: publicKey}
	header.Version = binary.LittleEndian.Uint64(buffer[0:8])

	ranges := buffer[multiBlockchainHeaderSize:]
	if countRanges := binary.LittleEndian.Uint64(buffer[8:16]); len(ranges)%16 != 0 || countRanges != uint64(len(ranges)/16) {
		return nil, errors.New("invalid header length")
	}
	for ; len(ranges) > 0; ranges = ranges[16:] {
		header.Blocks = append(header.Blocks, protocol.BlockRange{Offset: binary.LittleEndian.Uint64(ranges[0:8]), Limit: binary.LittleEndian.Uint64(ranges[8:16])})
	}
	header.blocksCount()

	header.DateFirstBlockAdded = time.Unix(int64(binary.LittleEndian.Uint64(buffer[16:24])), 0)
	header.DateLastBlockAdded = time.Unix(int64(binary.LittleEndian.Uint64(buffer[24:32])), 0)
	header.Stats.CountFileRecords = binary.LittleEndian.Uint64(buffer[32:40])
	header.Stats.SizeAllFiles = binary.LittleEndian.Uint64(buffer[40:48])
	header.Size = binary.LittleEndian.Uint64(buffer[48:56])

	return header, nil
}

// Reads a blockchains header if available.
func (multi *MultiStore) ReadBlockchainHeader(publicKey ed25519.PublicKey) (header *MultiBlockchainHeader, found bool, err error) {
	buffer, found := multi.Database.Get(publicKey)
	if !found {
		return nil, false, nil
	}

	header, err = decodeBlockchainHeader(publicKey, buffer)
	return header, err == nil, err
}

// WriteBlockchainHeader writes a blockchain header. If one exists, it will be overwritten.
func (multi *MultiStore) WriteBlockchainHeader(header *MultiBlockchainHeader) (err error) {
	raw := make([]byte, multiBlockchainHeaderSize, multiBlockchainHeaderSize+16*len(header.Blocks))

	binary.LittleEndian.PutUint64(raw[0:8], header.Version)
	binary.LittleEndian.PutUint64(raw[8:16], uint64(len(header.Blocks)))
	binary.LittleEndian.PutUint64(raw[16:24], uint64(header.DateFirstBlockAdded.UTC().Unix()))
	binary.LittleEndian.PutUint64(raw[24:32], uint64(header.DateLastBlockAdded.UTC().Unix()))
	binary.LittleEndian.PutUint64(raw[32:40], header.Stats.CountFileRecords)
	binary.LittleEndian.PutUint64(raw[40:48], header.Stats.SizeAllFiles)
	binary.LittleEndian.PutUint64(raw[48:56], header.Size)

	for _, blocks := range header.Blocks {
		raw = binary.LittleEndian.AppendUint64(raw, blocks.Offset)
		raw = binary.LittleEndian.AppendUint64(raw, blocks.Limit)
	}

	return multi.Database.Set(header.PublicKey, raw)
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

// blockRangesAdd adds a block to the block ranges. The block ranges are in ascending order, two of them are apart by at least one block, and none contains the block.
// A block range that the block follows or precedes takes it; two block ranges that it joins become one.
func blockRangesAdd(ranges []protocol.BlockRange, blockNumber uint64) []protocol.BlockRange {
	// index is the first block range above the block.
	index := 0
	for index < len(ranges) && ranges[index].Offset < blockNumber {
		index++
	}

	follows := index > 0 && ranges[index-1].Offset+ranges[index-1].Limit == blockNumber
	precedes := index < len(ranges) && ranges[index].Offset-1 == blockNumber

	switch {
	case follows && precedes:
		ranges[index-1].Limit += 1 + ranges[index].Limit
		return slices.Delete(ranges, index, index+1)

	case follows:
		ranges[index-1].Limit++

	case precedes:
		ranges[index].Offset--
		ranges[index].Limit++

	default:
		return slices.Insert(ranges, index, protocol.BlockRange{Offset: blockNumber, Limit: 1})
	}

	return ranges
}

func lookupKeyForBlock(publicKey ed25519.PublicKey, version, blockNumber uint64) (key []byte) {
	var buffer [16]byte
	binary.LittleEndian.PutUint64(buffer[0:8], version)
	binary.LittleEndian.PutUint64(buffer[8:16], blockNumber)

	key = append(key, publicKey...)
	key = append(key, buffer[:]...)

	return key
}

// ReadBlock reads a raw block
func (multi *MultiStore) ReadBlock(publicKey ed25519.PublicKey, version, blockNumber uint64) (raw []byte, found bool) {
	return multi.Database.Get(lookupKeyForBlock(publicKey, version, blockNumber))
}

// WriteBlock writes a raw block. It does not update the blockchain header.
func (multi *MultiStore) WriteBlock(publicKey ed25519.PublicKey, version, blockNumber uint64, raw []byte) (err error) {
	return multi.Database.Set(lookupKeyForBlock(publicKey, version, blockNumber), raw)
}

// Size returns the size of the blocks of all blockchains in the store in bytes.
func (multi *MultiStore) Size() uint64 {
	multi.sizeMutex.Lock()
	defer multi.sizeMutex.Unlock()

	return multi.size
}

// sizeChange adds to and subtracts from the size of the blocks of all blockchains, and stores it.
func (multi *MultiStore) sizeChange(add, subtract uint64) (err error) {
	multi.sizeMutex.Lock()
	defer multi.sizeMutex.Unlock()

	if multi.size += add; multi.size < subtract {
		subtract = multi.size
	}
	multi.size -= subtract

	return multi.Database.Set(multiSizeKey, binary.LittleEndian.AppendUint64(nil, multi.size))
}

// Deletes an entire blockchain from the store. It will delete each block individually and then the header.
// The size of the blockchain is subtracted from the size of the store after it is deleted.
func (multi *MultiStore) DeleteBlockchain(header *MultiBlockchainHeader) {
	// first delete all blocks
	for _, blocks := range header.Blocks {
		for n := uint64(0); n < blocks.Limit; n++ {
			multi.Database.Delete(lookupKeyForBlock(header.PublicKey, header.Version, blocks.Offset+n))
		}
	}

	// delete the header
	multi.Database.Delete(header.PublicKey)

	multi.sizeChange(0, header.Size)

	if multi.FilterBlockchainDelete != nil {
		multi.FilterBlockchainDelete(multi, header)
	}
}

/*
Reasons for which a blockchain is kept, one entry per reason:

Offset  Size   Info
0       1      Reason
1       8      Date the reason was set
9       8      Date the reason ends
17      1      Flags. Bit 0: The reason asks for the copy of the blockchain. Without it, the reason keeps the blocks that are stored.

*/

const multiReasonSize = 18

// multiReasonFlagCopy is the flag of a reason that asks for the copy of the blockchain.
const multiReasonFlagCopy = 1 << 0

// MultiReason is a reason for which a blockchain is kept in a multi store.
type MultiReason struct {
	Since time.Time // Date the reason was set
	Until time.Time // Date the reason ends
	Copy  bool      // Whether the reason asks for the copy of the blockchain: the blocks from block 0 on. A reason without it keeps the blocks that are stored.
}

func lookupKeyForReasons(publicKey ed25519.PublicKey) (key []byte) {
	key = append(key, publicKey...)
	key = append(key, multiReasonsSuffix...)

	return key
}

// ReadReasons reads the reasons for which the blockchain is kept. The key of the map is the reason. The map is empty if there is none.
func (multi *MultiStore) ReadReasons(publicKey ed25519.PublicKey) (reasons map[uint8]MultiReason, err error) {
	buffer, _ := multi.Database.Get(lookupKeyForReasons(publicKey))
	if len(buffer)%multiReasonSize != 0 {
		return nil, errors.New("invalid reasons length")
	}

	reasons = make(map[uint8]MultiReason)

	for ; len(buffer) > 0; buffer = buffer[multiReasonSize:] {
		reasons[buffer[0]] = MultiReason{
			Since: time.Unix(int64(binary.LittleEndian.Uint64(buffer[1:9])), 0),
			Until: time.Unix(int64(binary.LittleEndian.Uint64(buffer[9:17])), 0),
			Copy:  buffer[17]&multiReasonFlagCopy != 0,
		}
	}

	return reasons, nil
}

// WriteReasons writes the reasons for which the blockchain is kept. The key of the map is the reason. If there is none, the record is deleted.
func (multi *MultiStore) WriteReasons(publicKey ed25519.PublicKey, reasons map[uint8]MultiReason) (err error) {
	if len(reasons) == 0 {
		multi.Database.Delete(lookupKeyForReasons(publicKey))
		return nil
	}

	var numbers []int
	for reason := range reasons {
		numbers = append(numbers, int(reason))
	}
	sort.Ints(numbers)

	raw := make([]byte, 0, len(numbers)*multiReasonSize)

	for _, number := range numbers {
		reason := reasons[uint8(number)]

		raw = append(raw, uint8(number))
		raw = binary.LittleEndian.AppendUint64(raw, uint64(reason.Since.UTC().Unix()))
		raw = binary.LittleEndian.AppendUint64(raw, uint64(reason.Until.UTC().Unix()))

		var flags uint8
		if reason.Copy {
			flags |= multiReasonFlagCopy
		}
		raw = append(raw, flags)
	}

	return multi.Database.Set(lookupKeyForReasons(publicKey), raw)
}

// IterateReasons iterates over the blockchains that reasons are stored for.
func (multi *MultiStore) IterateReasons(callback func(publicKey ed25519.PublicKey)) {
	multi.Database.Iterate(func(key, value []byte) {
		if len(key) == ed25519.PublicKeySize+len(multiReasonsSuffix) && bytes.Equal(key[ed25519.PublicKeySize:], multiReasonsSuffix) {
			callback(bytes.Clone(key[:ed25519.PublicKeySize]))
		}
	})
}

// NewBlockchainHeader returns the header of a blockchain of which no block is stored. The header is written with the first block that is ingested.
func NewBlockchainHeader(publicKey ed25519.PublicKey, version uint64) (header *MultiBlockchainHeader) {
	return &MultiBlockchainHeader{PublicKey: publicKey, Version: version}
}

// Updates the statistics fields of the blockchain header based on the new decoded block records.
// It does not write the blockchain header; multi.WriteBlockchainHeader must called to store the changes.
// The caller must make sure not to call this function on records already processed.
func (multi *MultiStore) UpdateBlockchainStatistics(header *MultiBlockchainHeader, recordsDecoded []interface{}) {
	updatedStats := false
	statsOld := header.Stats

	for _, decodedR := range recordsDecoded {
		if file, ok := decodedR.(BlockRecordFile); ok {
			header.Stats.SizeAllFiles += file.Size
			header.Stats.CountFileRecords++

			updatedStats = true
		}
	}

	if updatedStats && multi.FilterStatisticUpdate != nil {
		multi.FilterStatisticUpdate(multi, header, statsOld)
	}
}

// Iterates over all blockchains stored in the cache
func (multi *MultiStore) IterateBlockchains(callback func(header *MultiBlockchainHeader)) {
	multi.Database.Iterate(func(key, value []byte) {
		if len(key) == ed25519.PublicKeySize {
			// Length 32 indicates key = Public key, value = Header
			blockchainPublicKey := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(blockchainPublicKey, key)
			if header, err := decodeBlockchainHeader(blockchainPublicKey, value); err == nil {
				callback(header)
			}
		}
	})
}

// IngestBlock ingests a block of the blockchain into the store and updates the blockchain header including the statistics. It may be any block of the blockchain.
// The block must be signed by the owner of the blockchain, be of the version of the header, and have a number that no block stored has.
// The height of a blockchain is 64 bits, which makes 2^64-2 the highest block number.
// It is checked against the blocks next to it that are stored: it must contain the hash of the block before it, and the block after it must contain its hash.
// The first block contains 0 as hash.
func (multi *MultiStore) IngestBlock(header *MultiBlockchainHeader, raw []byte) (decoded *BlockDecoded, err error) {
	if len(raw) > MaxBlockSize {
		return nil, errors.New("block exceeds the maximum size")
	}

	decoded, _, err = DecodeBlockRaw(raw, header.PublicKey)
	if err != nil {
		return nil, err
	} else if decoded.BlockchainVersion != header.Version {
		return nil, errors.New("block is of another blockchain version")
	} else if decoded.Number == math.MaxUint64 {
		return nil, errors.New("block number exceeds the highest one")
	} else if header.IsStored(decoded.Number) {
		return nil, errors.New("block is already stored")
	}

	// The block before it, if it is stored. The first block contains 0 as hash.
	if decoded.Number == 0 {
		if !bytes.Equal(decoded.LastBlockHash, make([]byte, protocol.HashSize)) {
			return nil, errors.New("first block does not contain 0 as hash")
		}
	} else if header.IsStored(decoded.Number - 1) {
		lastBlock, found := multi.ReadBlock(header.PublicKey, header.Version, decoded.Number-1)
		if !found {
			return nil, errors.New("block before it is not found")
		} else if !bytes.Equal(decoded.LastBlockHash, protocol.HashData(lastBlock)) {
			return nil, errors.New("block does not contain the hash of the block before it")
		}
	}

	// The block after it, if it is stored.
	if header.IsStored(decoded.Number + 1) {
		nextBlock, found := multi.ReadBlock(header.PublicKey, header.Version, decoded.Number+1)
		if !found {
			return nil, errors.New("block after it is not found")
		}

		next, err := decodeBlock(nextBlock, header.PublicKey)
		if err != nil {
			return nil, err
		} else if !bytes.Equal(next.LastBlockHash, protocol.HashData(raw)) {
			return nil, errors.New("block after it does not contain the hash of the block")
		}
	}

	// The size of the block is added to the size of the store before the block is written.
	if err = multi.sizeChange(uint64(len(raw)), 0); err != nil {
		return nil, err
	}

	if err = multi.WriteBlock(header.PublicKey, header.Version, decoded.Number, raw); err != nil {
		multi.sizeChange(0, uint64(len(raw)))
		return nil, err
	}

	now := time.Now().UTC()
	if header.Count == 0 {
		header.DateFirstBlockAdded = now
	}
	header.DateLastBlockAdded = now
	header.Blocks = blockRangesAdd(header.Blocks, decoded.Number)
	header.blocksCount()
	header.Size += uint64(len(raw))

	multi.UpdateBlockchainStatistics(header, decoded.RecordsDecoded)

	return decoded, multi.WriteBlockchainHeader(header)
}
