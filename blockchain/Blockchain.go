/*
File Name:  Blockchain.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

The blocks of the blockchain are stored in a blockchain file, see the package blockchainfile. The file is named by the public key of the owner and is marked as permanent.
The height of the blockchain is the count of blocks of the file. They are the blocks 0 to height-1, and each contains the hash of the block before it.
*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/PeernetOfficial/core/blockchainfile"
	"github.com/PeernetOfficial/core/protocol"
)

// TargetBlockSize is the target size that a generated block shall not exceed. This ensures the block will be transferred via blockchain exchange and cached in DHT.
// Large blocks may be ignored by clients for size and spam reasons, resulting in decreased discoverability.
var TargetBlockSize = uint64(4096)

// MinAcceptableBlockSize is the minimum block size peers must accept.
const MinAcceptableBlockSize = uint64(1024)

// Blockchain stores the blockchain's header in memory. Any changes must be synced to disk!
type Blockchain struct {
	// header
	height  uint64 // Height is exchanged as uint32 in the protocol, but stored as uint64.
	version uint64 // Version is always uint64.

	// internals
	publicKey  ed25519.PublicKey    // Public Key of the owner. This must match the ones used on disk.
	privateKey ed25519.PrivateKey   // Private Key of the owner. This must match the ones used on disk.
	path       string               // Path of the blockchain file on disk.
	file       *blockchainfile.File // The blockchain file storing the blockchain.
	sync.Mutex                      // synchronized access to the header and the file

	// Rebuilt is whether the blockchain file was rebuilt from its blocks when the blockchain was opened, since its headers differed from it.
	// A block at the end of the file that was not whole is then not part of the blockchain.
	Rebuilt bool

	// callback
	BlockchainUpdate func(blockchain *Blockchain, oldHeight, oldVersion, newHeight, newVersion uint64)
}

// chainCheck checks blocks that are given in ascending order: they are the blocks from block 0 on, and each contains the hash of the block before it. The first block contains 0 as hash.
type chainCheck struct {
	height        uint64 // Count of blocks checked
	lastBlockHash []byte // Hash of the last block checked
}

// add checks the next block. The block is signed by the owner.
func (check *chainCheck) add(raw []byte) (err error) {
	if check.lastBlockHash == nil {
		check.lastBlockHash = make([]byte, protocol.HashSize)
	}

	if number := binary.LittleEndian.Uint64(raw[104:112]); number != check.height {
		return fmt.Errorf("corrupt user blockchain file. Block %d is missing", check.height)
	} else if !bytes.Equal(raw[64:64+protocol.HashSize], check.lastBlockHash) {
		return fmt.Errorf("corrupt user blockchain file. Block %d does not contain the hash of the block before it", number)
	}

	check.height, check.lastBlockHash = check.height+1, protocol.HashData(raw)

	return nil
}

// Init initializes the given blockchain. Its blockchain file lies in the directory, named by the public key. It creates the file if it does not exist already.
// Every block of the file is read and checked: the blocks are the blocks 0 to height-1, each signed by the owner and with the hash of the block before it.
// Otherwise the blockchain is corrupt and an error is returned, and the file is left as it is. Each write to the file is flushed to disk.
// A file whose headers differ from it, as one that ends within a block, is rebuilt from its blocks if those are such blocks, see Rebuilt.
func Init(privateKey ed25519.PrivateKey, directory string) (blockchain *Blockchain, err error) {
	publicKey := privateKey.Public().(ed25519.PublicKey)

	if err = os.MkdirAll(directory, os.ModePerm); err != nil {
		return nil, err
	}

	// open existing blockchain file or create new one
	path := filepath.Join(directory, blockchainfile.FileName(publicKey))

	file, err := blockchainfile.OpenChecked(path, publicKey, true, (&chainCheck{}).add)
	if err != nil {
		return nil, err
	}
	file.SyncWrites = true

	blockchain = &Blockchain{privateKey: privateKey, publicKey: publicKey, path: path, file: file, version: file.Version(), Rebuilt: file.Rebuilt()}

	if err = blockchain.verify(); err != nil {
		file.Close()
		return nil, err
	}

	if !file.Permanent() {
		if err = file.SetPermanent(true); err != nil {
			file.Close()
			return nil, err
		}
	}

	return blockchain, nil
}

// verify reads and checks the blocks of the blockchain file and sets the height. The blocks are the blocks 0 to height-1, and each contains the hash of the block before it.
// The first block contains 0 as hash. The file returns a block only if it is signed by the owner.
func (blockchain *Blockchain) verify() (err error) {
	// The height is the count of blocks of the file. They are the blocks 0 to height-1 if each of those is read.
	height := blockchain.file.Count()
	check := &chainCheck{}

	for blockN := uint64(0); blockN < height; blockN++ {
		blockRaw, err := blockchain.file.Read(blockN)
		if err != nil {
			return fmt.Errorf("corrupt user blockchain file. Block %d: %w", blockN, err)
		} else if err = check.add(blockRaw); err != nil {
			return err
		}
	}

	blockchain.height = height

	return nil
}

// Close closes the blockchain file.
func (blockchain *Blockchain) Close() (err error) {
	blockchain.Lock()
	defer blockchain.Unlock()

	return blockchain.file.Close()
}

// updated calls the callback BlockchainUpdate. It is called without the lock, since the callback reads blocks.
func (blockchain *Blockchain) updated(oldHeight, oldVersion, newHeight, newVersion uint64) {
	if blockchain.BlockchainUpdate != nil {
		blockchain.BlockchainUpdate(blockchain, oldHeight, oldVersion, newHeight, newVersion)
	}
}

// StatusX provides information about the blockchain status. Some errors codes indicate a corruption.
const (
	StatusOK                 = 0 // No problems in the blockchain detected.
	StatusBlockNotFound      = 1 // Missing block in the blockchain.
	StatusCorruptBlock       = 2 // Error block encoding
	StatusCorruptBlockRecord = 3 // Error block record encoding
	StatusDataNotFound       = 4 // Requested data not available in the blockchain
	StatusNotInWarehouse     = 5 // File to be added to blockchain does not exist in the Warehouse
	StatusWriteFailed        = 6 // Error writing the blockchain file. The blockchain is as it was.
)

// getBlockRaw returns the encoded block from the blockchain file. Status is StatusX. The caller holds the lock.
func (blockchain *Blockchain) getBlockRaw(number uint64) (data []byte, status int, err error) {
	if number >= blockchain.height {
		return nil, StatusBlockNotFound, errors.New("block number exceeds blockchain height")
	}

	// The file holds the blocks below the height. One that is not read was damaged since the blockchain was opened.
	if data, err = blockchain.file.Read(number); err != nil {
		return nil, StatusCorruptBlock, err
	}

	return data, StatusOK, nil
}

// Iterate iterates over the blockchain. Status is StatusX.
// If the callback returns non-zero, the function aborts and returns the inner status code.
func (blockchain *Blockchain) Iterate(callback func(block *Block) int) (status int) {
	// read all blocks until height is reached
	_, height, _ := blockchain.Header()

	for blockN := uint64(0); blockN < height; blockN++ {
		blockRaw, status, _ := blockchain.GetBlockRaw(blockN)
		if status != StatusOK {
			return status
		}

		block, err := decodeBlock(blockRaw, blockchain.publicKey)
		if err != nil {
			return StatusCorruptBlock
		}

		if statusI := callback(block); statusI != StatusOK {
			return statusI
		}
	}

	return StatusOK
}

// IterateDeleteRecord iterates over the blockchain to find records to delete. Status is StatusX.
// deleteAction is 0 = no action on record, 1 = delete record, 2 = replace record, 3 = error blockchain corrupt
// If the callback returns true, the record will be deleted. The blockchain will be automatically refactored and height and version updated.
// The blocks of the new version replace the blocks in the blockchain file in one step: the file holds the blockchain from before or the refactored one.
func (blockchain *Blockchain) IterateDeleteRecord(callbackFile func(file *BlockRecordFile) (deleteAction int), callbackOther func(record *BlockRecordRaw) (deleteAction int)) (newHeight, newVersion uint64, status int) {
	blockchain.Lock()
	oldHeight, oldVersion := blockchain.height, blockchain.version
	newHeight, newVersion, status = blockchain.iterateDeleteRecord(callbackFile, callbackOther)
	blockchain.Unlock()

	if status == StatusOK && newVersion != oldVersion {
		blockchain.updated(oldHeight, oldVersion, newHeight, newVersion)
	}

	return newHeight, newVersion, status
}

// iterateDeleteRecord iterates over the blockchain to find records to delete, see IterateDeleteRecord. The caller holds the lock.
func (blockchain *Blockchain) iterateDeleteRecord(callbackFile func(file *BlockRecordFile) (deleteAction int), callbackOther func(record *BlockRecordRaw) (deleteAction int)) (newHeight, newVersion uint64, status int) {
	// New blockchain keeps track of the new blocks. If anything changes in the blockchain, it must be recalculated and the version number increased.
	var blockchainNew []Block
	refactorBlockchain := false
	refactorVersion := blockchain.version + 1

	// Read all blocks until height is reached. At the end the height and version might be different if blocks are deleted.
	height := blockchain.height

	for blockN := uint64(0); blockN < height; blockN++ {
		blockRaw, status, _ := blockchain.getBlockRaw(blockN)
		if status != StatusOK {
			return 0, 0, status
		}

		block, err := decodeBlock(blockRaw, blockchain.publicKey)
		if err != nil {
			return 0, 0, StatusCorruptBlock
		}

		refactorBlock := false

		// Decode all file records at once.
		filesD, err := decodeBlockRecordFiles(block.RecordsRaw, block.OwnerPublicKey)
		if err != nil {
			return 0, 0, StatusCorruptBlock
		}

		// Loop through the records of this block in their order. A record that is kept stays as it is, with its date.
		var newRecordsRaw []BlockRecordRaw
		fileIndex := 0

		for n := range block.RecordsRaw {
			record := block.RecordsRaw[n]
			deleteAction := 0

			if record.Type == RecordTypeFile {
				file := &filesD[fileIndex]
				fileIndex++

				if callbackFile != nil {
					if deleteAction = callbackFile(file); deleteAction == 2 {
						// The record is encoded again from the file. It keeps its date.
						encoded, err := encodeBlockRecordFiles([]BlockRecordFile{*file})
						if err != nil {
							return 0, 0, StatusCorruptBlock
						}

						encoded[0].Date = record.Date
						record = encoded[0]
					}
				}
			} else if callbackOther != nil {
				deleteAction = callbackOther(&record)
			}

			switch deleteAction {
			case 0: // no action on record
				newRecordsRaw = append(newRecordsRaw, record)

			case 1: // delete record
				refactorBlock = true
				refactorBlockchain = true

			case 2: // replace record
				newRecordsRaw = append(newRecordsRaw, record)
				refactorBlock = true
				refactorBlockchain = true

			case 3: // error blockchain corrupt
				return 0, 0, StatusCorruptBlockRecord
			}
		}

		// If refactor, re-calculate the block. All later blocks need to be re-encoded due to change of previous block hash. The version number needs to change.
		if refactorBlock {
			if len(newRecordsRaw) > 0 {
				blockchainNew = append(blockchainNew, Block{OwnerPublicKey: blockchain.publicKey, RecordsRaw: newRecordsRaw, BlockchainVersion: refactorVersion, Number: uint64(len(blockchainNew))})
			}
		} else {
			blockchainNew = append(blockchainNew, Block{OwnerPublicKey: blockchain.publicKey, RecordsRaw: block.RecordsRaw, BlockchainVersion: refactorVersion, Number: uint64(len(blockchainNew))})
		}
	}

	if refactorBlockchain {
		var lastBlockHash []byte
		blocksRaw := make([][]byte, 0, len(blockchainNew))

		for _, block := range blockchainNew {
			block.LastBlockHash = lastBlockHash

			raw, err := encodeBlock(&block, blockchain.privateKey)
			if err != nil {
				return 0, 0, StatusCorruptBlock
			}

			blocksRaw = append(blocksRaw, raw)

			lastBlockHash = protocol.HashData(raw)
		}

		// store the blocks of the new version in place of the blocks in the blockchain file
		if err := blockchain.file.Replace(refactorVersion, blocksRaw); err != nil {
			return 0, 0, StatusWriteFailed
		}

		blockchain.height, blockchain.version = uint64(len(blocksRaw)), refactorVersion
	}

	return blockchain.height, blockchain.version, StatusOK
}

// ---- blockchain manipulation functions ----

// Header returns the users blockchain header which stores the height and version number.
func (blockchain *Blockchain) Header() (publicKey ed25519.PublicKey, height uint64, version uint64) {
	blockchain.Lock()
	defer blockchain.Unlock()

	return blockchain.publicKey, blockchain.height, blockchain.version
}

// Append appends a new block to the blockchain based on the provided raw records. Status is StatusX.
func (blockchain *Blockchain) Append(RecordsRaw []BlockRecordRaw) (newHeight, newVersion uint64, status int) {
	blockchain.Lock()
	oldHeight, oldVersion := blockchain.height, blockchain.version
	newHeight, newVersion, status = blockchain.append(RecordsRaw)
	blockchain.Unlock()

	if status == StatusOK && newHeight != oldHeight {
		blockchain.updated(oldHeight, oldVersion, newHeight, newVersion)
	}

	return newHeight, newVersion, status
}

// append appends a new block to the blockchain, see Append. The caller holds the lock.
func (blockchain *Blockchain) append(RecordsRaw []BlockRecordRaw) (newHeight, newVersion uint64, status int) {
	if len(RecordsRaw) == 0 {
		return blockchain.height, blockchain.version, StatusOK
	}

	block := &Block{OwnerPublicKey: blockchain.publicKey, RecordsRaw: RecordsRaw}

	// set the last block hash first
	if blockchain.height > 0 {
		previousBlockRaw, status, _ := blockchain.getBlockRaw(blockchain.height - 1)
		if status != StatusOK {
			return 0, 0, status
		}

		block.LastBlockHash = protocol.HashData(previousBlockRaw)
	}

	block.Number = blockchain.height
	block.BlockchainVersion = blockchain.version

	raw, err := encodeBlock(block, blockchain.privateKey)
	if err != nil {
		return 0, 0, StatusCorruptBlock
	}

	// store the block, which increases the blockchain height
	if err = blockchain.file.Append(raw, nil); err != nil {
		return 0, 0, StatusWriteFailed
	}

	blockchain.height++

	return blockchain.height, blockchain.version, StatusOK
}

// Read reads the block number from the blockchain. Status is StatusX.
func (blockchain *Blockchain) Read(number uint64) (decoded *BlockDecoded, status int, err error) {
	blockRaw, status, err := blockchain.GetBlockRaw(number)
	if status != StatusOK {
		return nil, status, err
	}

	block, err := decodeBlock(blockRaw, blockchain.publicKey)
	if err != nil {
		return nil, StatusCorruptBlock, err
	}

	decoded, err = decodeBlockRecords(block)
	if err != nil {
		return nil, StatusCorruptBlock, err
	}

	return decoded, StatusOK, nil
}

// DeleteBlockchain deletes the entire blockchain
func (blockchain *Blockchain) DeleteBlockchain() (status int, err error) {
	blockchain.Lock()
	oldHeight, oldVersion := blockchain.height, blockchain.version

	// replace the blockchain file by one without a block, reset height, increase version
	if err = blockchain.file.Reset(oldVersion + 1); err != nil {
		blockchain.Unlock()
		return StatusWriteFailed, err
	}

	blockchain.height, blockchain.version = 0, oldVersion+1
	blockchain.Unlock()

	blockchain.updated(oldHeight, oldVersion, 0, oldVersion+1)

	return StatusOK, nil
}

// GetBlockRaw returns the encoded block from the blockchain. Status is StatusX.
func (blockchain *Blockchain) GetBlockRaw(number uint64) (data []byte, status int, err error) {
	blockchain.Lock()
	defer blockchain.Unlock()

	return blockchain.getBlockRaw(number)
}

// GetBlockRawVersion returns the encoded block from the blockchain if the blockchain is of the given version. Status is StatusX.
func (blockchain *Blockchain) GetBlockRawVersion(version, number uint64) (data []byte, status int, err error) {
	blockchain.Lock()
	defer blockchain.Unlock()

	if version != blockchain.version {
		return nil, StatusBlockNotFound, errors.New("blockchain is of another version")
	}

	return blockchain.getBlockRaw(number)
}

// DecodeBlockRaw decodes the raw block and verifies its signature against the blockchain owner's public key. Status is StatusX.
func DecodeBlockRaw(blockRaw []byte, ownerPublicKey ed25519.PublicKey) (decoded *BlockDecoded, status int, err error) {
	block, err := decodeBlock(blockRaw, ownerPublicKey)
	if err != nil {
		return nil, StatusCorruptBlock, err
	}

	decoded, err = decodeBlockRecords(block)
	if err != nil {
		return nil, StatusCorruptBlock, err
	}

	return decoded, StatusOK, nil
}
