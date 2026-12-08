/*
File Name:  File.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

A blockchain file stores one blockchain: blocks of one blockchain version, and headers that list them.

[header 1 KB][blocks][header 1 KB][blocks] ...

The blocks are the content of the file, and they are stored as they are transferred. The headers are an index of them, see Header.go for the encoding.
A block is written before the header that lists it, and the first header is written last with the size of the file. Headers that differ from the file are rebuilt from the blocks,
each of which is signed by the owner of the blockchain and carries its number, its blockchain version and its size.
*/

package blockchainfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"
)

// Extension is the extension of the name of a blockchain file.
const Extension = ".blockchain"

// MaxBlockSize is the maximum size of a block in bytes, including its header and signature.
const MaxBlockSize = 32768

// blockHeaderSize is the size of the header of a block. It holds the signature (64 bytes), the hash of the block before it (32 bytes),
// the blockchain version (8 bytes at offset 96), the block number (8 bytes at offset 104), the size of the block (4 bytes at offset 112) and the count of records (2 bytes).
const blockHeaderSize = 118

// tempSuffix follows the name of the file in the name of the temporary file that a rewrite of the file is written to.
const tempSuffix = ".tmp"

// ErrNotFound is returned for a block that the file does not list.
var ErrNotFound = errors.New("block is not stored")

// ErrDamaged is returned for a block that the file lists and that is not found at its place as a block signed by the owner of the blockchain. Rebuild removes it from the file.
var ErrDamaged = errors.New("block is damaged")

// ErrPublicKey is returned for a file whose header names another public key. The file is left as it is.
var ErrPublicKey = errors.New("blockchain file is of another public key")

// BlockRange is a range of blocks.
type BlockRange struct {
	Number uint64 // Number of the first block
	Count  uint64 // Count of blocks
}

// File is an open blockchain file. One function of it is called at a time.
type File struct {
	SyncWrites bool // Whether each write is flushed to disk before the function returns.

	path      string
	file      storage
	publicKey ed25519.PublicKey
	version   uint64
	flags     uint16
	local     Local
	headers   []*header // The headers in the order of the file
	size      int64     // Size of the file
	rebuilt   bool      // Whether the file was rebuilt since Rebuilt was called
	failed    error     // Set when a write failed. The file is then read only until it is opened again.
}

// storage is the open file on disk.
type storage interface {
	io.ReaderAt
	io.WriterAt
	Stat() (fs.FileInfo, error)
	Sync() error
	Close() error
}

// header is a header of the file.
type header struct {
	offset int64  // File offset of the header
	next   int64  // File offset of the next header, 0 for none
	runs   []*run // Block ranges of the header
}

// run is a block range of a header: blocks that follow each other in number and in the file.
type run struct {
	number  uint64  // Number of the first block
	count   uint64  // Count of blocks
	offsets []int64 // File offsets of the first blocks, as far as they are known. The first is the offset of the block range. The offset after the last block may follow.
}

// FileName returns the name of the blockchain file of the public key.
func FileName(publicKey ed25519.PublicKey) string {
	return hex.EncodeToString(publicKey) + Extension
}

// FileNameKey returns the public key that the name of a blockchain file states.
func FileNameKey(name string) (publicKey ed25519.PublicKey, valid bool) {
	if len(name) != 2*ed25519.PublicKeySize+len(Extension) || name[2*ed25519.PublicKeySize:] != Extension {
		return nil, false
	}

	publicKey, err := hex.DecodeString(name[:2*ed25519.PublicKeySize])

	return publicKey, err == nil
}

// Open opens the blockchain file of the public key at the path. With create, a file that does not exist is created without a block, in the blockchain version 0.
// A file whose headers differ from it is rebuilt from its blocks, see Rebuild. If its first header is damaged, the blockchain version is the highest one of its blocks,
// and the flags and the local part are empty. A file of another public key or format is left as it is and returned as an error.
func Open(path string, publicKey ed25519.PublicKey, create bool) (file *File, err error) {
	return OpenChecked(path, publicKey, create, nil)
}

// OpenChecked opens the blockchain file as Open does. A file whose headers differ from it is rebuilt only if check accepts the blocks that it would be rebuilt from:
// check is called with each of them, in ascending order of the block numbers, before the file is changed. If it returns an error, the file is left as it is and the error is returned.
func OpenChecked(path string, publicKey ed25519.PublicKey, create bool, check func(raw []byte) error) (file *File, err error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key")
	}

	// A temporary file is left from a rewrite that did not end. The file is as it was before that rewrite.
	if err = os.Remove(path + tempSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}

	handle, err := os.OpenFile(path, flags, 0666)
	if err != nil {
		return nil, err
	}

	file = &File{path: path, file: handle, publicKey: bytes.Clone(publicKey)}

	if err = file.load(); errors.Is(err, errInvalid) {
		err = file.recover(check)
	}
	if err != nil {
		handle.Close()
		return nil, err
	}

	return file, nil
}

// load reads the headers of the file. A file without a byte gets its first header.
func (file *File) load() (err error) {
	info, err := file.file.Stat()
	if err != nil {
		return err
	}

	file.headers, file.version, file.flags, file.local = nil, 0, 0, Local{}

	if file.size = info.Size(); file.size == 0 {
		file.headers, file.size = []*header{{}}, HeaderSize

		return file.writeFirstHeader()
	}

	var all []*run

	for offset := int64(0); ; {
		raw := make([]byte, HeaderSize)
		if _, err = file.file.ReadAt(raw, offset); err == io.EOF || err == io.ErrUnexpectedEOF {
			return errInvalid
		} else if err != nil {
			return err
		}

		fields, err := decodeHeader(raw)
		if err != nil {
			return err
		}

		if offset == 0 {
			if !bytes.Equal(fields.publicKey, file.publicKey) {
				return ErrPublicKey
			} else if fields.size != file.size {
				return errInvalid
			}

			file.version, file.flags, file.local = fields.version, fields.flags, fields.local
		}

		current := &header{offset: offset, next: fields.next}
		for _, blocks := range fields.ranges {
			// The block range lies in the file and ends at or below the highest block number.
			if blocks.count == 0 || blocks.number+blocks.count-1 < blocks.number || blocks.offset < HeaderSize || blocks.offset >= file.size {
				return errInvalid
			}

			current.runs = append(current.runs, &run{number: blocks.number, count: blocks.count, offsets: []int64{blocks.offset}})
		}
		file.headers = append(file.headers, current)
		all = append(all, current.runs...)

		// The next header lies behind this one. One that lies behind the end of the file is not read in full.
		if fields.next == 0 {
			break
		} else if fields.next < offset+HeaderSize {
			return errInvalid
		}
		offset = fields.next
	}

	// Each block is listed once.
	sort.Slice(all, func(i, j int) bool { return all[i].number < all[j].number })
	for n := 1; n < len(all); n++ {
		if all[n-1].number+all[n-1].count-1 >= all[n].number {
			return errInvalid
		}
	}

	return nil
}

// Close closes the file.
func (file *File) Close() (err error) {
	return file.file.Close()
}

// Sync flushes the file to disk.
func (file *File) Sync() (err error) {
	return file.file.Sync()
}

// PublicKey returns the public key of the owner of the blockchain.
func (file *File) PublicKey() ed25519.PublicKey {
	return file.publicKey
}

// Version returns the blockchain version of the blocks of the file.
func (file *File) Version() uint64 {
	return file.version
}

// Size returns the size of the file in bytes.
func (file *File) Size() int64 {
	return file.size
}

// Permanent returns whether the blockchain is marked as kept without a reason and without an end.
func (file *File) Permanent() bool {
	return file.flags&flagPermanent != 0
}

// Local returns the local part of the file.
func (file *File) Local() Local {
	return file.local.clone()
}

// Rebuilt returns whether the file was rebuilt since the function was called the last time.
func (file *File) Rebuilt() (rebuilt bool) {
	rebuilt, file.rebuilt = file.rebuilt, false
	return rebuilt
}

// Failed returns the error of a write that failed. The file is then read only until it is opened again.
func (file *File) Failed() error {
	return file.failed
}

// Count returns the count of blocks that the file lists.
func (file *File) Count() (count uint64) {
	for _, current := range file.headers {
		for _, blocks := range current.runs {
			count += blocks.count
		}
	}

	return count
}

// Blocks returns the blocks that the file lists, as block ranges in ascending order. Two block ranges are apart by at least one block.
func (file *File) Blocks() (ranges []BlockRange) {
	for _, current := range file.headers {
		for _, blocks := range current.runs {
			ranges = append(ranges, BlockRange{Number: blocks.number, Count: blocks.count})
		}
	}

	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Number < ranges[j].Number })

	merged := ranges[:0]
	for _, blocks := range ranges {
		if last := len(merged) - 1; last >= 0 && merged[last].Number+merged[last].Count == blocks.Number {
			merged[last].Count += blocks.Count
		} else {
			merged = append(merged, blocks)
		}
	}

	return merged
}

// Stored returns whether the file lists the block with the number.
func (file *File) Stored(number uint64) bool {
	blocks, _ := file.find(number)
	return blocks != nil
}

// find returns the block range that lists the block, and the index of the block in it.
func (file *File) find(number uint64) (blocks *run, index uint64) {
	for _, current := range file.headers {
		for _, blocks := range current.runs {
			if number >= blocks.number && number-blocks.number < blocks.count {
				return blocks, number - blocks.number
			}
		}
	}

	return nil, 0
}

// blockSize reads the size of the block at the file offset from its header.
func (file *File) blockSize(offset int64) (size int64, err error) {
	var buffer [4]byte
	if _, err = file.file.ReadAt(buffer[:], offset+112); err == io.EOF || err == io.ErrUnexpectedEOF {
		return 0, ErrDamaged
	} else if err != nil {
		return 0, err
	}

	if size = int64(binary.LittleEndian.Uint32(buffer[:])); size < blockHeaderSize || size > MaxBlockSize {
		return 0, ErrDamaged
	}

	return size, nil
}

// runOffset returns the file offset of the block with the index in the block range. The index that is the count of blocks returns the offset after the last block.
// The offsets are found from block to block by the sizes of the blocks and are kept.
func (file *File) runOffset(blocks *run, index uint64) (offset int64, err error) {
	for uint64(len(blocks.offsets)) <= index {
		last := blocks.offsets[len(blocks.offsets)-1]

		size, err := file.blockSize(last)
		if err != nil {
			return 0, err
		}

		blocks.offsets = append(blocks.offsets, last+size)
	}

	return blocks.offsets[index], nil
}

// Read returns the block with the number. The block is checked: it is signed by the owner of the blockchain and states the number and the blockchain version of the file.
// It returns ErrNotFound for a block that the file does not list, and ErrDamaged for one that it lists and that does not pass the check.
func (file *File) Read(number uint64) (raw []byte, err error) {
	blocks, index := file.find(number)
	if blocks == nil {
		return nil, ErrNotFound
	}

	offset, err := file.runOffset(blocks, index)
	if err != nil {
		return nil, err
	}

	size, err := file.blockSize(offset)
	if err != nil {
		return nil, err
	}

	raw = make([]byte, size)
	if _, err = file.file.ReadAt(raw, offset); err == io.EOF || err == io.ErrUnexpectedEOF {
		return nil, ErrDamaged
	} else if err != nil {
		return nil, err
	}

	if blockVersion(raw) != file.version || blockNumber(raw) != number || !ed25519.Verify(file.publicKey, raw[64:], raw[:64]) {
		return nil, ErrDamaged
	}

	if uint64(len(blocks.offsets)) == index+1 {
		blocks.offsets = append(blocks.offsets, offset+size)
	}

	return raw, nil
}

// blockVersion returns the blockchain version that a block states. The block has at least the size of its header.
func blockVersion(raw []byte) uint64 {
	return binary.LittleEndian.Uint64(raw[96:104])
}

// blockNumber returns the number that a block states. The block has at least the size of its header.
func blockNumber(raw []byte) uint64 {
	return binary.LittleEndian.Uint64(raw[104:112])
}

// checkBlock checks a block for the file: its size, the size it states, and its signature by the owner of the blockchain.
func checkBlock(raw []byte, publicKey ed25519.PublicKey) (err error) {
	if len(raw) < blockHeaderSize {
		return errors.New("block is smaller than its header")
	} else if len(raw) > MaxBlockSize {
		return errors.New("block exceeds the maximum size")
	} else if binary.LittleEndian.Uint32(raw[112:116]) != uint32(len(raw)) {
		return errors.New("block states another size")
	} else if !ed25519.Verify(publicKey, raw[64:], raw[:64]) {
		return errors.New("block is not signed by the owner of the blockchain")
	}

	return nil
}

// checkLocal checks a local part for the file.
func checkLocal(local *Local) (err error) {
	if local != nil && len(local.Reasons) > MaxReasons {
		return errors.New("count of reasons exceeds the maximum")
	}

	return nil
}

// Append appends a block to the file. The block is signed by the owner of the blockchain, is of the blockchain version of the file, and has a number that the file does not list.
// A local part that is given replaces the one of the file with the same write.
// The block is written first, then the header that lists it, then the first header with the size of the file.
func (file *File) Append(raw []byte, local *Local) (err error) {
	if file.failed != nil {
		return file.failed
	} else if err = checkBlock(raw, file.publicKey); err != nil {
		return err
	} else if err = checkLocal(local); err != nil {
		return err
	} else if blockVersion(raw) != file.version {
		return errors.New("block is of another blockchain version")
	}

	number := blockNumber(raw)
	if blocks, _ := file.find(number); blocks != nil {
		return errors.New("block is already stored")
	}

	// The block continues the last block range of the file if it follows its last block in number and that block range ends at the end of the file.
	last := file.headers[len(file.headers)-1]
	var continued *run
	if len(last.runs) > 0 {
		if blocks := last.runs[len(last.runs)-1]; blocks.number+blocks.count == number {
			if end, err := file.runOffset(blocks, blocks.count); err == nil && end == file.size {
				continued = blocks
			}
		}
	}

	offset := file.size
	end := offset + int64(len(raw))
	changed := last // The header that lists the block, or the one that points to a new header that lists it

	switch {
	case continued != nil:
		if err = file.write(raw, offset); err != nil {
			return err
		}

		continued.count++
		continued.offsets = append(continued.offsets, end)

	case len(last.runs) < maxRanges:
		if err = file.write(raw, offset); err != nil {
			return err
		}

		last.runs = append(last.runs, &run{number: number, count: 1, offsets: []int64{offset, end}})

	default:
		// The header is full: A new header that lists the block is written in front of it.
		added := &header{offset: offset, runs: []*run{{number: number, count: 1, offsets: []int64{offset + HeaderSize, end + HeaderSize}}}}
		end += HeaderSize

		if err = file.write(append(file.encode(added), raw...), offset); err != nil {
			return err
		}

		last.next = added.offset
		file.headers = append(file.headers, added)
	}

	file.size = end
	if local != nil {
		file.local = local.clone()
	}

	if changed.offset != 0 {
		if err = file.write(file.encode(changed), changed.offset); err != nil {
			return err
		}
	}

	return file.writeFirstHeader()
}

// encode encodes a header of the file.
func (file *File) encode(current *header) (raw []byte) {
	fields := &headerFields{next: current.next}
	for _, blocks := range current.runs {
		fields.ranges = append(fields.ranges, blockRange{number: blocks.number, count: blocks.count, offset: blocks.offsets[0]})
	}

	if current.offset == 0 {
		fields.flags, fields.publicKey, fields.version, fields.size, fields.local = file.flags, file.publicKey, file.version, file.size, file.local
	}

	return encodeHeader(fields)
}

// write writes the data at the file offset. A write that fails leaves the file read only until it is opened again.
func (file *File) write(data []byte, offset int64) (err error) {
	if _, err = file.file.WriteAt(data, offset); err == nil && file.SyncWrites {
		err = file.file.Sync()
	}

	if err != nil {
		file.failed = err
	}

	return err
}

// writeFirstHeader writes the first header of the file.
func (file *File) writeFirstHeader() (err error) {
	return file.write(file.encode(file.headers[0]), 0)
}

// SetLocal replaces the local part of the file.
func (file *File) SetLocal(local Local) (err error) {
	if file.failed != nil {
		return file.failed
	} else if err = checkLocal(&local); err != nil {
		return err
	}

	file.local = local.clone()

	return file.writeFirstHeader()
}

// SetPermanent marks the blockchain as kept without a reason and without an end, or removes the mark.
func (file *File) SetPermanent(permanent bool) (err error) {
	if file.failed != nil {
		return file.failed
	}

	if file.flags &^= flagPermanent; permanent {
		file.flags |= flagPermanent
	}

	return file.writeFirstHeader()
}
