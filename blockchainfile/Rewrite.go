/*
File Name:  Rewrite.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

A blockchain file is written as a whole to a temporary file beside it, which then replaces it in one step. The blocks are written in ascending order.
This is how a file is rebuilt from its blocks, how its blocks are replaced by those of a new blockchain version, and how it is exported.
*/

package blockchainfile

import (
	"bufio"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sort"
)

// scanWindow is the count of bytes of a file that are read at a time when the file is searched for blocks.
const scanWindow = 1024 * 1024

// source is a block that is written to a file.
type source struct {
	number uint64
	size   int64
	read   func() (raw []byte, err error)
}

// writeFile writes a blockchain file with the blocks, which are in ascending order, and flushes it to disk. A file at the path is replaced.
func writeFile(path string, fields headerFields, blocks []source) (err error) {
	// The block ranges, and the headers that list them. Each header is followed by the blocks of its block ranges.
	type group struct {
		fields headerFields
		blocks []source
	}

	groups := []*group{{fields: fields}}
	offset := int64(HeaderSize)

	for n, block := range blocks {
		current := groups[len(groups)-1]

		if n > 0 && blocks[n-1].number+1 == block.number {
			current.fields.ranges[len(current.fields.ranges)-1].count++
		} else {
			if len(current.fields.ranges) == maxRanges {
				current.fields.next = offset
				current = &group{}
				groups = append(groups, current)
				offset += HeaderSize
			}

			current.fields.ranges = append(current.fields.ranges, blockRange{number: block.number, count: 1, offset: offset})
		}

		current.blocks = append(current.blocks, block)
		offset += block.size
	}

	groups[0].fields.size = offset

	file, err := os.Create(path)
	if err != nil {
		return err
	}

	writer := bufio.NewWriterSize(file, 256*1024)

	for _, current := range groups {
		if _, err = writer.Write(encodeHeader(&current.fields)); err != nil {
			break
		}

		for _, block := range current.blocks {
			var raw []byte
			if raw, err = block.read(); err != nil {
				break
			} else if _, err = writer.Write(raw); err != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}

	if err == nil {
		err = writer.Flush()
	}
	if err == nil {
		err = file.Sync()
	}
	if errClose := file.Close(); err == nil {
		err = errClose
	}

	if err != nil {
		os.Remove(path)
	}

	return err
}

// rewrite replaces the file by one with the blockchain version, the local part and the blocks, which are in ascending order. The flags stay.
// The new file is written beside the file and then replaces it in one step. If that fails, the file is as it was.
func (file *File) rewrite(version uint64, local Local, blocks []source) (err error) {
	fields := headerFields{flags: file.flags, publicKey: file.publicKey, version: version, local: local}

	if err = writeFile(file.path+tempSuffix, fields, blocks); err != nil {
		return err
	}

	// The file is closed while it is replaced.
	file.file.Close()

	errReplace := os.Rename(file.path+tempSuffix, file.path)
	if errReplace != nil {
		os.Remove(file.path + tempSuffix)
	}

	opened, err := os.OpenFile(file.path, os.O_RDWR, 0666)
	if err == nil {
		file.file = opened
		err = file.load()
	}

	if file.failed = err; errReplace != nil {
		return errReplace
	}

	return err
}

// window reads a file in parts of scanWindow bytes.
type window struct {
	file  io.ReaderAt
	size  int64 // Size of the file
	start int64 // File offset of the data
	data  []byte
}

// bytes returns the count of bytes of the file at the offset. They lie within the file. The bytes are valid until the next call.
func (w *window) bytes(offset int64, count int) (data []byte, err error) {
	if offset < w.start || offset+int64(count) > w.start+int64(len(w.data)) {
		length := min(max(int64(count), scanWindow), w.size-offset)

		w.data, w.start = make([]byte, length), offset
		if _, err = w.file.ReadAt(w.data, offset); err != nil {
			w.data = nil
			return nil, err
		}
	}

	return w.data[offset-w.start:][:count], nil
}

// scanned is a block that was found in a file.
type scanned struct {
	number  uint64
	version uint64
	offset  int64
	size    int64
}

// scan searches the file for blocks that are signed by the owner of the blockchain. They are returned in the order of the file.
// After a block the search goes on behind it, after any other byte at the next byte.
func (file *File) scan(size int64) (blocks []scanned, err error) {
	data := &window{file: file.file, size: size}

	for offset := int64(0); offset <= size-blockHeaderSize; {
		head, err := data.bytes(offset, blockHeaderSize)
		if err != nil {
			return nil, err
		}

		if blockSize := int64(binary.LittleEndian.Uint32(head[112:116])); blockSize >= blockHeaderSize && blockSize <= MaxBlockSize && blockSize <= size-offset {
			version, number := blockVersion(head), blockNumber(head)

			raw, err := data.bytes(offset, int(blockSize))
			if err != nil {
				return nil, err
			} else if ed25519.Verify(file.publicKey, raw[64:], raw[:64]) {
				blocks = append(blocks, scanned{number: number, version: version, offset: offset, size: blockSize})
				offset += blockSize
				continue
			}
		}

		offset++
	}

	return blocks, nil
}

// recover rebuilds a file whose headers differ from it. The blockchain version, the flags and the local part are those of the first header.
// If the first header is damaged, the blockchain version is the highest one of the blocks, and the flags and the local part are empty.
// A check that is given is called with the blocks before the file is changed, see OpenChecked.
func (file *File) recover(check func(raw []byte) error) (err error) {
	raw := make([]byte, HeaderSize)
	if _, err = file.file.ReadAt(raw, 0); err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}

	fields, err := decodeHeader(raw)
	if err != nil {
		return file.rebuild(false, check)
	}

	file.version, file.flags, file.local = fields.version, fields.flags, fields.local

	return file.rebuild(true, check)
}

// Rebuild rebuilds the file from its blocks. The file is searched for blocks that are signed by the owner of the blockchain, and they are written to a new file that replaces it.
// Blocks of another blockchain version than the one of the file are left out, and a block number is taken once. The flags and the local part stay.
func (file *File) Rebuild() (err error) {
	return file.rebuild(true, nil)
}

// rebuild rebuilds the file from its blocks, see Rebuild. Without isVersion, the blockchain version becomes the highest one of the blocks.
// A check that is given is called with each block that the file is rebuilt from, in ascending order of the block numbers. If it returns an error, the file is left as it is.
func (file *File) rebuild(isVersion bool, check func(raw []byte) error) (err error) {
	info, err := file.file.Stat()
	if err != nil {
		return err
	}

	found, err := file.scan(info.Size())
	if err != nil {
		return err
	}

	version := file.version
	if !isVersion {
		for _, block := range found {
			version = max(version, block.version)
		}
	}

	// The blocks of the version in ascending order, each number once.
	sort.SliceStable(found, func(i, j int) bool { return found[i].number < found[j].number })

	var blocks []source
	for _, block := range found {
		if block.version != version || len(blocks) > 0 && blocks[len(blocks)-1].number == block.number {
			continue
		}

		blocks = append(blocks, source{number: block.number, size: block.size, read: func() (raw []byte, err error) {
			raw = make([]byte, block.size)
			_, err = file.file.ReadAt(raw, block.offset)
			return raw, err
		}})
	}

	if check != nil {
		for _, block := range blocks {
			raw, err := block.read()
			if err != nil {
				return err
			} else if err = check(raw); err != nil {
				return err
			}
		}
	}

	if err = file.rewrite(version, file.local, blocks); err != nil {
		return err
	}

	file.rebuilt = true

	return nil
}

// Reset replaces the file by one of the blockchain version without a block. The flags and the reasons stay.
func (file *File) Reset(version uint64) (err error) {
	return file.Replace(version, nil)
}

// Replace replaces the blocks of the file by the blocks of the blockchain version. Each block is signed by the owner of the blockchain and is of that version, and each number is given once.
// The flags and the reasons stay. The new file is written beside the file and replaces it in one step: the file holds the blocks from before or the blocks given.
func (file *File) Replace(version uint64, blocksRaw [][]byte) (err error) {
	if file.failed != nil {
		return file.failed
	}

	blocks := make([]source, 0, len(blocksRaw))
	for _, raw := range blocksRaw {
		if err = checkBlock(raw, file.publicKey); err != nil {
			return err
		} else if blockVersion(raw) != version {
			return errors.New("block is of another blockchain version")
		}

		blocks = append(blocks, source{number: blockNumber(raw), size: int64(len(raw)), read: func() ([]byte, error) { return raw, nil }})
	}

	sort.Slice(blocks, func(i, j int) bool { return blocks[i].number < blocks[j].number })
	for n := 1; n < len(blocks); n++ {
		if blocks[n-1].number == blocks[n].number {
			return errors.New("block number is given twice")
		}
	}

	return file.rewrite(version, Local{Reasons: file.local.Reasons}, blocks)
}

// Export writes a copy of the file to the path, with an empty local part. A file at the path is replaced. A block that is damaged ends it with ErrDamaged.
func (file *File) Export(path string) (err error) {
	var blocks []source

	for _, blockRange := range file.Blocks() {
		for n := uint64(0); n < blockRange.Count; n++ {
			number := blockRange.Number + n

			// The size of each block is needed before the first header is written. The block is read and checked when it is written.
			listed, index := file.find(number)
			offset, err := file.runOffset(listed, index)
			if err != nil {
				return err
			}

			size, err := file.blockSize(offset)
			if err != nil {
				return err
			}

			blocks = append(blocks, source{number: number, size: size, read: func() ([]byte, error) { return file.Read(number) }})
		}
	}

	return writeFile(path, headerFields{flags: file.flags, publicKey: file.publicKey, version: file.version}, blocks)
}
