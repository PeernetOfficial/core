/*
File Name:  Multi_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io/fs"
	"maps"
	"math"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/blockchainfile"
	"github.com/PeernetOfficial/core/protocol"
)

// testChain returns a new blockchain with the count of blocks. Each block has a record of the given size with random data.
func testChain(t *testing.T, privateKey ed25519.PrivateKey, height, recordSize int) (chain *Blockchain) {
	chain, err := Init(privateKey, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Close() })

	testChainAppend(t, chain, height, recordSize)

	return chain
}

// testChainAppend appends the count of blocks to the blockchain.
func testChainAppend(t *testing.T, chain *Blockchain, count, recordSize int) {
	for n := 0; n < count; n++ {
		data := make([]byte, recordSize)
		rand.Read(data)

		if _, _, status := chain.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: data}}); status != StatusOK {
			t.Fatalf("appending block: status %d", status)
		}
	}
}

// testChainBlock returns the block of the blockchain.
func testChainBlock(t *testing.T, chain *Blockchain, number uint64) (raw []byte) {
	raw, status, err := chain.GetBlockRaw(number)
	if err != nil || status != StatusOK {
		t.Fatalf("reading block %d: status %d (%v)", number, status, err)
	}

	return raw
}

// testMultiStore returns a multi store in a new directory. Its blockchain files are closed when the test ends.
func testMultiStore(t *testing.T) (multi *MultiStore) {
	multi, err := InitMultiStore(t.TempDir())
	if err != nil {
		t.Fatalf("new multi store: %v", err)
	}
	t.Cleanup(multi.Close)

	return multi
}

// testMultiReopen closes the blockchain files of the multi store and returns a new multi store in its directory.
func testMultiReopen(t *testing.T, multi *MultiStore) (reopened *MultiStore) {
	t.Helper()
	multi.Close()

	reopened, err := InitMultiStore(multi.directory)
	if err != nil {
		t.Fatalf("opening the multi store again: %v", err)
	}
	t.Cleanup(reopened.Close)

	return reopened
}

// testMultiFileSize returns the size of the blockchain file of the blockchain in the directory of the multi store. It is 0 if there is none.
func testMultiFileSize(t *testing.T, multi *MultiStore, publicKey ed25519.PublicKey) (size uint64) {
	t.Helper()

	info, err := os.Stat(filepath.Join(multi.directory, blockchainfile.FileName(publicKey)))
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	} else if err != nil {
		t.Fatal(err)
	}

	return uint64(info.Size())
}

// testBlockAlter returns a copy of the block with the byte at the offset changed, signed by the owner.
// Offset 64 is the first byte of the hash of the block before it. The last byte of the block is data of its last record.
func testBlockAlter(raw []byte, offset int, privateKey ed25519.PrivateKey) (altered []byte) {
	altered = bytes.Clone(raw)
	altered[offset] ^= 0xff
	copy(altered[0:64], ed25519.Sign(privateKey, altered[64:]))

	return altered
}

// testBlockAboveMaximum returns a block of one byte more than the maximum size, as block 0 of a blockchain, signed by the owner.
// It is a block of the maximum size with one byte more in its record.
func testBlockAboveMaximum(t *testing.T, privateKey ed25519.PrivateKey) (raw []byte) {
	record := BlockRecordRaw{Type: RecordTypeProfile, Data: make([]byte, MaxBlockSize-blockHeaderSize-blockRecordHeaderSize)}

	raw, err := encodeBlock(&Block{OwnerPublicKey: privateKey.Public().(ed25519.PublicKey), RecordsRaw: []BlockRecordRaw{record}}, privateKey)
	if err != nil || len(raw) != MaxBlockSize {
		t.Fatalf("block of the maximum size: %d bytes (%v)", len(raw), err)
	}

	raw = append(raw, 0)
	binary.LittleEndian.PutUint32(raw[112:116], uint32(len(raw)))
	binary.LittleEndian.PutUint32(raw[blockHeaderSize+9:blockHeaderSize+13], uint32(len(record.Data)+1))
	copy(raw[0:64], ed25519.Sign(privateKey, raw[64:]))

	if _, err := decodeBlock(raw, privateKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("block above the maximum size: %v", err)
	}

	return raw
}

// testStoredRanges returns the blocks stored as block ranges in ascending order.
func testStoredRanges(stored []bool) (ranges []protocol.BlockRange) {
	for n, isStored := range stored {
		if !isStored {
			continue
		} else if n > 0 && stored[n-1] {
			ranges[len(ranges)-1].Limit++
		} else {
			ranges = append(ranges, protocol.BlockRange{Offset: uint64(n), Limit: 1})
		}
	}

	return ranges
}

// TestIngestBlock checks that the multi store takes the blocks of a blockchain in any order, each block once.
// The header states the blocks stored as block ranges, their count, the height, which is the count of blocks stored from block 0 on without a gap, and the size of the blockchain file.
func TestIngestBlock(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)

	height := 3 + mathrand.Intn(10)
	order := mathrand.Perm(height)
	t.Logf("blockchain of %d blocks, ingested in the order %v", height, order)

	chain := testChain(t, privateKey, height, 20)

	// A blockchain of another owner. A blockchain with a new version.
	chainOther := testChain(t, otherPrivateKey, height, 20)
	chainVersion := testChain(t, privateKey, height, 20)
	chainVersion.DeleteBlockchain()
	testChainAppend(t, chainVersion, height, 20)

	multi := testMultiStore(t)
	header := NewBlockchainHeader(publicKey, 0)
	stored := make([]bool, height)

	// expect checks the header in memory and the one stored against the blocks ingested.
	expect := func(name string) {
		t.Helper()

		ranges := testStoredRanges(stored)
		count, heightStored := uint64(0), uint64(0)
		for _, isStored := range stored {
			if isStored {
				count++
			}
		}
		for heightStored < uint64(height) && stored[heightStored] {
			heightStored++
		}

		// The blockchain has a file from its first block on. The size of the store is the size of that file.
		size := testMultiFileSize(t, multi, publicKey)
		if (size > 0) != (count > 0) || multi.Size() != size {
			t.Fatalf("%s: blockchain file of %d bytes with %d blocks stored, size of the store %d", name, size, count, multi.Size())
		}

		check := func(where string, checked *MultiBlockchainHeader) {
			t.Helper()

			if !slices.Equal(checked.Blocks, ranges) || checked.Count != count || checked.Height != heightStored || checked.Size != size || checked.Version != 0 {
				t.Fatalf("%s: header %s with the blocks %v, count %d, height %d, size %d, expected %v, %d, %d, %d", name, where, checked.Blocks, checked.Count, checked.Height, checked.Size, ranges, count, heightStored, size)
			}

			for n := 0; n <= height; n++ {
				if isStored := n < height && stored[n]; checked.IsStored(uint64(n)) != isStored {
					t.Fatalf("%s: header %s: block %d stored %t, expected %t", name, where, n, !isStored, isStored)
				}
			}

			// The first range of blocks below a height that are not stored.
			for below := uint64(0); below <= uint64(height)+1; below++ {
				end := heightStored
				for end < below && (end >= uint64(height) || !stored[end]) {
					end++
				}

				var expected protocol.BlockRange
				if end > heightStored {
					expected = protocol.BlockRange{Offset: heightStored, Limit: end - heightStored}
				}
				if missing := checked.Missing(below); missing != expected {
					t.Fatalf("%s: header %s: blocks %v missing below the height %d, expected %v", name, where, missing, below, expected)
				}
			}
		}

		check("in memory", header)

		read, found, err := multi.ReadBlockchainHeader(publicKey)
		if count == 0 && !found && err == nil {
			return
		} else if err != nil || !found {
			t.Fatalf("%s: stored header found %t (%v)", name, found, err)
		}
		check("stored", read)
	}

	// reject checks that the block is not ingested.
	reject := func(name string, raw []byte) {
		t.Helper()

		if _, err := multi.IngestBlock(header, raw); err == nil {
			t.Fatalf("%s: block ingested", name)
		}
		expect(name)
	}

	reject("block above the maximum size", testBlockAboveMaximum(t, privateKey))

	// A block with the highest number of 64 bits: the height of a blockchain with it would exceed 64 bits.
	highest, err := encodeBlock(&Block{OwnerPublicKey: publicKey, LastBlockHash: make([]byte, protocol.HashSize), Number: math.MaxUint64, RecordsRaw: []BlockRecordRaw{{Type: RecordTypeProfile, Data: make([]byte, 20)}}}, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	reject("block with the highest number of 64 bits", highest)

	for _, n := range order {
		number := uint64(n)
		raw := testChainBlock(t, chain, number)

		reject("block of another owner", testChainBlock(t, chainOther, number))
		reject("block of another version", testChainBlock(t, chainVersion, number))

		// A block of the owner with another hash of the block before it, if that block is stored. One with other records, if the block after it is stored.
		if n > 0 && stored[n-1] {
			reject("block with another hash of the block before it", testBlockAlter(raw, 64, privateKey))
		}
		if n+1 < height && stored[n+1] {
			reject("block with other records than the block after it has the hash of", testBlockAlter(raw, len(raw)-1, privateKey))
		}

		decoded, err := multi.IngestBlock(header, raw)
		if err != nil || decoded == nil || decoded.Number != number {
			t.Fatalf("block %d: not ingested (%v)", n, err)
		}
		stored[n] = true
		expect("block ingested")

		reject("block ingested a second time", raw)
		reject("block with the number of a block stored and other records", testBlockAlter(raw, len(raw)-1, privateKey))
	}

	for n := uint64(0); n < uint64(height); n++ {
		if raw, found := multi.ReadBlock(publicKey, 0, n); !found || !bytes.Equal(raw, testChainBlock(t, chain, n)) {
			t.Errorf("block %d: stored block found %t, or it differs from the block ingested", n, found)
		}
	}

	// Deleting the blocks leaves the blockchain file without a block.
	if err := multi.DeleteBlocks(publicKey); err != nil {
		t.Fatal(err)
	}

	if _, found, _ := multi.ReadBlockchainHeader(publicKey); found {
		t.Errorf("header found after the blocks were deleted")
	}
	for n := uint64(0); n < uint64(height); n++ {
		if _, found := multi.ReadBlock(publicKey, 0, n); found {
			t.Errorf("block %d found after the blocks were deleted", n)
		}
	}

	if size := testMultiFileSize(t, multi, publicKey); size != blockchainfile.HeaderSize || multi.Size() != size || len(multi.PublicKeys()) != 1 {
		t.Errorf("blocks deleted: blockchain file of %d bytes, size of the store %d, %d blockchains", size, multi.Size(), len(multi.PublicKeys()))
	}

	// Deleting the blockchain removes the file.
	if err := multi.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	} else if size := testMultiFileSize(t, multi, publicKey); size != 0 || multi.Size() != 0 || len(multi.PublicKeys()) != 0 {
		t.Errorf("blockchain deleted: blockchain file of %d bytes, size of the store %d, %d blockchains", size, multi.Size(), len(multi.PublicKeys()))
	}
}

// TestIngestBlockNeighbours checks a block against the blocks next to it that are stored: the first block contains 0 as hash, a block contains the hash of the block before it,
// and the block after it contains its hash. A block that is refused leaves the blocks stored as they are. Blocks that are stored with gaps are deleted with the blockchain.
func TestIngestBlockNeighbours(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey, 9, 20)

	multi := testMultiStore(t)
	header := NewBlockchainHeader(publicKey, 0)

	var blocks [9][]byte
	for n := range blocks {
		blocks[n] = testChainBlock(t, chain, uint64(n))
	}

	// expect checks the blocks stored, their count and the height, in the header in memory and in the one stored.
	expect := func(name string, height uint64, ranges ...protocol.BlockRange) {
		t.Helper()

		count := uint64(0)
		for _, blocks := range ranges {
			count += blocks.Limit
		}

		if !slices.Equal(header.Blocks, ranges) || header.Count != count || header.Height != height {
			t.Fatalf("%s: blocks %v, count %d, height %d, expected %v, %d, %d", name, header.Blocks, header.Count, header.Height, ranges, count, height)
		}

		if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || found != (count > 0) || found && (!slices.Equal(stored.Blocks, ranges) || stored.Count != count || stored.Height != height) {
			t.Fatalf("%s: stored header found %t (%v), or it differs from the header in memory", name, found, err)
		}
	}

	ingest := func(name string, raw []byte) {
		t.Helper()

		if _, err := multi.IngestBlock(header, raw); err != nil {
			t.Fatalf("%s: not ingested: %v", name, err)
		}
	}

	reject := func(name string, raw []byte) {
		t.Helper()

		if _, err := multi.IngestBlock(header, raw); err == nil {
			t.Fatalf("%s: block ingested", name)
		}
	}

	// No block is stored.
	reject("first block with another hash than 0", testBlockAlter(blocks[0], 64, privateKey))
	expect("no block stored", 0)

	// Block 2 is stored: block 3 contains its hash, and it contains the hash of block 1.
	ingest("block 2", blocks[2])
	expect("block 2", 0, protocol.BlockRange{Offset: 2, Limit: 1})

	reject("block 3 with another hash of the block before it", testBlockAlter(blocks[3], 64, privateKey))
	reject("block 1 with other records", testBlockAlter(blocks[1], len(blocks[1])-1, privateKey))
	expect("blocks next to block 2 refused", 0, protocol.BlockRange{Offset: 2, Limit: 1})

	// A block that follows a block range, one that precedes it, and one that joins two block ranges.
	ingest("block 3", blocks[3])
	expect("block 3", 0, protocol.BlockRange{Offset: 2, Limit: 2})

	ingest("block 1", blocks[1])
	expect("block 1", 0, protocol.BlockRange{Offset: 1, Limit: 3})

	ingest("block 5", blocks[5])
	expect("block 5", 0, protocol.BlockRange{Offset: 1, Limit: 3}, protocol.BlockRange{Offset: 5, Limit: 1})

	ingest("block 4", blocks[4])
	expect("block 4", 0, protocol.BlockRange{Offset: 1, Limit: 5})

	// A block 8 with another hash of the block before it is taken while block 7 is not stored. Block 7 is refused after it, and block 8 stays as it is stored.
	altered := testBlockAlter(blocks[8], 64, privateKey)
	ingest("block 8 with another hash of the block before it, which is not stored", altered)
	reject("block 7, which the block 8 stored does not have the hash of", blocks[7])
	expect("block 7 refused", 0, protocol.BlockRange{Offset: 1, Limit: 5}, protocol.BlockRange{Offset: 8, Limit: 1})

	if raw, found := multi.ReadBlock(publicKey, 0, 8); !found || !bytes.Equal(raw, altered) {
		t.Fatalf("block 8 found %t, or it differs from the block ingested", found)
	} else if _, found := multi.ReadBlock(publicKey, 0, 7); found {
		t.Fatalf("block 7 found")
	}

	ingest("block 0", blocks[0])
	expect("block 0", 6, protocol.BlockRange{Offset: 0, Limit: 6}, protocol.BlockRange{Offset: 8, Limit: 1})

	if missing := header.Missing(9); missing != (protocol.BlockRange{Offset: 6, Limit: 2}) {
		t.Fatalf("blocks %v missing below the height 9, expected the blocks 6 and 7", missing)
	}

	// The blocks are stored with a gap. Deleting the blockchain removes the blockchain file.
	if size := testMultiFileSize(t, multi, publicKey); size == 0 || multi.Size() != size || header.Size != size {
		t.Fatalf("blockchain file of %d bytes, the header states %d, the store %d", size, header.Size, multi.Size())
	}

	if err := multi.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	} else if size := testMultiFileSize(t, multi, publicKey); size != 0 || multi.Size() != 0 {
		t.Fatalf("blockchain deleted: blockchain file of %d bytes, size of the store %d", size, multi.Size())
	}
}

// TestInitMultiStore checks that the blockchain files of the directory of a store and of its sub directories are its blockchains, with their blocks, reasons and sizes,
// that other files are left out, and that the file of a new blockchain is created in the directory. Of two files of a blockchain the one in the directory is taken.
func TestInitMultiStore(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "directory that does not exist", "store")

	// ingest stores the first blocks of a new blockchain with a reason in the store and returns its public key.
	ingest := func(multi *MultiStore, height int) (publicKey ed25519.PublicKey, chain *Blockchain) {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		chain = testChain(t, privateKey, 3, 20+mathrand.Intn(200))

		header := NewBlockchainHeader(publicKey, 0)
		for n := 0; n < height; n++ {
			if _, err := multi.IngestBlock(header, testChainBlock(t, chain, uint64(n))); err != nil {
				t.Fatal(err)
			}
		}

		if err := multi.WriteReasons(publicKey, map[uint8]MultiReason{7: {Since: time.Unix(1000, 0), Until: time.Unix(2000, 0), Copy: true}}); err != nil {
			t.Fatal(err)
		}

		return publicKey, chain
	}

	// Three blockchains. The file of the second one is moved into a sub directory, a copy of the file of the third one lies in a sub directory.
	multi, err := InitMultiStore(directory)
	if err != nil {
		t.Fatal(err)
	} else if len(multi.PublicKeys()) != 0 || multi.Size() != 0 {
		t.Fatalf("new store with %d blockchains and the size %d", len(multi.PublicKeys()), multi.Size())
	}

	var publicKeys [3]ed25519.PublicKey
	var chains [3]*Blockchain
	var paths [3]string
	for n := range publicKeys {
		publicKeys[n], chains[n] = ingest(multi, 2)
		paths[n] = filepath.Join(directory, blockchainfile.FileName(publicKeys[n]))
	}
	multi.Close()

	sub := filepath.Join(directory, "sub directory", "second level")
	if err := os.MkdirAll(sub, os.ModePerm); err != nil {
		t.Fatal(err)
	} else if err = os.Rename(paths[1], filepath.Join(sub, filepath.Base(paths[1]))); err != nil {
		t.Fatal(err)
	}
	paths[1] = filepath.Join(sub, filepath.Base(paths[1]))

	// The copy of the third file has no block. Files that are not blockchain files by their name.
	publicKeyOther, _, _ := ed25519.GenerateKey(rand.Reader)
	copyPath := filepath.Join(sub, filepath.Base(paths[2]))
	if file, err := blockchainfile.Open(copyPath, publicKeys[2], true); err != nil {
		t.Fatal(err)
	} else if err = file.Close(); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"file.txt", blockchainfile.FileName(publicKeyOther) + ".tmp", blockchainfile.FileName(publicKeyOther)[1:], "zz" + blockchainfile.FileName(publicKeyOther)[2:]} {
		if err := os.WriteFile(filepath.Join(directory, name), make([]byte, 5000), 0666); err != nil {
			t.Fatal(err)
		}
	}

	var size uint64
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		size += uint64(info.Size())
	}

	if multi, err = InitMultiStore(directory); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { multi.Close() })

	if stored := multi.PublicKeys(); len(stored) != 3 || multi.Size() != size || len(multi.open) != 0 {
		t.Fatalf("store with %d blockchains, the size %d and %d open files, expected 3, %d and none", len(stored), multi.Size(), len(multi.open), size)
	}

	for n, publicKey := range publicKeys {
		header, found, err := multi.ReadBlockchainHeader(publicKey)
		if err != nil || !found || header.Height != 2 || header.Count != 2 {
			t.Fatalf("blockchain %d: header found %t (%v)", n, found, err)
		}

		for number := uint64(0); number < 2; number++ {
			if raw, found := multi.ReadBlock(publicKey, 0, number); !found || !bytes.Equal(raw, testChainBlock(t, chains[n], number)) {
				t.Fatalf("blockchain %d: block %d found %t, or it differs from the block", n, number, found)
			}
		}

		if reasons, permanent, err := multi.ReadReasons(publicKey); err != nil || permanent || len(reasons) != 1 || !reasons[7].Copy || !reasons[7].Until.Equal(time.Unix(2000, 0)) {
			t.Fatalf("blockchain %d: reasons %v, permanent %t (%v)", n, reasons, permanent, err)
		}

		// A further block is appended to the file where it lies.
		if _, err := multi.IngestBlock(header, testChainBlock(t, chains[n], 2)); err != nil {
			t.Fatalf("blockchain %d: %v", n, err)
		}
		size += uint64(len(testChainBlock(t, chains[n], 2)))

		if info, err := os.Stat(paths[n]); err != nil || uint64(info.Size()) != header.Size {
			t.Fatalf("blockchain %d: file of the size %d (%v), the header states %d", n, info.Size(), err, header.Size)
		}
	}

	// A new blockchain gets its file in the directory.
	publicKeyNew, _ := ingest(multi, 1)
	info, err := os.Stat(filepath.Join(directory, blockchainfile.FileName(publicKeyNew)))
	if err != nil {
		t.Fatalf("file of the new blockchain: %v", err)
	}
	size += uint64(info.Size())

	if stored := multi.PublicKeys(); len(stored) != 4 || multi.Size() != size {
		t.Fatalf("store with %d blockchains and the size %d, expected 4 and %d", len(stored), multi.Size(), size)
	}

	// The copy of the third file was not used. A file that is gone from the directory is no longer a blockchain of the store.
	if info, err := os.Stat(copyPath); err != nil || info.Size() != blockchainfile.HeaderSize {
		t.Fatalf("copy of the third file: %v", err)
	}

	multi.Close()
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}

	if _, found, err := multi.ReadBlockchainHeader(publicKeys[0]); found || err != nil {
		t.Fatalf("file that is gone: header found %t (%v)", found, err)
	} else if reasons, _, err := multi.ReadReasons(publicKeys[0]); len(reasons) != 0 || err != nil {
		t.Fatalf("file that is gone: %d reasons (%v)", len(reasons), err)
	} else if stored := multi.PublicKeys(); len(stored) != 3 {
		t.Fatalf("file that is gone: store with %d blockchains, expected 3", len(stored))
	}

	// The file in the sub directory is gone, and its blockchain is written: the new file is created in the directory.
	if err := os.Remove(paths[1]); err != nil {
		t.Fatal(err)
	} else if err = multi.WriteReasons(publicKeys[1], map[uint8]MultiReason{9: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(paths[1]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file in the sub directory that is gone: it exists after its blockchain was written (%v)", err)
	} else if size := testMultiFileSize(t, multi, publicKeys[1]); size != blockchainfile.HeaderSize {
		t.Fatalf("file in the sub directory that is gone: new file of %d bytes in the directory, expected a header", size)
	} else if reasons, _, err := multi.ReadReasons(publicKeys[1]); err != nil || len(reasons) != 1 || !reasons[9].Until.Equal(time.Unix(2, 0)) {
		t.Fatalf("file in the sub directory that is gone: reasons %v (%v), expected the one written", reasons, err)
	}

	// The directory of the store is gone: a blockchain cannot be written, and none is left.
	multi.Close()
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}

	reasons := map[uint8]MultiReason{9: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}
	if err := multi.WriteReasons(publicKeyOther, reasons); err == nil {
		t.Fatal("directory that is gone: the reasons of a new blockchain were written")
	} else if err = multi.WriteReasons(publicKeys[2], reasons); err == nil {
		t.Fatal("directory that is gone: the reasons of a blockchain of the store were written")
	} else if _, err = multi.IngestBlock(NewBlockchainHeader(publicKeys[0], 0), testChainBlock(t, chains[0], 0)); err == nil {
		t.Fatal("directory that is gone: a block was ingested")
	}

	// A blockchain whose file could not be created is none of the store. The others are none once they are used.
	for _, publicKey := range multi.PublicKeys() {
		if publicKey.Equal(publicKeyOther) || publicKey.Equal(publicKeys[0]) || publicKey.Equal(publicKeys[2]) {
			t.Fatalf("directory that is gone: a blockchain whose file could not be created is a blockchain of the store")
		} else if _, _, err := multi.ReadReasons(publicKey); err != nil {
			t.Fatalf("directory that is gone: %v", err)
		}
	}

	if stored := multi.PublicKeys(); len(stored) != 0 || multi.Size() != 0 {
		t.Fatalf("directory that is gone: store with %d blockchains of %d bytes", len(stored), multi.Size())
	}
}

// TestReasons checks that the multi store returns the reasons for which a blockchain is kept as they were written, up to 8 of them, and whether its file is marked as permanent.
// The first reason of a blockchain creates its file. The reasons and the mark stay when the blocks are deleted, and go with the blockchain when it is deleted.
func TestReasons(t *testing.T) {
	multi := testMultiStore(t)

	publicKey1, privateKey1, _ := ed25519.GenerateKey(rand.Reader)
	publicKey2, _, _ := ed25519.GenerateKey(rand.Reader)

	// stored returns whether the two blockchains are blockchains of the store.
	stored := func() (stored1, stored2 bool) {
		for _, publicKey := range multi.PublicKeys() {
			stored1, stored2 = stored1 || publicKey.Equal(publicKey1), stored2 || publicKey.Equal(publicKey2)
		}
		return stored1, stored2
	}

	// A blockchain with blocks and without reasons.
	chain := testChain(t, privateKey1, 2, 20)
	header := NewBlockchainHeader(publicKey1, 0)
	for n := uint64(0); n < 2; n++ {
		if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
			t.Fatal(err)
		}
	}

	if reasons, permanent, err := multi.ReadReasons(publicKey1); err != nil || len(reasons) != 0 || permanent {
		t.Fatalf("no reasons written: %d reasons, permanent %t (%v)", len(reasons), permanent, err)
	} else if reasons, permanent, err = multi.ReadReasons(publicKey2); err != nil || reasons == nil || len(reasons) != 0 || permanent {
		t.Fatalf("blockchain without a file: %d reasons, permanent %t (%v)", len(reasons), permanent, err)
	}

	// No reason written for a blockchain without a file creates none.
	if err := multi.WriteReasons(publicKey2, nil); err != nil {
		t.Fatal(err)
	} else if _, stored2 := stored(); stored2 || testMultiFileSize(t, multi, publicKey2) != 0 {
		t.Fatal("no reason written: the blockchain has a file")
	}

	// 8 reasons with random numbers and times. Reason 0 asks for the copy of the blockchain, reason 1 keeps the blocks stored.
	written := map[uint8]MultiReason{0: {Since: time.Unix(5, 0), Until: time.Unix(6, 0), Copy: true}, 1: {Since: time.Unix(7, 0), Until: time.Unix(8, 0)}}
	for len(written) < MaxReasons {
		written[uint8(2+mathrand.Intn(254))] = MultiReason{Since: time.Unix(mathrand.Int63n(1<<40), 0), Until: time.Unix(mathrand.Int63n(1<<40), 0), Copy: mathrand.Intn(2) == 1}
	}
	t.Logf("reasons %v", written)

	if err := multi.WriteReasons(publicKey1, written); err != nil {
		t.Fatal(err)
	} else if err := multi.WriteReasons(publicKey2, map[uint8]MultiReason{0: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	}

	// expect checks the reasons of the first blockchain.
	expect := func(name string, expected map[uint8]MultiReason) {
		t.Helper()

		reasons, permanent, err := multi.ReadReasons(publicKey1)
		if err != nil || len(reasons) != len(expected) || permanent {
			t.Fatalf("%s: %d reasons read, permanent %t (%v), expected %d", name, len(reasons), permanent, err, len(expected))
		}
		for number, reason := range expected {
			if !reasons[number].Since.Equal(reason.Since) || !reasons[number].Until.Equal(reason.Until) || reasons[number].Copy != reason.Copy {
				t.Fatalf("%s: reason %d read as %v, expected %v", name, number, reasons[number], reason)
			}
		}
	}

	expect("8 reasons", written)

	if stored1, stored2 := stored(); !stored1 || !stored2 || testMultiFileSize(t, multi, publicKey2) != blockchainfile.HeaderSize {
		t.Fatalf("blockchains of the store: %t and %t, expected both, the second one with a file without a block", stored1, stored2)
	}

	// A 9th reason is refused, for a blockchain with reasons and for one without a file, which gets none.
	nine := maps.Clone(written)
	for len(nine) <= MaxReasons {
		nine[uint8(2+mathrand.Intn(254))] = MultiReason{Since: time.Unix(1, 0), Until: time.Unix(2, 0)}
	}

	publicKey3, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := multi.WriteReasons(publicKey1, nine); err == nil {
		t.Fatal("9 reasons were written")
	} else if err = multi.WriteReasons(publicKey3, nine); err == nil {
		t.Fatal("9 reasons were written for a blockchain without a file")
	} else if testMultiFileSize(t, multi, publicKey3) != 0 || len(multi.PublicKeys()) != 2 {
		t.Fatal("9 reasons: the blockchain has a file")
	}
	expect("9 reasons refused", written)

	// The reasons stay when the blocks are stored, deleted and stored again, also in another version.
	if stored, found, err := multi.ReadBlockchainHeader(publicKey1); err != nil || !found || stored.Height != 2 {
		t.Fatalf("header found %t (%v)", found, err)
	}

	if err := multi.DeleteBlocks(publicKey1); err != nil {
		t.Fatal(err)
	}
	expect("blocks deleted", written)

	if status, _ := chain.DeleteBlockchain(); status != StatusOK {
		t.Fatalf("deleting the blockchain: status %d", status)
	}
	testChainAppend(t, chain, 2, 20)

	header = NewBlockchainHeader(publicKey1, 1)
	if _, err := multi.IngestBlock(header, testChainBlock(t, chain, 0)); err != nil {
		t.Fatal(err)
	}
	expect("block of another version stored", written)

	multi = testMultiReopen(t, multi)
	expect("store opened again", written)

	// Fewer reasons, and none: the file stays.
	delete(written, 0)
	if err := multi.WriteReasons(publicKey1, written); err != nil {
		t.Fatal(err)
	}
	expect("reason removed", written)

	if err := multi.WriteReasons(publicKey1, nil); err != nil {
		t.Fatal(err)
	} else if err = multi.WriteReasons(publicKey2, nil); err != nil {
		t.Fatal(err)
	}
	expect("reasons removed", nil)

	if stored1, stored2 := stored(); !stored1 || !stored2 {
		t.Fatalf("reasons removed: blockchains of the store: %t and %t, expected both", stored1, stored2)
	}

	// The blockchain is deleted with its reasons.
	if err := multi.WriteReasons(publicKey2, map[uint8]MultiReason{3: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	} else if err = multi.DeleteBlockchain(publicKey2); err != nil {
		t.Fatal(err)
	}

	if reasons, _, err := multi.ReadReasons(publicKey2); err != nil || len(reasons) != 0 {
		t.Fatalf("blockchain deleted: %d reasons (%v)", len(reasons), err)
	} else if _, stored2 := stored(); stored2 || testMultiFileSize(t, multi, publicKey2) != 0 {
		t.Fatal("blockchain deleted: the blockchain has a file")
	}
}

// TestMultiStorePermanent checks a blockchain file that is marked as permanent: the store states the mark, and it stays when the blocks are deleted and when blocks of another version are stored.
func TestMultiStorePermanent(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey, 2, 20)

	// The blockchain file of a blockchain, as its owner holds it, lies in the directory of the store.
	if err := chain.Close(); err != nil {
		t.Fatal(err)
	}

	multi, err := InitMultiStore(filepath.Dir(chain.path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { multi.Close() })

	// expect checks the mark and the count of blocks of the version.
	expect := func(name string, version, count uint64) {
		t.Helper()

		if reasons, permanent, err := multi.ReadReasons(publicKey); err != nil || !permanent || len(reasons) != 0 {
			t.Fatalf("%s: %d reasons, permanent %t (%v)", name, len(reasons), permanent, err)
		}

		if header, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || found != (count > 0) || found && (header.Version != version || header.Count != count) {
			t.Fatalf("%s: header found %t (%v), expected %d blocks of the version %d", name, found, err, count, version)
		}
	}

	expect("file of the owner", 0, 2)

	if err := multi.DeleteBlocks(publicKey); err != nil {
		t.Fatal(err)
	}
	expect("blocks deleted", 0, 0)

	// Blocks of the next version.
	next := testChain(t, privateKey, 0, 0)
	if status, _ := next.DeleteBlockchain(); status != StatusOK {
		t.Fatalf("deleting the blockchain: status %d", status)
	}
	testChainAppend(t, next, 3, 20)

	header := NewBlockchainHeader(publicKey, 1)
	for n := uint64(0); n < 3; n++ {
		if _, err := multi.IngestBlock(header, testChainBlock(t, next, n)); err != nil {
			t.Fatal(err)
		}
	}
	expect("blocks of the next version", 1, 3)

	multi = testMultiReopen(t, multi)
	expect("store opened again", 1, 3)
}

// TestIngestBlockVersion checks the version of the blocks of a blockchain file: a block of another version than the blocks stored is refused,
// and a file without a block takes the version of the header, lower or higher.
func TestIngestBlockVersion(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	multi := testMultiStore(t)

	// Blockchains of the versions 0 to 2 of the owner.
	var chains [3]*Blockchain
	for version := range chains {
		chains[version] = testChain(t, privateKey, 0, 0)
		for n := 0; n < version; n++ {
			if status, _ := chains[version].DeleteBlockchain(); status != StatusOK {
				t.Fatalf("deleting the blockchain: status %d", status)
			}
		}
		testChainAppend(t, chains[version], 2, 20)
	}

	if err := multi.WriteReasons(publicKey, map[uint8]MultiReason{1: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	}

	for _, version := range []uint64{1, 0, 2} {
		header := NewBlockchainHeader(publicKey, version)
		if _, err := multi.IngestBlock(header, testChainBlock(t, chains[version], 0)); err != nil {
			t.Fatalf("version %d: %v", version, err)
		} else if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Version != version || header.Version != version || stored.Count != 1 {
			t.Fatalf("version %d: header found %t (%v)", version, found, err)
		}

		// A header of another version, while a block is stored.
		for _, other := range []uint64{0, 1, 2} {
			if other == version {
				continue
			}

			if _, err := multi.IngestBlock(NewBlockchainHeader(publicKey, other), testChainBlock(t, chains[other], 1)); err == nil {
				t.Fatalf("version %d: a block of the version %d was ingested", version, other)
			}
		}

		if _, found := multi.ReadBlock(publicKey, version, 0); !found {
			t.Fatalf("version %d: block 0 not found", version)
		} else if _, found = multi.ReadBlock(publicKey, version+1, 0); found {
			t.Fatalf("version %d: block 0 found in the version %d", version, version+1)
		}

		if err := multi.DeleteBlocks(publicKey); err != nil {
			t.Fatal(err)
		}
	}

	if reasons, _, err := multi.ReadReasons(publicKey); err != nil || len(reasons) != 1 {
		t.Fatalf("%d reasons (%v), expected the one written", len(reasons), err)
	}

	// A block of another version than the header is refused before the file is written: the file, which is without a block, keeps its version.
	if _, err := multi.IngestBlock(NewBlockchainHeader(publicKey, 0), testChainBlock(t, chains[1], 0)); err == nil {
		t.Fatal("a block of the version 1 was ingested with a header of the version 0")
	}
	multi.Close()

	file, err := blockchainfile.Open(filepath.Join(multi.directory, blockchainfile.FileName(publicKey)), publicKey, false)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if file.Version() != 2 || file.Count() != 0 {
		t.Fatalf("block refused: file of the version %d with %d blocks, expected the version 2 without a block", file.Version(), file.Count())
	}
}

// testFiltersRecord notes the calls of the callbacks of the multi store.
type testFiltersRecord struct {
	statistics []BlockchainStats // The statistics of the header, then the ones from before, per call
	deleted    []uint64          // Count of blocks of the header per call
	rebuilt    []ed25519.PublicKey
}

func testFilters(multi *MultiStore) (record *testFiltersRecord) {
	record = &testFiltersRecord{}

	multi.FilterStatisticUpdate = func(_ *MultiStore, header *MultiBlockchainHeader, statsOld BlockchainStats) {
		record.statistics = append(record.statistics, header.Stats, statsOld)
	}
	multi.FilterBlockchainDelete = func(_ *MultiStore, header *MultiBlockchainHeader) {
		record.deleted = append(record.deleted, header.Count)
	}
	multi.FilterBlockchainRebuilt = func(publicKey ed25519.PublicKey) {
		record.rebuilt = append(record.rebuilt, publicKey)
	}

	return record
}

// testChainFiles appends a block with a file record of the size to the blockchain, per size.
func testChainFiles(t *testing.T, chain *Blockchain, sizes ...uint64) {
	for _, size := range sizes {
		file, _ := createBlockRecordFile(nil, "file.txt", "folder")
		file.Size = size

		if _, _, status := chain.AddFiles([]BlockRecordFile{file}); status != StatusOK {
			t.Fatalf("adding a file: status %d", status)
		}
	}
}

// TestMultiStoreStatistics checks the statistics of the blocks stored of a blockchain, the count of file records and the size of their files, and the callbacks:
// one for the statistics with each block that has a file record, and one when blocks are deleted.
func TestMultiStoreStatistics(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	multi := testMultiStore(t)
	record := testFilters(multi)

	// Block 1 has no file record.
	chain := testChain(t, privateKey, 0, 0)
	testChainFiles(t, chain, 1000)
	testChainAppend(t, chain, 1, 20)
	testChainFiles(t, chain, 30, 500)

	header := NewBlockchainHeader(publicKey, 0)
	for _, n := range []uint64{2, 1, 0, 3} {
		if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
			t.Fatal(err)
		}
	}

	expected := []BlockchainStats{{1, 30}, {}, {2, 1030}, {1, 30}, {3, 1530}, {2, 1030}}
	if !slices.Equal(record.statistics, expected) || len(record.deleted) != 0 {
		t.Fatalf("callbacks for the statistics %v, for a delete %v, expected %v and none", record.statistics, record.deleted, expected)
	}

	for _, name := range []string{"blocks stored", "store opened again"} {
		if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Stats != (BlockchainStats{3, 1530}) || header.Stats != stored.Stats {
			t.Fatalf("%s: header found %t (%v) with the statistics %v", name, found, err, header.Stats)
		}

		multi = testMultiReopen(t, multi)
		record = testFilters(multi)
	}

	// The blocks are deleted: the header of the callback is the one from before. A blockchain without a block is deleted without a callback.
	if err := multi.DeleteBlocks(publicKey); err != nil {
		t.Fatal(err)
	} else if err = multi.DeleteBlocks(publicKey); err != nil {
		t.Fatal(err)
	} else if !slices.Equal(record.deleted, []uint64{4}) {
		t.Fatalf("blocks deleted: callbacks %v, expected one with 4 blocks", record.deleted)
	}

	if _, err := multi.IngestBlock(NewBlockchainHeader(publicKey, 0), testChainBlock(t, chain, 2)); err != nil {
		t.Fatal(err)
	} else if stored, found, _ := multi.ReadBlockchainHeader(publicKey); !found || stored.Stats != (BlockchainStats{1, 30}) {
		t.Fatalf("block stored after the blocks were deleted: statistics %v", stored.Stats)
	}

	if err := multi.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	} else if !slices.Equal(record.deleted, []uint64{4, 1}) || len(record.rebuilt) != 0 {
		t.Fatalf("blockchain deleted: callbacks %v, rebuilt %d, expected a second one with 1 block", record.deleted, len(record.rebuilt))
	}

	if err := multi.WriteReasons(publicKey, map[uint8]MultiReason{1: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	} else if err = multi.DeleteBlockchain(publicKey); err != nil {
		t.Fatal(err)
	} else if len(record.deleted) != 2 {
		t.Fatalf("blockchain without a block deleted: callbacks %v", record.deleted)
	}
}

// TestMultiStoreRebuilt checks a blockchain file that does not hold a block it lists, and one whose headers differ from it: the file is rebuilt from its blocks when that is met,
// the statistics are counted again from the blocks, the size of the store is the size of the file, and the callbacks for the statistics and for the rebuilt file are called.
func TestMultiStoreRebuilt(t *testing.T) {
	for _, name := range []string{"byte changed in a block", "file ends in the last block"} {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		multi := testMultiStore(t)

		chain := testChain(t, privateKey, 0, 0)
		testChainFiles(t, chain, 1000, 30, 500)

		header := NewBlockchainHeader(publicKey, 0)
		for n := uint64(0); n < 3; n++ {
			if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
				t.Fatal(err)
			}
		}

		reasons := map[uint8]MultiReason{4: {Since: time.Unix(1, 0), Until: time.Unix(2, 0), Copy: true}}
		if err := multi.WriteReasons(publicKey, reasons); err != nil {
			t.Fatal(err)
		}

		// The file is changed while it is closed. The last block is the one that is lost.
		multi.Close()

		path := filepath.Join(multi.directory, blockchainfile.FileName(publicKey))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		if last := len(testChainBlock(t, chain, 2)); name == "byte changed in a block" {
			data[len(data)-1-mathrand.Intn(last)] ^= byte(1 + mathrand.Intn(255))
		} else {
			data = data[:len(data)-1-mathrand.Intn(last-1)]
		}

		if err := os.WriteFile(path, data, 0666); err != nil {
			t.Fatal(err)
		}

		multi = testMultiReopen(t, multi)
		record := testFilters(multi)

		// The block that is lost is not found. With the byte changed, the file is rebuilt when the block is read; a file that is cut, when it is opened.
		if name == "byte changed in a block" {
			if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Count != 3 || len(record.rebuilt) != 0 {
				t.Fatalf("%s: header found %t (%v) with %d blocks, %d files rebuilt", name, found, err, stored.Count, len(record.rebuilt))
			}
		}

		if _, found := multi.ReadBlock(publicKey, 0, 2); found {
			t.Fatalf("%s: the block was found", name)
		}

		stored, found, err := multi.ReadBlockchainHeader(publicKey)
		if err != nil || !found || stored.Count != 2 || stored.Height != 2 || stored.Stats != (BlockchainStats{2, 1030}) {
			t.Fatalf("%s: header found %t (%v) with %d blocks and the statistics %v", name, found, err, stored.Count, stored.Stats)
		}

		if size := testMultiFileSize(t, multi, publicKey); size != stored.Size || multi.Size() != size || size != uint64(blockchainfile.HeaderSize+len(testChainBlock(t, chain, 0))+len(testChainBlock(t, chain, 1))) {
			t.Fatalf("%s: file of %d bytes, the header states %d, the store %d", name, size, stored.Size, multi.Size())
		}

		if len(record.rebuilt) != 1 || !record.rebuilt[0].Equal(publicKey) || !slices.Equal(record.statistics, []BlockchainStats{{2, 1030}, {3, 1530}}) {
			t.Fatalf("%s: callbacks for %d files rebuilt and for the statistics %v", name, len(record.rebuilt), record.statistics)
		}

		for n := uint64(0); n < 2; n++ {
			if raw, found := multi.ReadBlock(publicKey, 0, n); !found || !bytes.Equal(raw, testChainBlock(t, chain, n)) {
				t.Fatalf("%s: block %d found %t, or it differs from the block", name, n, found)
			}
		}

		if read, _, err := multi.ReadReasons(publicKey); err != nil || len(read) != 1 || !read[4].Copy {
			t.Fatalf("%s: reasons %v (%v)", name, read, err)
		}

		// The block is stored again.
		if _, err := multi.IngestBlock(stored, testChainBlock(t, chain, 2)); err != nil {
			t.Fatalf("%s: storing the block again: %v", name, err)
		} else if stored.Count != 3 || stored.Stats != (BlockchainStats{3, 1530}) || len(record.rebuilt) != 1 {
			t.Fatalf("%s: block stored again: %d blocks, statistics %v, %d files rebuilt", name, stored.Count, stored.Stats, len(record.rebuilt))
		}
	}
}

// TestMultiStoreRebuiltIngest checks that a block is refused if the block next to it, which the blockchain file lists, is not held by it: the file is rebuilt, and the block is then stored.
func TestMultiStoreRebuiltIngest(t *testing.T) {
	for _, damaged := range []uint64{0, 2} {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		multi := testMultiStore(t)
		chain := testChain(t, privateKey, 3, 20)

		// The blocks 0 and 2 are stored, block 1 is the one to ingest. Block 2 lies behind block 0 in the file.
		header := NewBlockchainHeader(publicKey, 0)
		for _, n := range []uint64{0, 2} {
			if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
				t.Fatal(err)
			}
		}
		multi.Close()

		path := filepath.Join(multi.directory, blockchainfile.FileName(publicKey))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		position := blockchainfile.HeaderSize + mathrand.Intn(len(testChainBlock(t, chain, 0)))
		if damaged == 2 {
			position = len(data) - 1 - mathrand.Intn(len(testChainBlock(t, chain, 2)))
		}
		data[position] ^= byte(1 + mathrand.Intn(255))

		if err := os.WriteFile(path, data, 0666); err != nil {
			t.Fatal(err)
		}

		multi = testMultiReopen(t, multi)
		record := testFilters(multi)

		if _, err := multi.IngestBlock(header, testChainBlock(t, chain, 1)); err == nil {
			t.Fatalf("block %d damaged: block 1 was ingested", damaged)
		} else if len(record.rebuilt) != 1 {
			t.Fatalf("block %d damaged: %d files rebuilt, expected 1", damaged, len(record.rebuilt))
		}

		stored, found, err := multi.ReadBlockchainHeader(publicKey)
		if err != nil || !found || stored.Count != 1 || stored.IsStored(damaged) || !stored.IsStored(2-damaged) {
			t.Fatalf("block %d damaged: header found %t (%v) with the blocks %v", damaged, found, err, stored.Blocks)
		}

		if _, err := multi.IngestBlock(stored, testChainBlock(t, chain, 1)); err != nil || stored.Count != 2 {
			t.Fatalf("block %d damaged: block 1 after the file was rebuilt: %v", damaged, err)
		}
	}
}

// TestMultiStoreOpenFiles checks that the multi store keeps 64 blockchain files open, those that were used last, and that a file in use stays open.
// A file that was closed is opened again when it is used.
func TestMultiStoreOpenFiles(t *testing.T) {
	multi := testMultiStore(t)

	// isOpen returns whether the file of the blockchain is open.
	isOpen := func(publicKey ed25519.PublicKey) bool {
		multi.mutex.Lock()
		defer multi.mutex.Unlock()

		entry := multi.open[multiKey(publicKey)]
		return entry != nil && entry.file != nil
	}

	count := multiOpenFiles + 5 + mathrand.Intn(20)
	publicKeys := make([]ed25519.PublicKey, count)
	reasons := map[uint8]MultiReason{1: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}

	for n := range publicKeys {
		publicKeys[n], _, _ = ed25519.GenerateKey(rand.Reader)
		if err := multi.WriteReasons(publicKeys[n], reasons); err != nil {
			t.Fatal(err)
		}

		if open := len(multi.open); open != min(n+1, multiOpenFiles) {
			t.Fatalf("%d blockchains: %d files open", n+1, open)
		}
	}

	// The files that are open are those of the blockchains used last.
	for n, publicKey := range publicKeys {
		if open := isOpen(publicKey); open != (n >= count-multiOpenFiles) {
			t.Fatalf("blockchain %d of %d: file open %t", n, count, open)
		}
	}

	// The first blockchain is used: its file is open, and the file of the one used the longest time ago is closed.
	if read, _, err := multi.ReadReasons(publicKeys[0]); err != nil || len(read) != 1 {
		t.Fatalf("reasons of the first blockchain: %d (%v)", len(read), err)
	} else if !isOpen(publicKeys[0]) || isOpen(publicKeys[count-multiOpenFiles]) || !isOpen(publicKeys[count-multiOpenFiles+1]) || len(multi.open) != multiOpenFiles {
		t.Fatalf("first blockchain used: its file open %t, %d files open", isOpen(publicKeys[0]), len(multi.open))
	}

	// The file of the first blockchain is in use while every other one is used: it stays open.
	entry, found, err := multi.acquire(publicKeys[0], false)
	if err != nil || !found {
		t.Fatalf("file of the first blockchain: found %t (%v)", found, err)
	}

	for _, publicKey := range publicKeys[1:] {
		if read, _, err := multi.ReadReasons(publicKey); err != nil || len(read) != 1 {
			t.Fatalf("reasons: %d (%v)", len(read), err)
		}
	}

	if entry.file == nil || !isOpen(publicKeys[0]) || isOpen(publicKeys[1]) {
		t.Fatalf("file in use: open %t, file of the second blockchain open %t", isOpen(publicKeys[0]), isOpen(publicKeys[1]))
	}
	multi.release(publicKeys[0], entry)

	if len(multi.open) != multiOpenFiles {
		t.Fatalf("%d files open, expected %d", len(multi.open), multiOpenFiles)
	}

	// A file that is used after it was picked for closing, and before it is closed, is closed and is not counted as open.
	key := multiKey(publicKeys[0])
	multi.mutex.Lock()
	picked := multi.open[key]
	delete(multi.open, key)
	picked.users++
	multi.mutex.Unlock()

	if read, _, err := multi.ReadReasons(publicKeys[0]); err != nil || len(read) != 1 || !isOpen(publicKeys[0]) {
		t.Fatalf("file picked for closing: reasons %d (%v), open %t", len(read), err, isOpen(publicKeys[0]))
	}

	multi.closeFiles(map[multiKey]*multiFile{key: picked})

	if picked.file != nil || picked.users != 0 || len(multi.open) != multiOpenFiles-1 {
		t.Fatalf("file picked for closing: closed %t, %d users, %d files open, expected %d", picked.file == nil, picked.users, len(multi.open), multiOpenFiles-1)
	}

	// Close closes every file.
	multi.Close()
	if len(multi.open) != 0 {
		t.Fatalf("store closed: %d files open", len(multi.open))
	}

	for n, publicKey := range publicKeys {
		if entry := multi.blockchains[multiKey(publicKey)]; entry == nil || entry.file != nil || entry.users != 0 {
			t.Fatalf("store closed: the file of blockchain %d is open or in use", n)
		}
	}

	for _, publicKey := range publicKeys {
		if read, _, err := multi.ReadReasons(publicKey); err != nil || len(read) != 1 {
			t.Fatalf("store closed: reasons %d (%v)", len(read), err)
		}
	}
}

// TestMultiStoreWriteFailed checks that a blockchain file with a write that failed is closed and is opened again at its next use, and that a public key of another size is refused.
func TestMultiStoreWriteFailed(t *testing.T) {
	multi := testMultiStore(t)
	publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	reasons := map[uint8]MultiReason{1: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}

	if err := multi.WriteReasons(publicKey, reasons); err != nil {
		t.Fatal(err)
	}

	// The handle of the file is closed under the store: the next write fails.
	entry, found, err := multi.acquire(publicKey, false)
	if err != nil || !found {
		t.Fatalf("file of the blockchain: found %t (%v)", found, err)
	}
	entry.file.Close()
	multi.release(publicKey, entry)

	reasons[2] = MultiReason{Since: time.Unix(3, 0), Until: time.Unix(4, 0)}
	if err := multi.WriteReasons(publicKey, reasons); err == nil {
		t.Fatal("the write to a closed file did not fail")
	}

	multi.mutex.Lock()
	_, isOpen := multi.open[multiKey(publicKey)]
	multi.mutex.Unlock()

	if isOpen || entry.file != nil {
		t.Fatalf("write failed: the file is open %t, counted as open %t", entry.file != nil, isOpen)
	}

	// The file holds the reasons from before, and takes the next write.
	if read, _, err := multi.ReadReasons(publicKey); err != nil || len(read) != 1 {
		t.Fatalf("write failed: %d reasons (%v), expected the one from before", len(read), err)
	} else if err = multi.WriteReasons(publicKey, reasons); err != nil {
		t.Fatalf("write after one that failed: %v", err)
	} else if read, _, err = multi.ReadReasons(publicKey); err != nil || len(read) != 2 {
		t.Fatalf("write after one that failed: %d reasons (%v), expected 2", len(read), err)
	}

	// A public key of another size.
	if _, _, err := multi.ReadReasons(publicKey[:31]); err == nil {
		t.Error("public key of 31 bytes: the reasons were read")
	}
	if err := multi.WriteReasons(publicKey[:31], reasons); err == nil {
		t.Error("public key of 31 bytes: the reasons were written")
	}
	if _, _, err := multi.ReadBlockchainHeader(nil); err == nil {
		t.Error("no public key: the header was read")
	}
	if _, found := multi.ReadBlock(append(publicKey, 0), 0, 0); found {
		t.Error("public key of 33 bytes: a block was read")
	}
	if len(multi.PublicKeys()) != 1 {
		t.Errorf("%d blockchains in the store, expected 1", len(multi.PublicKeys()))
	}
}

// TestMultiStoreFlush checks that the multi store notes the blockchains whose file was written, and flushes those files to disk.
func TestMultiStoreFlush(t *testing.T) {
	multi := testMultiStore(t)

	// The files that are flushed to disk are noted. The flush of the file of the public key in failing fails.
	var flushed []ed25519.PublicKey
	var failing ed25519.PublicKey
	errFlush := errors.New("test: the flush failed")

	multiFileSync = func(file *blockchainfile.File) error {
		flushed = append(flushed, file.PublicKey())
		if file.PublicKey().Equal(failing) {
			return errFlush
		}
		return file.Sync()
	}
	t.Cleanup(func() { multiFileSync = (*blockchainfile.File).Sync })

	// expectFlushed checks the files flushed since the last check.
	expectFlushed := func(name string, expected ...ed25519.PublicKey) {
		t.Helper()

		if len(flushed) != len(expected) {
			t.Fatalf("%s: %d files flushed, expected %d", name, len(flushed), len(expected))
		}
		for _, publicKey := range expected {
			if !slices.ContainsFunc(flushed, func(other ed25519.PublicKey) bool { return other.Equal(publicKey) }) {
				t.Fatalf("%s: the file of blockchain %x was not flushed", name, publicKey[:4])
			}
		}
		flushed = nil
	}

	// written returns the count of blockchains whose file was written since the last flush.
	written := func() int {
		multi.mutex.Lock()
		defer multi.mutex.Unlock()

		return len(multi.written)
	}

	publicKey1, privateKey1, _ := ed25519.GenerateKey(rand.Reader)
	publicKey2, _, _ := ed25519.GenerateKey(rand.Reader)
	publicKey3, _, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey1, 2, 20)
	reasons := map[uint8]MultiReason{1: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}

	if err := multi.Flush(); err != nil || written() != 0 {
		t.Fatalf("empty store: %v, %d blockchains written", err, written())
	}
	expectFlushed("empty store")

	header := NewBlockchainHeader(publicKey1, 0)
	if _, err := multi.IngestBlock(header, testChainBlock(t, chain, 0)); err != nil {
		t.Fatal(err)
	} else if written() != 1 {
		t.Fatalf("block stored: %d blockchains written", written())
	}

	if err := multi.WriteReasons(publicKey2, reasons); err != nil {
		t.Fatal(err)
	} else if err = multi.WriteReasons(publicKey3, reasons); err != nil {
		t.Fatal(err)
	} else if written() != 3 {
		t.Fatalf("reasons stored: %d blockchains written", written())
	}

	// Reading writes nothing. A blockchain that is deleted is not flushed.
	multi.ReadBlock(publicKey1, 0, 0)
	multi.ReadReasons(publicKey2)

	if err := multi.DeleteBlockchain(publicKey3); err != nil {
		t.Fatal(err)
	} else if written() != 2 {
		t.Fatalf("blockchain deleted: %d blockchains written", written())
	}

	// The files are flushed also if they are closed.
	multi.Close()
	if err := multi.Flush(); err != nil || written() != 0 {
		t.Fatalf("flush: %v, %d blockchains written", err, written())
	}
	expectFlushed("flush", publicKey1, publicKey2)

	if err := multi.Flush(); err != nil {
		t.Fatal(err)
	}
	expectFlushed("flush without a write")

	if _, err := multi.IngestBlock(header, testChainBlock(t, chain, 1)); err != nil {
		t.Fatal(err)
	} else if written() != 1 {
		t.Fatalf("second block stored: %d blockchains written", written())
	}

	if err := multi.Flush(); err != nil || written() != 0 {
		t.Fatalf("second flush: %v, %d blockchains written", err, written())
	}
	expectFlushed("second flush", publicKey1)

	// A flush that fails for one file is returned, and the other files are flushed.
	if err := multi.WriteReasons(publicKey1, reasons); err != nil {
		t.Fatal(err)
	} else if err = multi.WriteReasons(publicKey2, reasons); err != nil {
		t.Fatal(err)
	}

	failing = publicKey1
	if err := multi.Flush(); !errors.Is(err, errFlush) {
		t.Fatalf("flush that fails for one file: %v", err)
	}
	expectFlushed("flush that fails for one file", publicKey1, publicKey2)

	if stored, found, err := multi.ReadBlockchainHeader(publicKey1); err != nil || !found || stored.Height != 2 {
		t.Fatalf("header found %t (%v)", found, err)
	}
}

// TestMultiStoreConcurrent checks the multi store with blockchains that are written, read and deleted at the same time, more of them than files are kept open.
func TestMultiStoreConcurrent(t *testing.T) {
	multi := testMultiStore(t)

	const routines = 8
	count := multiOpenFiles/routines + 4
	var wait sync.WaitGroup
	failures := make(chan string, routines*count*4)

	for routine := 0; routine < routines; routine++ {
		chains := make([]*Blockchain, count)
		for n := range chains {
			_, privateKey, _ := ed25519.GenerateKey(rand.Reader)
			chains[n] = testChain(t, privateKey, 4, 20)
		}

		wait.Add(1)
		go func() {
			defer wait.Done()

			// Each blockchain block by block in turn, so that the files are closed and opened in between.
			headers := make([]*MultiBlockchainHeader, count)
			for number := uint64(0); number < 4; number++ {
				for n, chain := range chains {
					if number == 0 {
						headers[n] = NewBlockchainHeader(chain.publicKey, 0)
					}

					raw, _, _ := chain.GetBlockRaw(number)
					if _, err := multi.IngestBlock(headers[n], raw); err != nil {
						failures <- "ingesting a block: " + err.Error()
					} else if read, found := multi.ReadBlock(chain.publicKey, 0, number); !found || !bytes.Equal(read, raw) {
						failures <- "block not found, or it differs from the block"
					}

					if err := multi.WriteReasons(chain.publicKey, map[uint8]MultiReason{uint8(number): {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
						failures <- "writing the reasons: " + err.Error()
					}
				}
			}

			// Every second blockchain is deleted.
			for n := 0; n < count; n += 2 {
				if err := multi.DeleteBlockchain(chains[n].publicKey); err != nil {
					failures <- "deleting a blockchain: " + err.Error()
				}
			}
		}()
	}

	wait.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}

	stored := 0
	var size uint64
	multi.IterateBlockchains(func(header *MultiBlockchainHeader) {
		if stored++; header.Count != 4 || header.Height != 4 {
			t.Errorf("blockchain with %d blocks, expected 4", header.Count)
		}
		size += header.Size
	})

	if expected := routines * (count / 2); stored != expected || len(multi.PublicKeys()) != expected || multi.Size() != size || len(multi.open) > multiOpenFiles {
		t.Fatalf("%d blockchains with blocks, %d blockchains, size %d, %d files open, expected %d blockchains of %d bytes", stored, len(multi.PublicKeys()), multi.Size(), len(multi.open), expected, size)
	}
}

// TestStoreSize checks the size that the multi store keeps of each blockchain in its header and of all blockchains together:
// the size of the blockchain files, also after the store is opened again.
func TestStoreSize(t *testing.T) {
	multi := testMultiStore(t)

	// expect checks the size of the store, also after it is opened again.
	expect := func(name string, size uint64) {
		t.Helper()

		if multi.Size() != size {
			t.Fatalf("%s: size of the store %d, expected %d", name, multi.Size(), size)
		}

		if multi = testMultiReopen(t, multi); multi.Size() != size {
			t.Fatalf("%s: size of the store %d after it was opened again, expected %d", name, multi.Size(), size)
		}
	}

	expect("empty store", 0)

	// Two blockchains with blocks of random sizes.
	var headers [2]*MultiBlockchainHeader
	var sizes [2]uint64

	for n := range headers {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		height := 2 + mathrand.Intn(8)
		chain := testChain(t, privateKey, 0, 0)
		headers[n] = NewBlockchainHeader(publicKey, 0)

		for block := 0; block < height; block++ {
			testChainAppend(t, chain, 1, 2+mathrand.Intn(5000))
		}

		// The blocks are ingested in a random order. Each block that does not follow the one ingested before it starts a block range; the header holds 32 of them.
		blocks := uint64(0)
		for _, block := range mathrand.Perm(height) {
			raw := testChainBlock(t, chain, uint64(block))
			blocks += uint64(len(raw))

			if _, err := multi.IngestBlock(headers[n], raw); err != nil {
				t.Fatal(err)
			}
		}

		sizes[n] = blockchainfile.HeaderSize + blocks
		if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Size != sizes[n] || headers[n].Size != sizes[n] || testMultiFileSize(t, multi, publicKey) != sizes[n] {
			t.Fatalf("blockchain %d: header found %t (%v), size %d in memory, expected %d", n, found, err, headers[n].Size, sizes[n])
		}

		// A block that is rejected leaves the sizes as they are.
		if _, err := multi.IngestBlock(headers[n], testChainBlock(t, chain, 0)); err == nil {
			t.Fatalf("blockchain %d: block 0 ingested a second time", n)
		} else if headers[n].Size != sizes[n] || headers[n].Height != uint64(height) || headers[n].Count != uint64(height) {
			t.Fatalf("blockchain %d: block rejected: height %d, count %d, size %d", n, headers[n].Height, headers[n].Count, headers[n].Size)
		}
	}
	t.Logf("blockchain files of %d and %d bytes", sizes[0], sizes[1])

	expect("two blockchains", sizes[0]+sizes[1])

	// The file of a blockchain whose blocks are deleted is a header.
	if err := multi.DeleteBlocks(headers[0].PublicKey); err != nil {
		t.Fatal(err)
	}
	expect("blocks of the first blockchain deleted", blockchainfile.HeaderSize+sizes[1])

	if err := multi.DeleteBlockchain(headers[0].PublicKey); err != nil {
		t.Fatal(err)
	}
	expect("first blockchain deleted", sizes[1])

	if err := multi.DeleteBlockchain(headers[1].PublicKey); err != nil {
		t.Fatal(err)
	}
	expect("both blockchains deleted", 0)

	// A block that is refused for a blockchain without a file leaves none.
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey, 1, 20)
	if _, err := multi.IngestBlock(NewBlockchainHeader(publicKey, 0), testBlockAlter(testChainBlock(t, chain, 0), 64, privateKey)); err == nil {
		t.Fatal("first block with another hash than 0 was ingested")
	} else if testMultiFileSize(t, multi, publicKey) != 0 || len(multi.PublicKeys()) != 0 {
		t.Fatal("block refused: the blockchain has a file")
	}
	expect("block refused", 0)
}
