/*
File Name:  File Find_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mathrand "math/rand"
	"slices"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// testFileChain is the blockchain of a publisher, held in memory.
type testFileChain struct {
	t         *testing.T
	publicKey ed25519.PublicKey
	chain     *blockchain.Blockchain
}

// testFileChainNew returns the blockchain of a new publisher, without a block.
func testFileChainNew(t *testing.T) (chain *testFileChain) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)

	return &testFileChain{t: t, publicKey: publicKey, chain: testBlockchain(t, privateKey, 0)}
}

// testFileBlock appends one block with the file records to the blockchain. Without a file record the block has a profile record.
func testFileBlock(t *testing.T, chain *blockchain.Blockchain, files ...blockchain.BlockRecordFile) {
	t.Helper()

	_, height, _ := chain.Header()

	if len(files) == 0 {
		if _, _, status := chain.Append([]blockchain.BlockRecordRaw{{Type: blockchain.RecordTypeProfile, Data: []byte{0, 0, byte(height)}}}); status != blockchain.StatusOK {
			t.Fatalf("appending block %d: status %d", height, status)
		}
	} else if _, _, status := chain.AddFiles(files); status != blockchain.StatusOK {
		t.Fatalf("adding the files of block %d: status %d", height, status)
	}

	if _, after, _ := chain.Header(); after != height+1 {
		t.Fatalf("blockchain of height %d after block %d was added", after, height)
	}
}

// add appends one block with the file records to the blockchain. Without a file record the block has a profile record.
func (chain *testFileChain) add(files ...blockchain.BlockRecordFile) {
	chain.t.Helper()
	testFileBlock(chain.t, chain.chain, files...)
}

// blocks returns the version of the blockchain and its blocks.
func (chain *testFileChain) blocks() (version uint64, blocks [][]byte) {
	chain.t.Helper()

	_, height, version := chain.chain.Header()

	for number := uint64(0); number < height; number++ {
		raw, status, err := chain.chain.GetBlockRaw(number)
		if err != nil || status != blockchain.StatusOK {
			chain.t.Fatalf("reading block %d: status %d (%v)", number, status, err)
		}
		blocks = append(blocks, raw)
	}

	return version, blocks
}

// testFileRecord returns a file record with the File ID, the folder and the file name. Its hash is the one of the File ID. An empty folder or file name is a file record without that tag.
func testFileRecord(id uuid.UUID, folder, name string) (file blockchain.BlockRecordFile) {
	file = blockchain.BlockRecordFile{Hash: protocol.HashData(id[:]), ID: id, Size: uint64(1 + mathrand.Intn(1000000))}

	if name != "" {
		file.Tags = append(file.Tags, blockchain.TagFromText(blockchain.TagName, name))
	}
	if folder != "" {
		file.Tags = append(file.Tags, blockchain.TagFromText(blockchain.TagFolder, folder))
	}

	return file
}

// testFileIDTime returns a random File ID of UUID version 7 with the time, Unix time in milliseconds. Two of them with the same time are in no order.
func testFileIDTime(milliseconds uint64) (id uuid.UUID) {
	id = uuid.New()
	binary.BigEndian.PutUint16(id[0:2], uint16(milliseconds>>32))
	binary.BigEndian.PutUint32(id[2:6], uint32(milliseconds))
	id[6] = 0x70 | id[6]&0x0F

	return id
}

// testFileSource is a source of a search that stores blocks itself. It records the numbers of the blocks that are read from it.
type testFileSource struct {
	blockSource
	reads  []uint64
	blocks [][]byte // The blocks that it delivers, by their number.
}

// testFileSourceNew returns a source that stores the blocks of the block ranges in the version, and all blocks without a block range.
// It delivers the block of the number from blocks. One that is nil, and one above them, is a block that it stores and does not deliver.
func testFileSourceNew(version uint64, blocks [][]byte, ranges ...protocol.BlockRange) (source *testFileSource) {
	source = &testFileSource{blockSource: blockSource{version: version, stored: ranges}, blocks: blocks}
	if len(ranges) == 0 {
		source.stored = testRanges(0, uint64(len(blocks)))
	}

	source.read = func(blockNumber uint64) (raw []byte, found bool) {
		source.reads = append(source.reads, blockNumber)

		if blockNumber >= uint64(len(blocks)) || blocks[blockNumber] == nil {
			return nil, false
		}

		return blocks[blockNumber], true
	}

	return source
}

// testFileFind searches for the file record that the URI names in the blocks of the sources. It fails the test unless a file record that is found is returned with the version and the number of a block
// that holds it: a source of that version delivers the block.
func testFileFind(t *testing.T, uri *URI, sources ...*testFileSource) (file blockchain.BlockRecordFile, folder bool, err error) {
	t.Helper()

	target, err := newFileTarget(uri)
	if err != nil {
		t.Fatalf("target of the URI %s: %v", uri, err)
	}

	var list []*blockSource
	for _, source := range sources {
		list = append(list, &source.blockSource)
	}

	found, err := (&Backend{}).fileFindSources(uri.PeerID, nil, list, target)
	file, version, blockNumber, folder := found.file, found.version, found.blockNumber, found.folder

	if err == nil && !folder && !slices.ContainsFunc(sources, func(source *testFileSource) bool {
		return source.version == version && blockNumber < uint64(len(source.blocks)) && testBlockHasFile(source.blocks[blockNumber], uri.PeerID, file.ID)
	}) {
		t.Fatalf("URI %s: the file record is returned with version %d and block %d, which no source delivers with it", uri, version, blockNumber)
	} else if err != nil && blockNumber != 0 {
		t.Fatalf("URI %s: no file record is returned, with the block %d", uri, blockNumber)
	}

	return file, folder, err
}

// testBlockHasFile returns whether the block is one of the blockchain and holds a file record with the File ID.
func testBlockHasFile(raw []byte, publicKey ed25519.PublicKey, id uuid.UUID) bool {
	if raw == nil {
		return false
	}

	block, _, err := blockchain.DecodeBlockRaw(raw, publicKey)

	return err == nil && slices.ContainsFunc(block.RecordsDecoded, func(record interface{}) bool {
		file, ok := record.(blockchain.BlockRecordFile)
		return ok && file.ID == id
	})
}

// testNumbersRanges returns the block numbers, which are in ascending order, as block ranges that do not touch.
func testNumbersRanges(numbers []uint64) (ranges []protocol.BlockRange) {
	for _, number := range numbers {
		ranges = append(ranges, protocol.BlockRange{Offset: number, Limit: 1})
	}

	return blockRangesMerge(ranges)
}

// testFileTimes is a blockchain whose blocks hold file records with File IDs of UUID version 7 in the order of their time.
type testFileTimes struct {
	chain  *testFileChain
	blocks [][]byte
	ids    []uuid.UUID          // The File IDs, in the order of the blockchain.
	block  map[uuid.UUID]uint64 // The block number of each File ID.
	times  []blockTimes         // The times of each block.
	first  uint64               // The time of the first File ID.
	last   uint64               // The time of the last File ID.
}

// testFileTimesNew returns a blockchain of the count of blocks. With mixed, a block has 1 to 3 file records with a File ID of UUID version 7, a file record with one of version 4, or no file record,
// and the time of a File ID is the one of the File ID before it or up to 2 milliseconds later. Without mixed, each block has one file record, and each time is later than the one before it.
func testFileTimesNew(t *testing.T, count int, mixed bool) (test *testFileTimes) {
	test = &testFileTimes{chain: testFileChainNew(t), block: make(map[uuid.UUID]uint64), first: uint64(time.Now().UnixMilli())}
	test.last = test.first

	for number := 0; number < count; number++ {
		var files []blockchain.BlockRecordFile
		var times blockTimes
		kind, records := 2, 1
		if mixed {
			kind, records = mathrand.Intn(6), 1+mathrand.Intn(3)
		}

		switch kind {
		case 0:
		case 1:
			files = append(files, testFileRecord(uuid.New(), "", "version 4"))
		default:
			for ; len(files) < records; times.has = true {
				if mixed {
					test.last += uint64(mathrand.Intn(3))
				} else if len(test.ids) > 0 {
					test.last += 1 + uint64(mathrand.Intn(3))
				}
				if !times.has {
					times.min = test.last
				}
				times.max = test.last

				id := testFileIDTime(test.last)
				test.ids = append(test.ids, id)
				test.block[id] = uint64(number)
				files = append(files, testFileRecord(id, "", fmt.Sprintf("file %d", len(test.ids))))
			}
		}

		test.chain.add(files...)
		test.times = append(test.times, times)
	}

	_, test.blocks = test.chain.blocks()

	return test
}

// expected returns the result of a search for the File ID in the blocks stored, which are in ascending order: whether it is found, and otherwise the error.
// The File ID is not in the blockchain if no block is missing between the last block stored that holds earlier times only and the first block stored that holds later times only,
// or the highest block stored.
func (test *testFileTimes) expected(id uuid.UUID, stored []uint64) (found bool, err error) {
	if number, ok := test.block[id]; ok && slices.Contains(stored, number) {
		return true, nil
	} else if len(stored) == 0 {
		return false, ErrFindFileUnavailable
	}

	idTime := fileIDTime(id)
	first, last := uint64(0), stored[len(stored)-1]+1

	for _, number := range stored {
		if times := test.times[number]; times.has && times.max < idTime {
			first = number + 1
		} else if times.has && times.min > idTime {
			last = number
			break
		}
	}

	for number := first; number < last; number++ {
		if !slices.Contains(stored, number) {
			return false, ErrFindFileUnavailable
		}
	}

	return false, ErrFindFileNotFound
}

// TestFindFileTime searches for File IDs of UUID version 7 in a blockchain whose File IDs are in the order of their time: each File ID of the blockchain is found, also with the same time as others in the blocks next to it,
// and one that is not in the blockchain is not found. The search reads a few blocks of a blockchain of 256 blocks.
func TestFindFileTime(t *testing.T) {
	// Each block has one file record: the count of blocks read is the one of a binary search.
	test := testFileTimesNew(t, 256, false)
	highest := 0

	for _, id := range test.ids {
		source := testFileSourceNew(0, test.blocks)

		file, folder, err := testFileFind(t, &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: id}, source)
		if err != nil || folder || file.ID != id || !slices.Equal(file.Hash, protocol.HashData(id[:])) {
			t.Fatalf("File ID in block %d: found the File ID %s, folder %t: %v", test.block[id], file.ID, folder, err)
		}

		// Each block is read once: 9 blocks at most halve 256 blocks down to one, and the block after it ends the search.
		if sorted := slices.Compact(slices.Sorted(slices.Values(source.reads))); len(sorted) != len(source.reads) || len(source.reads) > 10 {
			t.Fatalf("File ID in block %d: blocks read %v", test.block[id], source.reads)
		}
		highest = max(highest, len(source.reads))
	}
	t.Logf("256 blocks: at most %d blocks read to find a File ID", highest)

	// A blockchain with blocks without a File ID of UUID version 7, and with File IDs of the same time.
	count := 40 + mathrand.Intn(60)
	test = testFileTimesNew(t, count, true)
	t.Logf("%d blocks with %d File IDs, times of %d milliseconds", count, len(test.ids), test.last-test.first)

	var all []uint64
	for number := range test.blocks {
		all = append(all, uint64(number))
	}

	// once checks that no block was read twice from the source.
	once := func(name string, source *testFileSource) {
		t.Helper()

		if sorted := slices.Compact(slices.Sorted(slices.Values(source.reads))); len(sorted) != len(source.reads) {
			t.Fatalf("%s: blocks read %v, of which one twice", name, source.reads)
		}
	}

	for _, id := range test.ids {
		source := testFileSourceNew(0, test.blocks)

		file, _, err := testFileFind(t, &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: id}, source)
		if err != nil || file.ID != id {
			t.Fatalf("File ID in block %d with the time %d: found the File ID %s: %v", test.block[id], fileIDTime(id)-test.first, file.ID, err)
		}
		once(fmt.Sprintf("File ID in block %d", test.block[id]), source)
	}

	// File IDs that are not in the blockchain, with each time from before the first one to after the last one.
	for idTime := test.first - 3; idTime <= test.last+3; idTime++ {
		source := testFileSourceNew(0, test.blocks)

		if _, _, err := testFileFind(t, &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: testFileIDTime(idTime)}, source); err != ErrFindFileNotFound {
			t.Fatalf("File ID with the time %d that is not in the blockchain: %v", idTime-test.first, err)
		}
		once(fmt.Sprintf("File ID with the time %d that is not in the blockchain", idTime-test.first), source)
	}

	// The blocks stored are some of the blockchain. A File ID in a block that is stored is found. Another one is not in the blockchain if the blocks stored show it, and otherwise a block is not available.
	for run := 0; run < 15; run++ {
		var stored []uint64
		for number := range test.blocks {
			if mathrand.Intn(10) < 7 {
				stored = append(stored, uint64(number))
			}
		}

		ids := slices.Clone(test.ids)
		for idTime := test.first - 3; idTime <= test.last+3; idTime++ {
			ids = append(ids, testFileIDTime(idTime))
		}

		for _, id := range ids {
			file, _, err := testFileFind(t, &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: id}, testFileSourceNew(0, test.blocks, testNumbersRanges(stored)...))

			if found, expected := test.expected(id, stored); err != expected || found && file.ID != id {
				number, inChain := test.block[id]
				t.Fatalf("blocks %v stored, File ID with the time %d, in block %d of the blockchain %t: found the File ID %s with %v, expected found %t with %v", stored, fileIDTime(id)-test.first, number, inChain, file.ID, err, found, expected)
			}
		}
	}

	// The blocks stored are those of two sources. The search reads from both.
	for run := 0; run < 10; run++ {
		var stored, storedOne, storedTwo []uint64
		for number := range test.blocks {
			switch mathrand.Intn(4) {
			case 0:
				storedOne = append(storedOne, uint64(number))
			case 1:
				storedTwo = append(storedTwo, uint64(number))
			case 2:
				storedOne, storedTwo = append(storedOne, uint64(number)), append(storedTwo, uint64(number))
			default:
				continue
			}
			stored = append(stored, uint64(number))
		}

		for _, id := range test.ids {
			one, two := testFileSourceNew(0, test.blocks, testNumbersRanges(storedOne)...), testFileSourceNew(0, test.blocks, testNumbersRanges(storedTwo)...)
			file, _, err := testFileFind(t, &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: id}, one, two)

			if found, expected := test.expected(id, stored); err != expected || found && file.ID != id {
				t.Fatalf("blocks %v and %v stored, File ID in block %d: found the File ID %s with %v, expected found %t with %v", storedOne, storedTwo, test.block[id], file.ID, err, found, expected)
			}
		}
	}
}

// TestFindFileTimeSource searches for File IDs of UUID version 7 with a source that does not deliver blocks that it stores: it is removed, and the search goes on in the blocks of the other source.
// The File ID is not in the blockchain only if each block that a source stores was read where it would be.
func TestFindFileTimeSource(t *testing.T) {
	test := testFileTimesNew(t, 64, false)
	uri := func(id uuid.UUID) *URI {
		return &URI{PeerID: test.chain.publicKey, Type: URIFileID, FileID: id}
	}

	// The first source stores every block number and delivers no block. The second one stores the blockchain.
	for _, id := range test.ids {
		silent, source := testFileSourceNew(0, nil, protocol.BlockRange{Offset: 0, Limit: math.MaxUint64}), testFileSourceNew(0, test.blocks)

		if file, _, err := testFileFind(t, uri(id), silent, source); err != nil || file.ID != id {
			t.Fatalf("File ID in block %d with a source that delivers no block: found the File ID %s: %v", test.block[id], file.ID, err)
		} else if len(silent.reads) != 1 {
			t.Fatalf("File ID in block %d: blocks %v read from the source that delivers no block, expected one", test.block[id], silent.reads)
		}
	}

	// A File ID that is not in the blockchain: between two blocks of the second source it is not found, and after its last block a block is not available, which the first source stores.
	silent, source := testFileSourceNew(0, nil, protocol.BlockRange{Offset: 0, Limit: math.MaxUint64}), testFileSourceNew(0, test.blocks)
	if _, _, err := testFileFind(t, uri(testFileIDTime(fileIDTime(test.ids[20]))), silent, source); err != ErrFindFileNotFound {
		t.Fatalf("File ID with the time of block 20 that is not in the blockchain: %v", err)
	}

	silent, source = testFileSourceNew(0, nil, protocol.BlockRange{Offset: 0, Limit: math.MaxUint64}), testFileSourceNew(0, test.blocks)
	if _, _, err := testFileFind(t, uri(testFileIDTime(test.last+1)), silent, source); err != ErrFindFileUnavailable {
		t.Fatalf("File ID with a time after the last block, with a source that stores further blocks and delivers none: %v", err)
	}

	// The first source delivers the blocks 0 to 31 only, and the second one stores the blocks 16 to 63: once the first one is removed, the blocks 0 to 15 are not available.
	// A File ID in the blocks from 16 on is found.
	for number, id := range test.ids {
		half, source := testFileSourceNew(0, test.blocks[:32], testRanges(0, 64)...), testFileSourceNew(0, test.blocks, testRanges(16, 48)...)

		file, _, err := testFileFind(t, uri(id), half, source)
		if number >= 16 && (err != nil || file.ID != id) {
			t.Fatalf("File ID in block %d: found the File ID %s: %v", number, file.ID, err)
		} else if number < 16 && err != nil && err != ErrFindFileUnavailable || err == nil && file.ID != id {
			t.Fatalf("File ID in block %d: found the File ID %s: %v", number, file.ID, err)
		}
	}

	// A File ID that is not in the blockchain, with the time of the one in a block, and the source does not deliver the block after it: that block may hold the File ID.
	for number := 0; number < 63; number++ {
		blocks := slices.Clone(test.blocks)
		blocks[number+1] = nil

		if _, _, err := testFileFind(t, uri(testFileIDTime(fileIDTime(test.ids[number]))), testFileSourceNew(0, blocks)); err != ErrFindFileUnavailable {
			t.Fatalf("File ID with the time of block %d that is not in the blockchain, block %d not delivered: %v", number, number+1, err)
		}
	}

	// No source delivers a block.
	if _, _, err := testFileFind(t, uri(test.ids[5]), testFileSourceNew(0, nil, testRanges(0, 64)...), testFileSourceNew(0, nil, testRanges(0, 64)...)); err != ErrFindFileUnavailable {
		t.Fatalf("sources that deliver no block: %v", err)
	}
}

// TestFindFileID searches for File IDs that are not of UUID version 7: each block that is stored is read from block 0 upwards, until one holds the File ID.
// The File ID is not in the blockchain only if each block up to the highest one stored was read.
func TestFindFileID(t *testing.T) {
	chain := testFileChainNew(t)
	count := 20 + mathrand.Intn(20)
	block := make(map[uuid.UUID]uint64)
	var ids []uuid.UUID

	for number := 0; number < count; number++ {
		var files []blockchain.BlockRecordFile
		for records := mathrand.Intn(3); len(files) < records; {
			// A File ID of UUID version 4, and one of version 1.
			id := uuid.New()
			if mathrand.Intn(2) == 0 {
				id[6] = 0x10 | id[6]&0x0F
			}

			ids = append(ids, id)
			block[id] = uint64(number)
			files = append(files, testFileRecord(id, "", fmt.Sprintf("file %d", len(ids))))
		}

		chain.add(files...)
	}

	_, blocks := chain.blocks()
	uri := func(id uuid.UUID) *URI {
		return &URI{PeerID: chain.publicKey, Type: URIFileID, FileID: id}
	}

	for _, id := range ids {
		source := testFileSourceNew(0, blocks)

		if file, folder, err := testFileFind(t, uri(id), source); err != nil || folder || file.ID != id || !slices.Equal(file.Hash, protocol.HashData(id[:])) {
			t.Fatalf("File ID in block %d: found the File ID %s, folder %t: %v", block[id], file.ID, folder, err)
		}

		// The blocks are read from block 0 up to the one with the File ID.
		var expected []uint64
		for number := uint64(0); number <= block[id]; number++ {
			expected = append(expected, number)
		}
		if !slices.Equal(source.reads, expected) {
			t.Fatalf("File ID in block %d: blocks read %v", block[id], source.reads)
		}
	}

	source := testFileSourceNew(0, blocks)
	if _, _, err := testFileFind(t, uri(uuid.New()), source); err != ErrFindFileNotFound || len(source.reads) != count {
		t.Fatalf("File ID that is not in the blockchain: %d of %d blocks read: %v", len(source.reads), count, err)
	}

	// The blocks stored are some of the blockchain, of two sources.
	for run := 0; run < 20; run++ {
		var stored, storedOne, storedTwo []uint64
		for number := range blocks {
			switch mathrand.Intn(5) {
			case 0:
				storedOne = append(storedOne, uint64(number))
			case 1:
				storedTwo = append(storedTwo, uint64(number))
			case 2:
				storedOne, storedTwo = append(storedOne, uint64(number)), append(storedTwo, uint64(number))
			default:
				if run%2 == 0 {
					continue
				}
				storedOne = append(storedOne, uint64(number))
			}
			stored = append(stored, uint64(number))
		}

		// Every block up to the highest one stored is stored: the blocks stored are the blocks 0 to their count - 1.
		complete := len(stored) > 0 && stored[len(stored)-1] == uint64(len(stored)-1)

		for _, id := range append(slices.Clone(ids), uuid.New()) {
			one, two := testFileSourceNew(0, blocks, testNumbersRanges(storedOne)...), testFileSourceNew(0, blocks, testNumbersRanges(storedTwo)...)
			file, _, err := testFileFind(t, uri(id), one, two)

			number, inChain := block[id]
			switch {
			case inChain && slices.Contains(stored, number):
				if err != nil || file.ID != id {
					t.Fatalf("blocks %v and %v stored, File ID in block %d: found the File ID %s: %v", storedOne, storedTwo, number, file.ID, err)
				}
			case complete:
				if err != ErrFindFileNotFound {
					t.Fatalf("blocks %v and %v stored, File ID in block %d of the blockchain %t: %v, expected %v", storedOne, storedTwo, number, inChain, err, ErrFindFileNotFound)
				}
			default:
				if err != ErrFindFileUnavailable {
					t.Fatalf("blocks %v and %v stored, File ID in block %d of the blockchain %t: %v, expected %v", storedOne, storedTwo, number, inChain, err, ErrFindFileUnavailable)
				}
			}
		}
	}
}

// TestFindFilePath searches for file records by folder and file name, from block 0 upwards. The first file record that the path names decides: one with the folder and the file name of the path
// is the file record, and one in the folder of the path or in a folder below it makes it the path of a folder. A path that ends in "/" names a folder only.
// Folder and file name are compared without regard to case. The search ends at the first block that is not read.
func TestFindFilePath(t *testing.T) {
	chain := testFileChainNew(t)

	var ids []uuid.UUID
	record := func(folder, name string) blockchain.BlockRecordFile {
		ids = append(ids, uuid.NewV7())
		return testFileRecord(ids[len(ids)-1], folder, name)
	}

	chain.add()                                                                        // Block 0
	chain.add(record("", "Readme.txt"))                                                // Block 1: File ID 0
	chain.add(record("Docs", "Paper.pdf"), record("docs", "PAPER.PDF"))                // Block 2: File ID 1, 2
	chain.add(record("Docs/Old", "x.txt"))                                             // Block 3: File ID 3
	chain.add(record("", "music"))                                                     // Block 4: File ID 4
	chain.add(record("Music/Rock", "song.mp3"), record("Docs", "paper.pdf"))           // Block 5: File ID 5, 6
	chain.add(record("Photos", "a.jpg"))                                               // Block 6: File ID 7
	chain.add(record("", "photos"), record("Photos", "b.jpg"))                         // Block 7: File ID 8, 9
	chain.add(record("straße/😂", "🚀 1.txt"), record("K", "ſ"), record("a/b", ""))      // Block 8: File ID 10, 11, 12
	chain.add(record("Late", "late.txt"), record("", "late"), record("x/y/z", "deep")) // Block 9: File ID 13, 14, 15
	chain.add(record("", "Same"), record("same/sub", "a.txt"))                         // Block 10: File ID 16, 17

	_, blocks := chain.blocks()

	const isFolder, notFound, unavailable = -1, -2, -3

	// check searches for the path in the blocks stored. expected is the number of the File ID of the file record that the path names, or one of the constants above.
	check := func(name, path string, expected int, stored ...protocol.BlockRange) {
		t.Helper()

		file, folder, err := testFileFind(t, &URI{PeerID: chain.publicKey, Type: URIPath, Path: path}, testFileSourceNew(0, blocks, stored...))

		switch {
		case expected == isFolder && (err != nil || !folder || file.ID != uuid.Nil() || len(file.Hash) != 0):
			t.Fatalf("%s: path %q: found the File ID %s, folder %t, with %v, expected a folder", name, path, file.ID, folder, err)
		case expected == notFound && err != ErrFindFileNotFound, expected == unavailable && err != ErrFindFileUnavailable:
			t.Fatalf("%s: path %q: found the File ID %s, folder %t, with %v", name, path, file.ID, folder, err)
		case expected >= 0 && (err != nil || folder || file.ID != ids[expected] || !slices.Equal(file.Hash, protocol.HashData(ids[expected][:]))):
			t.Fatalf("%s: path %q: found the File ID %s (number %d), folder %t, with %v, expected the File ID number %d", name, path, file.ID, slices.Index(ids, file.ID), folder, err, expected)
		}
	}

	for _, test := range []struct {
		path     string
		expected int
	}{
		// A file without a folder, and without regard to case.
		{"Readme.txt", 0}, {"readme.TXT", 0}, {"Readme", notFound}, {"Readme.txt/", notFound}, {"eadme.txt", notFound}, {"Readme.txt2", notFound},

		// Three file records have the folder and the file name, without regard to case: the first one.
		{"Docs/Paper.pdf", 1}, {"docs/paper.pdf", 1}, {"DOCS/PAPER.PDF", 1},

		// A folder, with a file record in it or in a folder below it.
		{"Docs", isFolder}, {"docs/", isFolder}, {"Docs/Old", isFolder}, {"DOCS/OLD/", isFolder}, {"Docs/Old/x.txt", 3},
		{"Music/Rock", isFolder}, {"music/rock/", isFolder}, {"music/rock/song.mp3", 5}, {"Rock", notFound}, {"Rock/song.mp3", notFound}, {"song.mp3", notFound},
		{"x", isFolder}, {"x/y", isFolder}, {"X/Y/Z/", isFolder}, {"x/y/z/deep", 15}, {"x/y/z/deep/", notFound}, {"y/z", notFound}, {"x/z", notFound},
		{"Doc", notFound}, {"Docs/Ol", notFound}, {"Docs/Old/x", notFound}, {"Docs/Paper", notFound}, {"Docs/x.txt", notFound}, {"Old", notFound},

		// A file and a folder of the same path: the file record that comes first decides, in the blockchain and within a block. With "/" at the end the path names the folder.
		{"music", 4}, {"MUSIC", 4}, {"music/", isFolder},
		{"photos", isFolder}, {"photos/", isFolder}, {"Photos/a.jpg", 7}, {"photos/B.JPG", 9},
		{"late", isFolder}, {"Late/late.txt", 13},
		{"same", 16}, {"SAME/", isFolder}, {"same/sub", isFolder}, {"same/sub/a.txt", 17},

		// Names are compared by character without regard to case, and stand as they are otherwise.
		{"straße/😂/🚀 1.txt", 10}, {"STRAßE/😂/🚀 1.TXT", 10}, {"strasse/😂/🚀 1.txt", notFound}, {"straße/😂/🚀  1.txt", notFound}, {"straße/😂", isFolder}, {"straße", isFolder},
		{"K/ſ", 11}, {"k/S", 11}, {"\u212a/s", 11},

		// A file record without a file name is in its folder.
		{"a/b", isFolder}, {"a/b/", isFolder}, {"a", isFolder}, {"a/", isFolder},

		// A path is split at its last "/" into folder and file name, and stands as it is otherwise. The folder without a name is the one of the file records without a folder.
		{"/Readme.txt", 0}, {"/", isFolder}, {"/Docs/Paper.pdf", notFound}, {"Docs//Paper.pdf", notFound}, {"Docs/Old//", notFound},

		{"nothing", notFound}, {"nothing/", notFound},
	} {
		check("all blocks stored", test.path, test.expected)
	}

	// The blocks 0 to 5 are stored: the blockchain ends there as far as the source stores it.
	check("blocks 0 to 5 stored", "Music/Rock/song.mp3", 5, testRanges(0, 6)...)
	check("blocks 0 to 5 stored", "Photos/a.jpg", notFound, testRanges(0, 6)...)
	check("blocks 0 to 5 stored", "photos", notFound, testRanges(0, 6)...)

	// Block 4 is not stored: the search ends there. A file record before it is found.
	check("block 4 not stored", "Docs/Paper.pdf", 1, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "Readme.txt", 0, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "Docs/Old/", isFolder, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "music", unavailable, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "Music/Rock/song.mp3", unavailable, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "Photos/a.jpg", unavailable, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "photos/", unavailable, testRanges(0, 4, 5, 5)...)
	check("block 4 not stored", "nothing", unavailable, testRanges(0, 4, 5, 5)...)

	// Block 0 is not stored.
	check("block 0 not stored", "Readme.txt", unavailable, testRanges(1, 9)...)
	check("block 0 not stored", "Docs/", unavailable, testRanges(1, 9)...)

	// The blocks of two sources: the first one stores the blocks 0 to 2 and 6 to 9, the second one the blocks 2 to 7.
	for _, test := range []struct {
		path     string
		expected int
	}{{"Readme.txt", 0}, {"Docs/Old/x.txt", 3}, {"music", 4}, {"Photos/b.jpg", 9}, {"x/y/z/deep", 15}, {"late", isFolder}, {"nothing", notFound}} {
		one, two := testFileSourceNew(0, blocks, testRanges(0, 3, 6, 4)...), testFileSourceNew(0, blocks, testRanges(2, 6)...)
		file, folder, err := testFileFind(t, &URI{PeerID: chain.publicKey, Type: URIPath, Path: test.path}, one, two)

		if test.expected == notFound && err != ErrFindFileNotFound || test.expected == isFolder && (err != nil || !folder) || test.expected >= 0 && (err != nil || file.ID != ids[test.expected]) {
			t.Fatalf("two sources: path %q: found the File ID %s, folder %t, with %v", test.path, file.ID, folder, err)
		}

		// The search ends at the block with the first file record that the path names.
		if count := map[string]int{"Readme.txt": 2, "Docs/Old/x.txt": 4, "music": 5, "Photos/b.jpg": 8, "x/y/z/deep": 10, "late": 10, "nothing": 10}[test.path]; len(one.reads)+len(two.reads) != count {
			t.Fatalf("two sources: path %q: blocks read %v and %v, expected %d blocks", test.path, one.reads, two.reads, count)
		}

		// Each block is read once, from block 0 upwards. A source is read up to the last block that it stores without a gap.
		reads := slices.Sorted(slices.Values(append(slices.Clone(one.reads), two.reads...)))
		for number, read := range reads {
			if read != uint64(number) {
				t.Fatalf("two sources: path %q: blocks read %v and %v", test.path, one.reads, two.reads)
			}
		}
		if len(reads) == 10 && (!slices.Equal(one.reads, []uint64{0, 1, 2, 8, 9}) || !slices.Equal(two.reads, []uint64{3, 4, 5, 6, 7})) {
			t.Fatalf("two sources: path %q: blocks read %v and %v", test.path, one.reads, two.reads)
		}
	}
}

// TestFindFileBlockCheck checks that a search reads a block only if it is signed by the publisher, is of the version of the search and has the block number that is read.
func TestFindFileBlockCheck(t *testing.T) {
	ids := []uuid.UUID{uuid.NewV7(), uuid.New(), uuid.NewV7(), uuid.New()}

	// Two publishers have the same file records in their blockchains.
	build := func() (chain *testFileChain, version uint64, blocks [][]byte) {
		chain = testFileChainNew(t)
		chain.add()
		for number, id := range ids {
			chain.add(testFileRecord(id, "Folder", fmt.Sprintf("file %d", number)))
		}
		version, blocks = chain.blocks()

		return chain, version, blocks
	}

	chain, _, blocks := build()
	_, _, blocksOther := build()

	// The same blockchain in version 1.
	extra := uuid.NewV7()
	chain.add(testFileRecord(extra, "", "extra"))
	if _, _, _, status := chain.chain.DeleteFiles([]uuid.UUID{extra}); status != blockchain.StatusOK {
		t.Fatalf("deleting a file: status %d", status)
	}
	version, blocksNext := chain.blocks()
	if version != 1 || len(blocksNext) != len(blocks) {
		t.Fatalf("version %d with %d blocks after the file was deleted", version, len(blocksNext))
	}

	uris := []*URI{{PeerID: chain.publicKey, Type: URIPath, Path: "folder/file 2"}, {PeerID: chain.publicKey, Type: URIPath, Path: "Folder/"}}
	for _, id := range ids {
		uris = append(uris, &URI{PeerID: chain.publicKey, Type: URIFileID, FileID: id})
	}

	// shifted delivers for each block number the block after it.
	shifted := append(slices.Clone(blocks[1:]), nil)

	for _, uri := range uris {
		if _, _, err := testFileFind(t, uri, testFileSourceNew(0, blocks)); err != nil {
			t.Fatalf("URI %s: %v", uri, err)
		}
		if _, _, err := testFileFind(t, uri, testFileSourceNew(1, blocksNext)); err != nil {
			t.Fatalf("URI %s in version 1: %v", uri, err)
		}

		for _, test := range []struct {
			name   string
			source *testFileSource
		}{
			{"blocks of another publisher", testFileSourceNew(0, blocksOther)},
			{"blocks of version 1 from a source of version 0", testFileSourceNew(0, blocksNext)},
			{"blocks of version 0 from a source of version 1", testFileSourceNew(1, blocks)},
			{"blocks with the number after the one read", testFileSourceNew(0, shifted)},
		} {
			if file, folder, err := testFileFind(t, uri, test.source); err != ErrFindFileUnavailable {
				t.Fatalf("URI %s, %s: found the File ID %s, folder %t, with %v", uri, test.name, file.ID, folder, err)
			} else if len(test.source.reads) != 1 {
				t.Fatalf("URI %s, %s: blocks read %v, expected one", uri, test.name, test.source.reads)
			}

			// With a source that delivers the blocks of the blockchain, the file record is found.
			if _, _, err := testFileFind(t, uri, test.source, testFileSourceNew(test.source.version, map[uint64][][]byte{0: blocks, 1: blocksNext}[test.source.version])); err != nil {
				t.Fatalf("URI %s, %s and the blocks of the blockchain: %v", uri, test.name, err)
			}
		}
	}
}

// TestFindFileVersion checks that a search runs in the highest version of the blockchain that a source stores blocks of, and in the version below it only if no source delivers a block of that version.
func TestFindFileVersion(t *testing.T) {
	chain := testFileChainNew(t)
	deleted, kept, pathDeleted, pathKept := uuid.NewV7(), uuid.NewV7(), uuid.New(), uuid.New()

	chain.add()
	chain.add(testFileRecord(deleted, "", "deleted by time"))
	chain.add(testFileRecord(kept, "", "kept by time"))
	chain.add(testFileRecord(pathDeleted, "Folder", "deleted"), testFileRecord(pathKept, "Folder", "kept"))
	chain.add()
	_, blocks := chain.blocks()

	// The file records are deleted in version 1, which has 4 blocks: the block of the first one has no record left. Version 2 follows.
	if _, _, _, status := chain.chain.DeleteFiles([]uuid.UUID{deleted, pathDeleted}); status != blockchain.StatusOK {
		t.Fatalf("deleting the files: status %d", status)
	}
	_, blocksOne := chain.blocks()

	extra := uuid.New()
	chain.add(testFileRecord(extra, "", "extra"))
	if _, _, _, status := chain.chain.DeleteFiles([]uuid.UUID{extra}); status != blockchain.StatusOK {
		t.Fatalf("deleting a file: status %d", status)
	}
	version, blocksTwo := chain.blocks()
	if version != 2 || len(blocks) != 5 || len(blocksOne) != 4 || len(blocksTwo) != 4 {
		t.Fatalf("version %d with %d blocks, and %d blocks in version 1", version, len(blocksTwo), len(blocksOne))
	}

	// find searches in the sources. It returns for the four file records whether each one is found: the two that are deleted in version 1, by File ID and by path, then the two that are kept.
	find := func(name string, sources func() []*testFileSource) (found [4]bool) {
		t.Helper()

		for n, uri := range []*URI{{Type: URIFileID, FileID: deleted}, {Type: URIPath, Path: "folder/deleted"}, {Type: URIFileID, FileID: kept}, {Type: URIPath, Path: "folder/kept"}} {
			uri.PeerID = chain.publicKey

			file, _, err := testFileFind(t, uri, sources()...)
			if err == nil && file.ID != []uuid.UUID{deleted, pathDeleted, kept, pathKept}[n] {
				t.Fatalf("%s: URI %s: found the File ID %s", name, uri, file.ID)
			} else if err != nil && err != ErrFindFileNotFound && err != ErrFindFileUnavailable {
				t.Fatalf("%s: URI %s: %v", name, uri, err)
			}
			found[n] = err == nil
		}

		return found
	}

	all, keptOnly, none := [4]bool{true, true, true, true}, [4]bool{false, false, true, true}, [4]bool{}

	for _, test := range []struct {
		name     string
		sources  func() []*testFileSource
		expected [4]bool
	}{
		{"version 0", func() []*testFileSource { return []*testFileSource{testFileSourceNew(0, blocks)} }, all},
		{"version 1", func() []*testFileSource { return []*testFileSource{testFileSourceNew(1, blocksOne)} }, keptOnly},
		{"versions 0 and 1", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(1, blocksOne)}
		}, keptOnly},
		{"versions 1 and 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(1, blocksOne), testFileSourceNew(0, blocks)}
		}, keptOnly},
		{"versions 0, 2 and 1", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(2, blocksTwo), testFileSourceNew(1, blocksOne)}
		}, keptOnly},

		// A version that a source reports and delivers no block of does not count.
		{"version 9 without a block, and version 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(9, nil, testRanges(0, 5)...), testFileSourceNew(0, blocks)}
		}, all},
		{"version 9 with the blocks of version 0, and version 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(9, blocks)}
		}, all},
		{"version 9 and version 2 without a block, versions 1 and 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(9, nil, testRanges(0, 5)...), testFileSourceNew(1, blocksOne), testFileSourceNew(2, nil, testRanges(0, 5)...)}
		}, keptOnly},
		{"version 9 of a source that stores no block, and version 0", func() []*testFileSource {
			return []*testFileSource{{blockSource: blockSource{version: 9}}, testFileSourceNew(0, blocks)}
		}, all},
		{"version 0 with a source that stores no block", func() []*testFileSource {
			return []*testFileSource{{blockSource: blockSource{version: 0}}, testFileSourceNew(0, blocks)}
		}, all},
		{"version 1 with two sources that deliver no block and one that delivers block 3, and version 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(1, nil, testRanges(0, 1)...), testFileSourceNew(1, nil, testRanges(1, 1)...), testFileSourceNew(1, blocksOne, testRanges(3, 1)...)}
		}, none},
		{"no version with a block", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(9, nil, testRanges(0, 5)...), testFileSourceNew(0, nil, testRanges(0, 5)...)}
		}, none},

		// A version that a source delivers one block of is the version of the search, also if the search does not read that block.
		{"block 0 of version 1, and version 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(0, blocks), testFileSourceNew(1, blocksOne, testRanges(0, 1)...)}
		}, none},
		{"block 3 of version 2, and version 0", func() []*testFileSource {
			return []*testFileSource{testFileSourceNew(2, blocksTwo, testRanges(3, 1)...), testFileSourceNew(0, blocks)}
		}, none},
	} {
		if found := find(test.name, test.sources); found != test.expected {
			t.Fatalf("%s: file records found %v, expected %v", test.name, found, test.expected)
		}
	}

	// Sources that store no block: no block is available.
	for _, uri := range []*URI{{Type: URIFileID, FileID: kept}, {Type: URIPath, Path: "folder/kept"}, {Type: URIFileID, FileID: pathKept}} {
		uri.PeerID = chain.publicKey

		if _, _, err := testFileFind(t, uri, &testFileSource{blockSource: blockSource{version: 1}}, &testFileSource{blockSource: blockSource{version: 0}}); err != ErrFindFileUnavailable {
			t.Fatalf("sources that store no block, URI %s: %v", uri, err)
		}
	}

	// The blocks of the versions below the one of the search are not part of it: the file records that are deleted in version 1 are not in the blockchain,
	// with the 4 blocks of version 1 read and the 5 blocks of version 0 stored by another source.
	for _, uri := range []*URI{{Type: URIFileID, FileID: deleted}, {Type: URIPath, Path: "folder/deleted"}, {Type: URIFileID, FileID: uuid.New()}} {
		uri.PeerID = chain.publicKey
		low, high := testFileSourceNew(0, blocks), testFileSourceNew(1, blocksOne)

		if _, _, err := testFileFind(t, uri, low, high); err != ErrFindFileNotFound || len(low.reads) != 0 {
			t.Fatalf("versions 0 and 1, URI %s: blocks %v read of version 0: %v", uri, low.reads, err)
		}
	}
}

// TestFindFileStopped checks that a search that is stopped returns ErrFindFileStopped and reads no block.
func TestFindFileStopped(t *testing.T) {
	chain := testFileChainNew(t)
	ids := []uuid.UUID{uuid.NewV7(), uuid.New()}
	chain.add(testFileRecord(ids[0], "Folder", "one"))
	chain.add(testFileRecord(ids[1], "Folder", "two"))
	_, blocks := chain.blocks()

	stop := make(chan struct{})
	close(stop)

	for _, uri := range []*URI{{Type: URIFileID, FileID: ids[0]}, {Type: URIFileID, FileID: ids[1]}, {Type: URIPath, Path: "Folder/two"}} {
		uri.PeerID = chain.publicKey
		target, _ := newFileTarget(uri)
		source := testFileSourceNew(0, blocks)

		if _, err := (&Backend{}).fileFindSources(chain.publicKey, stop, []*blockSource{&source.blockSource}, target); err != ErrFindFileStopped || len(source.reads) != 0 {
			t.Fatalf("URI %s: %d blocks read: %v", uri, len(source.reads), err)
		}
	}
}

// TestFindFileStoppedRead checks that a search that is stopped while it reads blocks returns ErrFindFileStopped: the block that is delivered after the stop is not searched.
func TestFindFileStoppedRead(t *testing.T) {
	chain := testFileChainNew(t)
	ids := []uuid.UUID{uuid.New(), testFileIDTime(uint64(time.Now().UnixMilli()) + 1000)}

	for number := 0; number < 7; number++ {
		chain.add(testFileRecord(testFileIDTime(uint64(time.Now().UnixMilli())+uint64(number)), "Folder", fmt.Sprintf("file %d", number)))
	}
	chain.add(testFileRecord(ids[0], "Folder", "one"), testFileRecord(ids[1], "Folder", "two"))
	_, blocks := chain.blocks()

	for _, uri := range []*URI{{Type: URIFileID, FileID: ids[0]}, {Type: URIFileID, FileID: ids[1]}, {Type: URIPath, Path: "Folder/two"}} {
		uri.PeerID = chain.publicKey
		target, _ := newFileTarget(uri)

		// Found in block 7 without a stop.
		if file, _, err := testFileFind(t, uri, testFileSourceNew(0, blocks)); err != nil || file.ID == uuid.Nil() {
			t.Fatalf("URI %s: %v", uri, err)
		}

		// The search is stopped while the source reads the second block.
		stop := make(chan struct{})
		source := testFileSourceNew(0, blocks)
		read := source.read
		source.read = func(blockNumber uint64) (raw []byte, found bool) {
			if len(source.reads) == 1 {
				close(stop)
			}
			return read(blockNumber)
		}

		if _, err := (&Backend{}).fileFindSources(chain.publicKey, stop, []*blockSource{&source.blockSource}, target); err != ErrFindFileStopped || len(source.reads) != 2 {
			t.Fatalf("URI %s: blocks read %v: %v", uri, source.reads, err)
		}
	}
}

// testFindPackets counts the packets that the backend sends: Announcements, Get Block messages and Swarm messages. It records the block ranges of its Get Block requests.
type testFindPackets struct {
	sync.Mutex
	announcements, getBlocks, swarms int
	requested                        []protocol.BlockRange
}

// testFindWatch records the packets that the backend sends.
func testFindWatch(backend *Backend) (packets *testFindPackets) {
	packets = &testFindPackets{}

	backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		packets.Lock()
		defer packets.Unlock()

		switch packet.Command {
		case protocol.CommandAnnouncement:
			packets.announcements++

		case protocol.CommandSwarm:
			packets.swarms++

		case protocol.CommandGetBlock:
			packets.getBlocks++
			if msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *packet}); err == nil && msg.Control == protocol.GetBlockControlRequestStart {
				packets.requested = append(packets.requested, msg.TargetBlocks...)
			}
		}
	}

	return packets
}

// reset returns the counts of the packets sent, and the block ranges requested, and starts anew.
func (packets *testFindPackets) reset() (announcements, getBlocks, swarms int, requested []protocol.BlockRange) {
	packets.Lock()
	defer packets.Unlock()

	announcements, getBlocks, swarms, requested = packets.announcements, packets.getBlocks, packets.swarms, packets.requested
	packets.announcements, packets.getBlocks, packets.swarms, packets.requested = 0, 0, 0, nil

	return announcements, getBlocks, swarms, requested
}

// testFindBackend returns a peer on the loopback address that processes packets, with a routing table that sends the requests of a lookup.
func testFindBackend(t *testing.T) (backend *Backend, network *Network) {
	backend, network = testBackendLive(t, 0)
	backend.initKademlia()
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = 3*time.Second, time.Second

	return backend, network
}

// testFindConnect adds each of the two peers to the peer list of the other.
func testFindConnect(backend *Backend, network *Network, other *Backend, networkOther *Network) (peer *PeerInfo) {
	testConnect(other, networkOther, backend, network)

	return testConnect(backend, network, other, networkOther)
}

// testFindFile finds the file record that the URI names. It fails the test if the search does not return within 30 seconds.
func testFindFile(t *testing.T, backend *Backend, uri *URI) (file blockchain.BlockRecordFile, folder bool, err error) {
	t.Helper()

	file, _, _, folder, err = testFindFileBlock(t, backend, uri)

	return file, folder, err
}

// testFindFileBlock finds the file record that the URI names, with the version of the blockchain and the number of the block that holds it. It fails the test if the search does not return within 30 seconds.
func testFindFileBlock(t *testing.T, backend *Backend, uri *URI) (file blockchain.BlockRecordFile, version, blockNumber uint64, folder bool, err error) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		file, version, blockNumber, folder, err = backend.FindFile(uri, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("URI %s: the search did not return", uri)
	}

	return file, version, blockNumber, folder, err
}

// TestFindFileOwn finds file records of the own blockchain, by File ID and by path. No packet is sent, also for a file record that the blockchain does not have.
// The blocks that are read are not stored in the blockchain cache, also with a reason set for the own Peer ID.
func TestFindFileOwn(t *testing.T) {
	testRootPeers(t)

	backend, network := testFindBackend(t)
	other, networkOther := testFindBackend(t)
	testFindConnect(backend, network, other, networkOther)
	packets := testFindWatch(backend)
	self := backend.peerPublicKey

	// The blockchain has no block.
	if _, _, err := testFindFile(t, backend, &URI{PeerID: self, Type: URIFileID, FileID: uuid.NewV7()}); err != ErrFindFileNotFound {
		t.Fatalf("blockchain without a block: %v", err)
	}

	ids := []uuid.UUID{uuid.NewV7(), uuid.New(), uuid.NewV7()}
	testFileBlock(t, backend.UserBlockchain)
	testFileBlock(t, backend.UserBlockchain, testFileRecord(ids[0], "Folder", "One.txt"))
	testFileBlock(t, backend.UserBlockchain, testFileRecord(ids[1], "Folder/Sub", "Two.txt"), testFileRecord(ids[2], "", "Three.txt"))

	// A file record in a further block is deleted: the blockchain is of version 1, with the blocks before as they were.
	deleted := uuid.NewV7()
	testFileBlock(t, backend.UserBlockchain, testFileRecord(deleted, "Folder", "Deleted.txt"))
	if height, version, _, status := backend.UserBlockchain.DeleteFiles([]uuid.UUID{deleted}); status != blockchain.StatusOK || height != 3 || version != 1 {
		t.Fatalf("deleting a file record: status %d, height %d, version %d", status, height, version)
	}

	cache := testBlockchainCache(t, backend)
	backend.Config.CacheURI = true

	for _, test := range []struct {
		uri      URI
		expected int // Number of the File ID, -1 for a folder, -2 for not found
	}{
		{URI{Type: URIFileID, FileID: ids[0]}, 0}, {URI{Type: URIFileID, FileID: ids[1]}, 1}, {URI{Type: URIFileID, FileID: ids[2]}, 2},
		{URI{Type: URIPath, Path: "folder/one.txt"}, 0}, {URI{Type: URIPath, Path: "Folder/Sub/Two.txt"}, 1}, {URI{Type: URIPath, Path: "three.txt"}, 2},
		{URI{Type: URIPath, Path: "Folder"}, -1}, {URI{Type: URIPath, Path: "folder/sub/"}, -1},
		{URI{Type: URIFileID, FileID: uuid.NewV7()}, -2}, {URI{Type: URIFileID, FileID: uuid.New()}, -2}, {URI{Type: URIPath, Path: "Folder/Three.txt"}, -2}, {URI{Type: URIPath, Path: "Sub/"}, -2},
	} {
		test.uri.PeerID = self
		file, version, blockNumber, folder, err := testFindFileBlock(t, backend, &test.uri)

		switch {
		case test.expected == -2 && err != ErrFindFileNotFound, test.expected == -1 && (err != nil || !folder), test.expected >= 0 && (err != nil || folder || file.ID != ids[test.expected] || !file.OwnerPublicKey.Equal(self)):
			t.Fatalf("URI %s: found the File ID %s, folder %t, with %v", &test.uri, file.ID, folder, err)
		}

		// The file record of number 0 is in block 1, the two others are in block 2. Nothing is returned with a file record that is not found.
		if _, _, ownVersion := backend.UserBlockchain.Header(); test.expected >= 0 && (version != ownVersion || blockNumber != uint64(1+(test.expected+1)/2)) || test.expected == -2 && blockNumber != 0 {
			t.Fatalf("URI %s: version %d and block %d returned, expected %d", &test.uri, version, blockNumber, test.expected)
		}
	}

	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 {
		t.Fatalf("own blockchain: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}
	testCacheBlocks(t, "own blockchain", cache, backend, 0)

	// A URI that names no file.
	if _, _, _, _, err := backend.FindFile(&URI{PeerID: self, Type: URIPeer}, nil); err != ErrFindFileURI {
		t.Fatalf("URI of a peer: %v", err)
	}
	if _, _, _, _, err := backend.FindFile(&URI{PeerID: self[:31], Type: URIFileID, FileID: ids[0]}, nil); err != ErrFindFileURI {
		t.Fatalf("URI with a Peer ID of 31 bytes: %v", err)
	}
	if _, _, _, _, err := backend.FindFile(nil, nil); err != ErrFindFileURI {
		t.Fatalf("no URI: %v", err)
	}
}

// testFindOwner is a publisher whose blockchain has file records, as a peer on the loopback address.
type testFindOwner struct {
	backend *Backend
	network *Network
	ids     []uuid.UUID // File IDs of UUID version 7, one per block from block 1 on, in the folder "Files" with the file name "file" and their number.
	other   uuid.UUID   // A File ID of UUID version 4 in the last block, in the folder "Other" with the file name "other".
}

// testFindOwnerNew returns a publisher with a blockchain of count+2 blocks: block 0 without a file record, count blocks with one file record each, and a last block with the other file record.
func testFindOwnerNew(t *testing.T, count int) (owner *testFindOwner) {
	owner = &testFindOwner{other: uuid.New()}
	owner.backend, owner.network = testFindBackend(t)

	testFileBlock(t, owner.backend.UserBlockchain)
	for number := 0; number < count; number++ {
		owner.ids = append(owner.ids, testFileIDTime(uint64(time.Now().UnixMilli())+uint64(number)))
		testFileBlock(t, owner.backend.UserBlockchain, testFileRecord(owner.ids[number], "Files", fmt.Sprintf("file %d", number)))
	}
	testFileBlock(t, owner.backend.UserBlockchain, testFileRecord(owner.other, "Other", "other"))

	return owner
}

// TestFindFilePeers finds file records of the blockchain of another peer: the lookup for the blockchain reports the publisher, and the blocks are requested from it with Get Block.
// A File ID of UUID version 7 is found with a few single blocks, a path with the blocks from block 0 upwards. The blocks requested are stored in the blockchain cache once a reason is set for the blockchain:
// the same URI is then found without a packet, and the blocks stored are not requested again.
func TestFindFilePeers(t *testing.T) {
	testRootPeers(t)

	count := 40 + mathrand.Intn(20)
	owner := testFindOwnerNew(t, count)
	height := uint64(count + 2)
	key := owner.backend.peerPublicKey

	backend, network := testFindBackend(t)
	testFindConnect(backend, network, owner.backend, owner.network)
	packets := testFindWatch(backend)

	number := 5 + mathrand.Intn(count-10)
	uriID := &URI{PeerID: key, Type: URIFileID, FileID: owner.ids[number]}
	t.Logf("blockchain of %d blocks, File ID in block %d", height, number+1)

	// expectSingle checks that the blocks requested are single ones, each one once, and returns them in ascending order.
	expectSingle := func(name string, requested []protocol.BlockRange) (numbers []uint64) {
		t.Helper()

		for _, blocks := range requested {
			if blocks.Limit != 1 || slices.Contains(numbers, blocks.Offset) {
				t.Fatalf("%s: blocks requested %v", name, requested)
			}
			numbers = append(numbers, blocks.Offset)
		}
		slices.Sort(numbers)

		return numbers
	}

	// Without a blockchain cache. The file record is returned with the version of the publisher and its block.
	_, _, ownerVersion := owner.backend.UserBlockchain.Header()

	if file, version, blockNumber, folder, err := testFindFileBlock(t, backend, uriID); err != nil || folder || file.ID != owner.ids[number] || !file.OwnerPublicKey.Equal(key) {
		t.Fatalf("without a blockchain cache: found the File ID %s, folder %t: %v", file.ID, folder, err)
	} else if version != ownerVersion || blockNumber != uint64(number+1) {
		t.Fatalf("without a blockchain cache: version %d and block %d returned, expected %d and %d", version, blockNumber, ownerVersion, number+1)
	}
	announcements, _, swarms, requested := packets.reset()
	if numbers := expectSingle("without a blockchain cache", requested); announcements == 0 || swarms != 1 || len(numbers) == 0 || len(numbers) > 8 || !slices.Contains(numbers, uint64(number+1)) {
		t.Fatalf("without a blockchain cache: %d Announcements, %d Swarm messages, blocks requested %v", announcements, swarms, requested)
	}

	// With a blockchain cache, and the setting CacheURI off: no block is stored, and no reason is set.
	cache := testBlockchainCache(t, backend)

	if file, _, err := testFindFile(t, backend, uriID); err != nil || file.ID != owner.ids[number] {
		t.Fatalf("setting off: found the File ID %s: %v", file.ID, err)
	}
	testCacheBlocks(t, "setting off", cache, owner.backend, 0)
	_, _, _, requested = packets.reset()
	first := expectSingle("setting off", requested)

	if stored := len(cache.Store.PublicKeys()); stored != 0 {
		t.Fatalf("setting off: %d blockchains in the store", stored)
	}

	// With the setting on: the blocks requested are stored, with the reason that keeps the blocks stored.
	backend.Config.CacheURI = true
	start := time.Now().Truncate(time.Second)

	if file, _, err := testFindFile(t, backend, uriID); err != nil || file.ID != owner.ids[number] {
		t.Fatalf("setting on: found the File ID %s: %v", file.ID, err)
	}
	_, _, _, requested = packets.reset()
	numbers := expectSingle("setting on", requested)
	if !slices.Equal(numbers, first) {
		t.Fatalf("setting on: blocks requested %v, and %v before", numbers, first)
	}
	testCacheBlocks(t, "setting on", cache, owner.backend, 0, testNumbersRanges(numbers)...)

	reasons := testCacheReasons(t, cache, key)
	if reason := reasons[cacheReasonURI]; len(reasons) != 1 || reason.Copy || reason.Since.Before(start) || reason.Last.Before(reason.Since) {
		t.Fatalf("setting on: reasons %v, expected the one of a URI", reasons)
	}

	// The same URI again: found in the blocks stored, without a packet. The reason is as it was set.
	if err := cache.Store.WriteReasons(key, map[uint8]blockchain.MultiReason{cacheReasonURI: {Since: start.Add(-30 * time.Minute), Last: start.Add(-20 * time.Minute)}}); err != nil {
		t.Fatal(err)
	}

	if file, _, err := testFindFile(t, backend, uriID); err != nil || file.ID != owner.ids[number] {
		t.Fatalf("same URI again: found the File ID %s: %v", file.ID, err)
	}
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 {
		t.Fatalf("same URI again: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}
	if reason := testCacheReasons(t, cache, key)[cacheReasonURI]; !reason.Last.Equal(start.Add(-20 * time.Minute)) {
		t.Fatalf("same URI again: reason last set %s, expected it as stored", reason.Last)
	}

	// Another File ID: the blocks stored are not requested again.
	if file, _, err := testFindFile(t, backend, &URI{PeerID: key, Type: URIFileID, FileID: owner.ids[number+2]}); err != nil || file.ID != owner.ids[number+2] {
		t.Fatalf("another File ID: found the File ID %s: %v", file.ID, err)
	}
	_, _, _, requested = packets.reset()
	another := expectSingle("another File ID", requested)
	for _, requestedNumber := range another {
		if slices.Contains(numbers, requestedNumber) {
			t.Fatalf("another File ID: blocks requested %v, of which block %d was stored", requested, requestedNumber)
		}
		numbers = append(numbers, requestedNumber)
	}
	slices.Sort(numbers)
	testCacheBlocks(t, "another File ID", cache, owner.backend, 0, testNumbersRanges(numbers)...)

	// A block that is requested sets the reason again: it keeps the time it was first set.
	if reason := testCacheReasons(t, cache, key)[cacheReasonURI]; !reason.Since.Equal(start.Add(-30*time.Minute)) || reason.Last.Before(start) != (len(another) == 0) {
		t.Fatalf("another File ID: %d blocks requested, reason first set %s, last set %s", len(another), reason.Since, reason.Last)
	}

	// A path: the blocks from block 0 upwards that are not stored are requested, up to the block with the file record.
	pathNumber := number + 3
	uriPath := &URI{PeerID: key, Type: URIPath, Path: fmt.Sprintf("files/FILE %d", pathNumber)}

	if _, version, blockNumber, _, err := testFindFileBlock(t, backend, uriPath); err != nil || version != ownerVersion || blockNumber != uint64(pathNumber+1) {
		t.Fatalf("path: version %d and block %d returned, expected %d and %d: %v", version, blockNumber, ownerVersion, pathNumber+1, err)
	}
	if file, folder, err := testFindFile(t, backend, uriPath); err != nil || folder || file.ID != owner.ids[pathNumber] {
		t.Fatalf("path: found the File ID %s, folder %t: %v", file.ID, folder, err)
	}

	_, _, _, requested = packets.reset()
	var missing []uint64
	for block := uint64(0); block <= uint64(pathNumber+1); block++ {
		if !slices.Contains(numbers, block) {
			missing = append(missing, block)
		}
	}
	// A request is for the blocks up to the next one stored. The last request is for the blocks that the publisher stores from its first block on, and ends at the block with the file record.
	for index, expected := range testNumbersRanges(missing) {
		if index >= len(requested) || requested[index].Offset != expected.Offset || requested[index].Limit < expected.Limit || index < len(requested)-1 && requested[index].Limit != expected.Limit {
			t.Fatalf("path: blocks requested %v, blocks that were not stored %v", requested, testNumbersRanges(missing))
		}
	}
	if len(requested) != len(testNumbersRanges(missing)) {
		t.Fatalf("path: blocks requested %v, blocks that were not stored %v", requested, testNumbersRanges(missing))
	}

	header, found, err := cache.Store.ReadBlockchainHeader(key)
	if err != nil || !found || header.Height < uint64(pathNumber+2) {
		t.Fatalf("path: blocks %v stored, found %t: %v", header.Blocks, found, err)
	}

	// The same path again, and the folder: found in the blocks stored, without a packet.
	if file, _, err := testFindFile(t, backend, uriPath); err != nil || file.ID != owner.ids[pathNumber] {
		t.Fatalf("same path again: found the File ID %s: %v", file.ID, err)
	}
	if _, folder, err := testFindFile(t, backend, &URI{PeerID: key, Type: URIPath, Path: "Files/"}); err != nil || !folder {
		t.Fatalf("folder: folder %t: %v", folder, err)
	}
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 {
		t.Fatalf("same path again: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}

	// A File ID of UUID version 4, in the last block: each block is read, and stored.
	if _, version, blockNumber, _, err := testFindFileBlock(t, backend, &URI{PeerID: key, Type: URIFileID, FileID: owner.other}); err != nil || version != ownerVersion || blockNumber != uint64(len(owner.ids)+1) {
		t.Fatalf("File ID of UUID version 4: version %d and block %d returned, expected %d and %d: %v", version, blockNumber, ownerVersion, len(owner.ids)+1, err)
	}
	if file, _, err := testFindFile(t, backend, &URI{PeerID: key, Type: URIFileID, FileID: owner.other}); err != nil || file.ID != owner.other {
		t.Fatalf("File ID of version 4: found the File ID %s: %v", file.ID, err)
	}
	testCacheBlocks(t, "File ID of version 4", cache, owner.backend, 0, testRanges(0, height)...)
	packets.reset()

	// File records that the blockchain does not have: the lookup runs, and no block is requested since each one is stored.
	for _, uri := range []*URI{{Type: URIFileID, FileID: uuid.New()}, {Type: URIFileID, FileID: testFileIDTime(fileIDTime(owner.ids[3]))}, {Type: URIPath, Path: "Files/file"}, {Type: URIPath, Path: "File/"}} {
		uri.PeerID = key

		if file, folder, err := testFindFile(t, backend, uri); err != ErrFindFileNotFound {
			t.Fatalf("URI %s: found the File ID %s, folder %t, with %v", uri, file.ID, folder, err)
		}
		if announcements, getBlocks, swarms, _ := packets.reset(); announcements == 0 || getBlocks != 0 || swarms != 1 {
			t.Fatalf("URI %s: %d Announcements, %d Get Block messages and %d Swarm messages sent", uri, announcements, getBlocks, swarms)
		}
	}

	// The blockchain of a peer that no peer stores a block of.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := testFindFile(t, backend, &URI{PeerID: unknown, Type: URIFileID, FileID: owner.ids[0]}); err != ErrFindFileUnavailable {
		t.Fatalf("blockchain that no peer stores: %v", err)
	}
}

// TestFindFileStored finds file records in the blocks that other peers store in their blockchain cache, while the publisher is not reached: the blocks that a search requested are served to the next peer.
// The search runs in the highest version that a peer stores: a file record that the publisher deleted is found while no peer stores a block of the new version.
func TestFindFileStored(t *testing.T) {
	testRootPeers(t)

	owner := testFindOwnerNew(t, 8)
	key := owner.backend.peerPublicKey
	uriID := &URI{PeerID: key, Type: URIFileID, FileID: owner.ids[4]}
	uriPath := &URI{PeerID: key, Type: URIPath, Path: "other/other"}

	// The first peer finds both file records at the publisher and stores the blocks.
	first, networkFirst := testFindBackend(t)
	cacheFirst := testBlockchainCache(t, first)
	first.Config.CacheURI = true
	peerOwner := testFindConnect(first, networkFirst, owner.backend, owner.network)

	if file, _, err := testFindFile(t, first, uriID); err != nil || file.ID != owner.ids[4] {
		t.Fatalf("first peer, File ID: found the File ID %s: %v", file.ID, err)
	}
	if file, _, err := testFindFile(t, first, uriPath); err != nil || file.ID != owner.other {
		t.Fatalf("first peer, path: found the File ID %s: %v", file.ID, err)
	}
	testCacheBlocks(t, "first peer", cacheFirst, owner.backend, 0, testRanges(0, 10)...)

	// The second peer has the first one in its peer list, and not the publisher.
	second, networkSecond := testFindBackend(t)
	testFindConnect(second, networkSecond, first, networkFirst)
	packets := testFindWatch(second)

	if file, _, err := testFindFile(t, second, uriID); err != nil || file.ID != owner.ids[4] || !file.OwnerPublicKey.Equal(key) {
		t.Fatalf("second peer, File ID: found the File ID %s: %v", file.ID, err)
	}
	if file, _, err := testFindFile(t, second, uriPath); err != nil || file.ID != owner.other {
		t.Fatalf("second peer, path: found the File ID %s: %v", file.ID, err)
	}
	if _, getBlocks, swarms, _ := packets.reset(); getBlocks == 0 || swarms != 2 {
		t.Fatalf("second peer: %d Get Block messages and %d Swarm messages sent", getBlocks, swarms)
	}

	// The publisher deletes the file record with the File ID: its blockchain is of version 1. The first peer is not connected to it any more.
	first.PeerlistRemove(peerOwner)

	if _, version, _, status := owner.backend.UserBlockchain.DeleteFiles([]uuid.UUID{owner.ids[4]}); status != blockchain.StatusOK || version != 1 {
		t.Fatalf("deleting the file: status %d, version %d", status, version)
	}

	if file, _, err := testFindFile(t, second, uriID); err != nil || file.ID != owner.ids[4] {
		t.Fatalf("second peer after the file was deleted, without the publisher: found the File ID %s: %v", file.ID, err)
	}

	// The second peer has the publisher in its peer list as well: the search runs in version 1.
	testFindConnect(second, networkSecond, owner.backend, owner.network)

	if file, _, err := testFindFile(t, second, uriID); err != ErrFindFileNotFound {
		t.Fatalf("second peer after the file was deleted, with the publisher: found the File ID %s: %v", file.ID, err)
	}
	if file, _, err := testFindFile(t, second, uriPath); err != nil || file.ID != owner.other {
		t.Fatalf("second peer after the file was deleted, path: found the File ID %s: %v", file.ID, err)
	}

	// A peer with a blockchain cache stores the blocks of version 1 that it requested, which has 9 blocks. The block of version 0 that it stored is deleted.
	third, networkThird := testFindBackend(t)
	cacheThird := testBlockchainCache(t, third)
	third.Config.CacheURI = true
	if err := cacheThird.storeBlock(key, testCacheRaw(t, cacheFirst, key, 0, 5), cacheReasonURI); err != nil {
		t.Fatalf("storing block 5 of version 0: %v", err)
	}
	testFindConnect(third, networkThird, first, networkFirst)
	testFindConnect(third, networkThird, owner.backend, owner.network)

	// The block of version 0 that the third peer stores holds the file record: it is found there.
	if file, _, err := testFindFile(t, third, uriID); err != nil || file.ID != owner.ids[4] {
		t.Fatalf("third peer, File ID in a block stored: found the File ID %s: %v", file.ID, err)
	}
	if file, _, err := testFindFile(t, third, uriPath); err != nil || file.ID != owner.other {
		t.Fatalf("third peer, path: found the File ID %s: %v", file.ID, err)
	}
	testCacheBlocks(t, "third peer", cacheThird, owner.backend, 1, testRanges(0, 9)...)

	if file, _, err := testFindFile(t, third, uriID); err != ErrFindFileNotFound {
		t.Fatalf("third peer with the blocks of version 1: found the File ID %s: %v", file.ID, err)
	}
}

// testCacheRaw returns a block that the cache stores.
func testCacheRaw(t *testing.T, cache *BlockchainCache, publicKey ed25519.PublicKey, version, number uint64) (raw []byte) {
	t.Helper()

	raw, found := cache.Store.ReadBlock(publicKey, version, number)
	if !found {
		t.Fatalf("block %d of version %d is not stored", number, version)
	}

	return raw
}

// TestFindFileAsk checks which blocks a peer is asked for: a peer that another peer reported, which is not in the peer list, is looked up first.
func TestFindFileAsk(t *testing.T) {
	testRootPeers(t)

	previous := swarmRequestTimeout
	swarmRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { swarmRequestTimeout = previous })

	owner := testFindOwnerNew(t, 3)
	key := owner.backend.peerPublicKey

	backend, network := testFindBackend(t)
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = 2*time.Second, 300*time.Millisecond
	peer := testFindConnect(backend, network, owner.backend, owner.network)

	if source := backend.fileFindAsk(key, peer); source == nil || source.peer != peer || source.version != 0 || !slices.Equal(source.stored, testRanges(0, 5)) {
		t.Fatalf("peer of the peer list: %+v", source)
	}

	// The peer as another peer reports it.
	if source := backend.fileFindAsk(key, &PeerInfo{Backend: backend, PublicKey: key, isVirtual: true}); source == nil || source.peer != peer || !slices.Equal(source.stored, testRanges(0, 5)) {
		t.Fatalf("peer as reported: %+v", source)
	}

	// A peer that the lookup for it does not find, and a blockchain that the peer stores no block of.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	if source := backend.fileFindAsk(key, &PeerInfo{Backend: backend, PublicKey: unknown, isVirtual: true}); source != nil {
		t.Fatalf("peer that is reported and not found: %+v", source)
	}
	if source := backend.fileFindAsk(unknown, peer); source != nil {
		t.Fatalf("blockchain that the peer stores no block of: %+v", source)
	}

	// A peer that does not answer.
	_, silent := testSocket(t)
	peerSilent, _ := backend.PeerlistAdd(unknown, &Connection{backend: backend, Network: network, Address: silent, PortInternal: uint16(silent.Port)})
	if source := backend.fileFindAsk(key, peerSilent); source != nil {
		t.Fatalf("peer that does not answer: %+v", source)
	}
}

// TestFindFileReported checks that a peer that several peers report as storing the blockchain is asked once which blocks it stores,
// and that the blockchain record of the owner of the blockchain is returned: the one with the latest time.
func TestFindFileReported(t *testing.T) {
	testRootPeers(t)

	owner := testFindOwnerNew(t, 3)
	key := owner.backend.peerPublicKey

	backend, network := testFindBackend(t)
	other, networkOther := testFindBackend(t)
	peer := testFindConnect(backend, network, owner.backend, owner.network)
	testFindConnect(backend, network, other, networkOther)
	packets := testFindWatch(backend)

	// Each peer that the lookup asks reports the publisher twice: as the peer of the peer list, and as a peer with an address.
	asked := 0
	recordTime := time.Now().Add(-time.Hour)
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			asked++
			request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info, Storing: []*dht.Node{
				{ID: key, Info: &BlockchainStoring{Peer: peer, Version: 1, Count: 5, Time: recordTime.Add(time.Minute)}},
				{ID: key, Info: &BlockchainStoring{Peer: &PeerInfo{Backend: backend, PublicKey: key, isVirtual: true}, Version: 2, Count: 6, Time: recordTime.Add(2 * time.Minute)}},
				{ID: key, Info: &BlockchainStoring{Peer: peer, Version: 3, Count: 7, Time: recordTime}},
			}})
			request.Done()
		}
	}

	sources, ownerRecord, reached, err := backend.fileFindPeers(key, nil)
	if err != nil || !reached || len(sources) != 1 || sources[0].peer != peer || !slices.Equal(sources[0].stored, testRanges(0, 5)) {
		t.Fatalf("%d sources, a peer reached %t: %v", len(sources), reached, err)
	}
	if ownerRecord == nil || ownerRecord.Version != 2 || ownerRecord.Count != 6 {
		t.Fatalf("blockchain record of the owner: %+v", ownerRecord)
	}

	// A blockchain whose owner is not reported: the peers report the publisher as a peer that stores it.
	if _, ownerRecord, reached, err := backend.fileFindPeers(other.peerPublicKey, nil); err != nil || ownerRecord != nil || !reached {
		t.Fatalf("blockchain whose owner is not reported: blockchain record %+v, a peer reached %t: %v", ownerRecord, reached, err)
	}
	packets.reset()
	asked = 0

	if _, _, _, err := backend.fileFindPeers(key, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, swarms, _ := packets.reset(); asked != 2 || swarms != 1 {
		t.Fatalf("%d peers asked by the lookup, %d Swarm messages sent", asked, swarms)
	}

	// The peers that the lookup asks do not answer: no peer is reached.
	asked = 0
	answering := ed25519.PublicKey(nil)
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			asked++
			if bytes.Equal(node.ID, answering) {
				request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info})
			}
			request.Done()
		}
	}

	if sources, ownerRecord, reached, err := backend.fileFindPeers(key, nil); err != nil || reached || len(sources) != 0 || ownerRecord != nil || asked != 2 {
		t.Fatalf("no peer answers: %d peers asked, a peer reached %t, %d sources: %v", asked, reached, len(sources), err)
	}

	// One peer answers, on the first path of the lookup: a peer is reached.
	answering = other.peerPublicKey
	if _, _, reached, err := backend.fileFindPeers(key, nil); err != nil || !reached {
		t.Fatalf("one peer answers: a peer reached %t: %v", reached, err)
	}

	// The peer that answers is the peer of the trust list, which is not in the routing table: it is reached on the second path of the lookup.
	rootPeers[publicKey2Array(other.peerPublicKey)] = &rootPeer{publicKey: other.peerPublicKey, backend: backend}
	backend.nodesDHT.RemoveNode(other.peerPublicKey)

	if _, _, reached, err := backend.fileFindPeers(key, nil); err != nil || !reached {
		t.Fatalf("the peer of the trust list answers: a peer reached %t: %v", reached, err)
	}

	// A peer without a peer to ask reaches none.
	alone, _ := testFindBackend(t)
	if sources, _, reached, err := alone.fileFindPeers(key, nil); err != nil || reached || len(sources) != 0 {
		t.Fatalf("no peer to ask: a peer reached %t, %d sources: %v", reached, len(sources), err)
	}
}

// TestFindFileStop checks that closing stop ends a search that waits for the lookup and for a peer that does not answer.
func TestFindFileStop(t *testing.T) {
	testRootPeers(t)

	owner := testFindOwnerNew(t, 3)
	key := owner.backend.peerPublicKey

	// The peer has the publisher in its peer list, and the publisher does not process the packets of the peer: it does not have it in its peer list.
	backend, network := testFindBackend(t)
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = 20*time.Second, 20*time.Second
	_, silent := testSocket(t)
	backend.PeerlistAdd(key, &Connection{backend: backend, Network: network, Address: silent, PortInternal: uint16(silent.Port)})

	stop := make(chan struct{})
	result := make(chan error, 1)
	started := time.Now()

	go func() {
		_, _, _, _, err := backend.FindFile(&URI{PeerID: key, Type: URIFileID, FileID: owner.ids[0]}, stop)
		result <- err
	}()

	select {
	case err := <-result:
		t.Fatalf("search returned before it was stopped: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	close(stop)

	select {
	case err := <-result:
		if err != ErrFindFileStopped {
			t.Fatalf("search that was stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("search did not return within 5 seconds after it was stopped")
	}
	t.Logf("search stopped after %s", time.Since(started).Round(time.Millisecond))
}

// TestFindFileReplaced checks that each file record of a blockchain is found by its File ID after one of them was replaced, which the update of a file is: in the same block, in the new version.
func TestFindFileReplaced(t *testing.T) {
	testRootPeers(t)

	backend, _ := testFindBackend(t)
	chain := backend.UserBlockchain
	self := backend.peerPublicKey

	// A block without a file record, then 12 blocks with one file record each. The File IDs are those that the blockchain sets.
	testFileBlock(t, chain)

	var files []blockchain.BlockRecordFile
	for n := 0; n < 12; n++ {
		file := testFileRecord(uuid.Nil(), "Files", fmt.Sprintf("file %d", n))
		list := []blockchain.BlockRecordFile{file}
		if _, _, status := chain.AddFiles(list); status != blockchain.StatusOK {
			t.Fatalf("adding file %d: status %d", n, status)
		}
		files = append(files, list[0])

		time.Sleep(2 * time.Millisecond)
	}

	// expect finds each file record by its File ID.
	expect := func(name string, expectVersion uint64) {
		t.Helper()

		for n, file := range files {
			found, version, blockNumber, _, err := testFindFileBlock(t, backend, &URI{PeerID: self, Type: URIFileID, FileID: file.ID})
			if err != nil || found.ID != file.ID || version != expectVersion || blockNumber != uint64(n+1) {
				t.Fatalf("%s: file %d found in block %d of version %d, expected block %d of version %d: %v", name, n, blockNumber, version, n+1, expectVersion, err)
			} else if !slices.EqualFunc(found.Tags, file.Tags, func(a, b blockchain.BlockRecordFileTag) bool { return a.Type == b.Type && bytes.Equal(a.Data, b.Data) }) {
				t.Fatalf("%s: file %d found with other tags", name, n)
			}
		}
	}

	expect("as added", 0)

	// The first, a middle and the last file get another name, one after the other.
	for round, n := range []int{0, 5, 11} {
		files[n].Tags = []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, fmt.Sprintf("renamed %d", n)), blockchain.TagFromText(blockchain.TagFolder, "Files")}

		if height, version, status := chain.ReplaceFiles([]blockchain.BlockRecordFile{files[n]}); status != blockchain.StatusOK || height != 13 || version != uint64(round+1) {
			t.Fatalf("replacing file %d: status %d, height %d, version %d", n, status, height, version)
		}

		expect(fmt.Sprintf("file %d replaced", n), uint64(round+1))
	}
}
