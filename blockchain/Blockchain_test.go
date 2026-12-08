/*
File Name:  Blockchain_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/PeernetOfficial/core/blockchainfile"
	"github.com/PeernetOfficial/core/protocol"
)

// TestGetBlockRawVersion checks that a block is returned only if the blockchain is of the version asked for.
func TestGetBlockRawVersion(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	height := uint64(2 + mathrand.Intn(5))
	t.Logf("blockchain of %d blocks", height)

	chain := testChain(t, privateKey, int(height), 10)

	// expect checks which blocks of the version are returned: the blocks 0 to height-1 if it is the version of the blockchain, otherwise none.
	expect := func(name string, version uint64, isVersion bool) {
		t.Helper()

		for n := uint64(0); n <= height; n++ {
			raw, status, err := chain.GetBlockRawVersion(version, n)

			if isVersion && n < height {
				if err != nil || status != StatusOK || !bytes.Equal(raw, testChainBlock(t, chain, n)) {
					t.Errorf("%s: block %d of version %d returned status %d (%v), or it differs from the block", name, n, version, status, err)
				}
			} else if err == nil || status != StatusBlockNotFound || raw != nil {
				t.Errorf("%s: block %d of version %d returned status %d (%v), expected that it is not found", name, n, version, status, err)
			}
		}
	}

	expect("version 0", 0, true)
	expect("version 0, asked for version 1", 1, false)

	// The blockchain is deleted and gets blocks of version 1 with the same numbers.
	if status, err := chain.DeleteBlockchain(); status != StatusOK || err != nil {
		t.Fatalf("deleting the blockchain: status %d (%v)", status, err)
	}
	testChainAppend(t, chain, int(height), 10)

	expect("version 1, asked for version 0", 0, false)
	expect("version 1", 1, true)
}

// testChainBlocks returns the blocks of the blockchain.
func testChainBlocks(t *testing.T, chain *Blockchain) (blocks [][]byte) {
	_, height, _ := chain.Header()
	for n := uint64(0); n < height; n++ {
		blocks = append(blocks, testChainBlock(t, chain, n))
	}

	return blocks
}

// testChainExpect checks that the blockchain is of the version and holds the blocks, each with the hash of the block before it.
func testChainExpect(t *testing.T, name string, chain *Blockchain, version uint64, blocks [][]byte) {
	t.Helper()

	if _, gotHeight, gotVersion := chain.Header(); gotHeight != uint64(len(blocks)) || gotVersion != version {
		t.Fatalf("%s: blockchain of height %d and version %d, expected %d and %d", name, gotHeight, gotVersion, len(blocks), version)
	}

	lastHash := make([]byte, protocol.HashSize)
	for n, raw := range blocks {
		if got := testChainBlock(t, chain, uint64(n)); !bytes.Equal(got, raw) {
			t.Fatalf("%s: block %d differs from the block", name, n)
		}

		block, err := decodeBlock(raw, chain.publicKey)
		if err != nil || block.Number != uint64(n) || block.BlockchainVersion != version || !bytes.Equal(block.LastBlockHash, lastHash) {
			t.Fatalf("%s: block %d has the number %d and the version %d, or not the hash of the block before it (%v)", name, n, block.Number, block.BlockchainVersion, err)
		}
		lastHash = protocol.HashData(raw)
	}

	if _, status, _ := chain.GetBlockRaw(uint64(len(blocks))); status != StatusBlockNotFound {
		t.Fatalf("%s: reading the block at the height returned status %d", name, status)
	}
}

// testChainReopen closes the blockchain and opens it again from its file.
func testChainReopen(t *testing.T, name string, chain *Blockchain) (reopened *Blockchain) {
	t.Helper()

	if err := chain.Close(); err != nil {
		t.Fatalf("%s: closing the blockchain: %v", name, err)
	}

	reopened, err := Init(chain.privateKey, filepath.Dir(chain.path))
	if err != nil {
		t.Fatalf("%s: opening the blockchain again: %v", name, err)
	}
	t.Cleanup(func() { reopened.Close() })

	reopened.BlockchainUpdate = chain.BlockchainUpdate

	return reopened
}

// TestBlockchainFile checks that the blockchain is stored in the blockchain file of its public key, which is marked as permanent, and is the same after it is opened again:
// after blocks are appended, after records are deleted, which gives the blocks of a new version, and after the blockchain is deleted.
// The callback BlockchainUpdate is called for each change, and reads the blockchain.
func TestBlockchainFile(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	directory := filepath.Join(t.TempDir(), "directory that does not exist")
	chain, err := Init(privateKey, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Close() })

	// Each write to the blockchain file is flushed to disk.
	if !chain.file.SyncWrites {
		t.Fatal("the writes to the blockchain file are not flushed to disk")
	}

	// The callback notes the change and reads the header and the last block.
	type update struct{ oldHeight, oldVersion, newHeight, newVersion uint64 }
	var updates []update
	chain.BlockchainUpdate = func(updated *Blockchain, oldHeight, oldVersion, newHeight, newVersion uint64) {
		updates = append(updates, update{oldHeight, oldVersion, newHeight, newVersion})

		if _, height, version := updated.Header(); height != newHeight || version != newVersion {
			t.Errorf("callback: header of height %d and version %d, called with %d and %d", height, version, newHeight, newVersion)
		} else if newHeight > 0 {
			testChainBlock(t, updated, newHeight-1)
		}
	}

	// expectUpdates checks the calls of the callback since the last check.
	expectUpdates := func(name string, expected ...update) {
		t.Helper()

		if !slices.Equal(updates, expected) {
			t.Fatalf("%s: callback called with %v, expected %v", name, updates, expected)
		}
		updates = nil
	}

	// expectFile checks the blockchain file while the blockchain is closed.
	expectFile := func(name string, version, count uint64) {
		t.Helper()

		file, err := blockchainfile.Open(filepath.Join(directory, hex.EncodeToString(publicKey)+".blockchain"), publicKey, false)
		if err != nil {
			t.Fatalf("%s: opening the blockchain file: %v", name, err)
		}
		defer file.Close()

		if !file.Permanent() || file.Rebuilt() || file.Version() != version || file.Count() != count {
			t.Fatalf("%s: file permanent %t, rebuilt %t, of version %d with %d blocks, expected permanent, version %d and %d blocks", name, file.Permanent(), file.Rebuilt(), file.Version(), file.Count(), version, count)
		}
	}

	testChainExpect(t, "new", chain, 0, nil)
	expectFile("new", 0, 0)
	chain = testChainReopen(t, "new", chain)
	testChainExpect(t, "new, opened again", chain, 0, nil)

	// Blocks are appended.
	height := 5 + mathrand.Intn(20)
	testChainAppend(t, chain, height, 10+mathrand.Intn(500))
	blocks := testChainBlocks(t, chain)

	var expected []update
	for n := 0; n < height; n++ {
		expected = append(expected, update{uint64(n), 0, uint64(n + 1), 0})
	}
	expectUpdates("blocks appended", expected...)

	testChainExpect(t, "blocks appended", chain, 0, blocks)
	chain = testChainReopen(t, "blocks appended", chain)
	testChainExpect(t, "blocks appended, opened again", chain, 0, blocks)

	// An append without a record changes nothing.
	if gotHeight, gotVersion, status := chain.Append(nil); status != StatusOK || gotHeight != uint64(height) || gotVersion != 0 {
		t.Fatalf("append without a record: status %d, height %d, version %d", status, gotHeight, gotVersion)
	}
	expectUpdates("append without a record")

	// The record of every third block is deleted: the other blocks follow as the blocks of the next version.
	record := 0
	newHeight, newVersion, status := chain.IterateDeleteRecord(nil, func(*BlockRecordRaw) (deleteAction int) {
		if record++; record%3 == 0 {
			return 1
		}
		return 0
	})

	if kept := uint64(height - height/3); status != StatusOK || newHeight != kept || newVersion != 1 {
		t.Fatalf("records deleted: status %d, height %d, version %d, expected height %d and version 1", status, newHeight, newVersion, kept)
	}
	expectUpdates("records deleted", update{uint64(height), 0, newHeight, 1})

	refactored := testChainBlocks(t, chain)
	for n, kept := 0, 0; n < height; n++ {
		if (n+1)%3 == 0 {
			continue
		}

		old, _ := decodeBlock(blocks[n], publicKey)
		if block, _ := decodeBlock(refactored[kept], publicKey); !bytes.Equal(block.RecordsRaw[0].Data, old.RecordsRaw[0].Data) {
			t.Fatalf("records deleted: block %d does not hold the record of the block %d from before", kept, n)
		}
		kept++
	}

	testChainExpect(t, "records deleted", chain, 1, refactored)
	chain = testChainReopen(t, "records deleted", chain)
	testChainExpect(t, "records deleted, opened again", chain, 1, refactored)

	// No record is deleted: the blockchain stays.
	if gotHeight, gotVersion, status := chain.IterateDeleteRecord(nil, func(*BlockRecordRaw) (deleteAction int) { return 0 }); status != StatusOK || gotHeight != newHeight || gotVersion != 1 {
		t.Fatalf("no record deleted: status %d, height %d, version %d", status, gotHeight, gotVersion)
	}
	expectUpdates("no record deleted")

	// The blockchain is deleted, and gets blocks again.
	if status, err := chain.DeleteBlockchain(); status != StatusOK || err != nil {
		t.Fatalf("deleting the blockchain: status %d (%v)", status, err)
	}
	expectUpdates("blockchain deleted", update{newHeight, 1, 0, 2})

	testChainExpect(t, "blockchain deleted", chain, 2, nil)
	chain = testChainReopen(t, "blockchain deleted", chain)
	testChainExpect(t, "blockchain deleted, opened again", chain, 2, nil)

	testChainAppend(t, chain, 3, 50)
	blocks = testChainBlocks(t, chain)
	expectUpdates("blocks appended again", update{0, 2, 1, 2}, update{1, 2, 2, 2}, update{2, 2, 3, 2})

	chain = testChainReopen(t, "blocks appended again", chain)
	testChainExpect(t, "blocks appended again, opened again", chain, 2, blocks)

	if err := chain.Close(); err != nil {
		t.Fatal(err)
	}
	expectFile("closed", 2, 3)
}

// testChainFile returns the bytes of the blockchain file of a new blockchain with the count of blocks, its blocks and the file offset of each block. The last offset is the size of the file.
func testChainFile(t *testing.T, privateKey ed25519.PrivateKey, height int) (data []byte, blocks [][]byte, offsets []int) {
	chain := testChain(t, privateKey, height, 10+mathrand.Intn(300))
	blocks = testChainBlocks(t, chain)

	if err := chain.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(chain.path)
	if err != nil {
		t.Fatal(err)
	}

	offsets = []int{blockchainfile.HeaderSize}
	for _, raw := range blocks {
		offsets = append(offsets, offsets[len(offsets)-1]+len(raw))
	}

	if offsets[height] != len(data) {
		t.Fatalf("blockchain file of %d bytes, expected one header and blocks of %d bytes", len(data), offsets[height]-blockchainfile.HeaderSize)
	}

	return data, blocks, offsets
}

// testChainInit writes the data as the blockchain file of the private key into a new directory and opens the blockchain. It returns the path of the file.
func testChainInit(t *testing.T, privateKey ed25519.PrivateKey, data []byte) (chain *Blockchain, path string, err error) {
	directory := t.TempDir()
	path = filepath.Join(directory, blockchainfile.FileName(privateKey.Public().(ed25519.PublicKey)))
	if err := os.WriteFile(path, data, 0666); err != nil {
		t.Fatal(err)
	}

	if chain, err = Init(privateKey, directory); err == nil {
		t.Cleanup(func() { chain.Close() })
	}

	return chain, path, err
}

// TestBlockchainCorrupt checks that a blockchain file is refused as corrupt, and left as it is, if a block of it is damaged or missing, or does not contain the hash of the block before it.
// A file with a damaged header, or one that ends within its last block, is rebuilt from the blocks that are whole if those are the blocks from the first one on,
// each with the hash of the block before it. Otherwise it is refused as corrupt and left as it is, too.
func TestBlockchainCorrupt(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	height := 6 + mathrand.Intn(6)
	data, blocks, offsets := testChainFile(t, privateKey, height)
	middle := 1 + mathrand.Intn(height-3)
	t.Logf("blockchain of %d blocks, block %d is changed", height, middle)

	// flip returns the file with one byte changed in the block.
	flip := func(number int) []byte {
		changed := bytes.Clone(data)
		changed[offsets[number]+mathrand.Intn(len(blocks[number]))] ^= byte(1 + mathrand.Intn(255))
		return changed
	}

	// replace returns the file with the block replaced by one of its size.
	replace := func(number int, raw []byte) []byte {
		changed := bytes.Clone(data)
		copy(changed[offsets[number]:offsets[number+1]], raw)
		return changed
	}

	// without returns the file without the bytes of the block.
	without := func(number int) []byte {
		return slices.Concat(data[:offsets[number]], data[offsets[number+1]:])
	}

	// header returns the file with one byte changed in its header, so that it is rebuilt from its blocks.
	header := func(changed []byte) []byte {
		changed = bytes.Clone(changed)
		changed[mathrand.Intn(blockchainfile.HeaderSize)] ^= byte(1 + mathrand.Intn(255))
		return changed
	}

	for name, changed := range map[string][]byte{
		"byte changed in a block in the middle":               flip(middle),
		"byte changed in the first block":                     flip(0),
		"byte changed in the last block":                      flip(height - 1),
		"block in the middle is missing":                      without(middle),
		"first block is missing":                              without(0),
		"block in the middle with other records":              replace(middle, testBlockAlter(blocks[middle], len(blocks[middle])-1, privateKey)),
		"last block with another hash of the block before it": replace(height-1, testBlockAlter(blocks[height-1], 64, privateKey)),
		"first block with another hash than 0":                replace(0, testBlockAlter(blocks[0], 64, privateKey)),
		"last block with another number":                      replace(height-1, testBlockAlter(blocks[height-1], 105, privateKey)),
		"last block is zero":                                  replace(height-1, make([]byte, len(blocks[height-1]))),

		// Files whose headers differ from them: the blocks that are whole are not the blocks from the first one on, or one does not contain the hash of the block before it.
		"byte changed in a block and file ends in the last one":          flip(middle)[:len(data)-1],
		"byte changed in the first block and file ends in the last one":  flip(0)[:len(data)-1],
		"byte changed in the header and in a block":                      header(flip(middle)),
		"byte changed in the header, block in the middle is missing":     header(without(middle)),
		"byte changed in the header, first block is missing":             header(without(0)),
		"byte changed in the header, block with other records":           header(replace(middle, testBlockAlter(blocks[middle], len(blocks[middle])-1, privateKey))),
		"byte changed in the header, last block with another number":     header(replace(height-1, testBlockAlter(blocks[height-1], 105, privateKey))),
		"byte changed in the header, first block with another hash":      header(replace(0, testBlockAlter(blocks[0], 64, privateKey))),
		"file ends in the last block, block with another hash before it": replace(height-2, testBlockAlter(blocks[height-2], 64, privateKey))[:len(data)-1],
		"block in the middle is missing and file ends in the last block": without(middle)[:len(data)-len(blocks[middle])-1],
	} {
		_, path, err := testChainInit(t, privateKey, changed)
		if err == nil {
			t.Errorf("%s: the blockchain was opened", name)
		}

		// The file is left as it is, without a temporary file beside it.
		if written, _ := os.ReadFile(path); !bytes.Equal(written, changed) {
			t.Errorf("%s: the blockchain file was changed", name)
		}
		if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: a temporary file lies beside the blockchain file (%v)", name, err)
		}
	}

	// Files that are opened: the blocks that are whole are the blocks from the first one on. Each but the first one is rebuilt.
	for name, test := range map[string]struct {
		data   []byte
		height int
	}{
		"unchanged":                    {data, height},
		"byte changed in the header":   {header(data), height},
		"file ends in the last block":  {data[:len(data)-1-mathrand.Intn(len(blocks[height-1])-1)], height - 1},
		"file ends at the last block":  {data[:offsets[height-1]], height - 1},
		"file ends in the first block": {data[:offsets[1]-1], 0},
		"byte changed in the block before the last one and file ends in the last one": {flip(height - 2)[:len(data)-1], height - 2},
		"bytes behind the last block": {slices.Concat(data, blocks[0][:len(blocks[0])-1]), height},
	} {
		chain, path, err := testChainInit(t, privateKey, test.data)
		if err != nil {
			t.Errorf("%s: opening the blockchain: %v", name, err)
			continue
		}
		testChainExpect(t, name, chain, 0, blocks[:test.height])

		if chain.Rebuilt != (name != "unchanged") {
			t.Errorf("%s: blockchain file rebuilt %t", name, chain.Rebuilt)
		}

		// The blockchain takes a further block, and the file is marked as permanent.
		testChainAppend(t, chain, 1, 20)
		chain = testChainReopen(t, name, chain)
		testChainExpect(t, name+", further block", chain, 0, append(slices.Clone(blocks[:test.height]), testChainBlock(t, chain, uint64(test.height))))

		if err := chain.Close(); err != nil {
			t.Fatal(err)
		}

		file, err := blockchainfile.Open(path, chain.publicKey, false)
		if err != nil {
			t.Fatalf("%s: opening the blockchain file: %v", name, err)
		}
		if !file.Permanent() || file.Rebuilt() {
			t.Errorf("%s: file permanent %t, rebuilt %t", name, file.Permanent(), file.Rebuilt())
		}
		file.Close()
	}
}

// TestBlockchainFileBlocks checks blockchain files whose headers describe them and that hold other blocks than the blocks from the first one on, as a file of a blockchain cache may:
// the blockchain is refused as corrupt and the file is left as it is. A file that holds the blocks from the first one on in another order is opened.
func TestBlockchainFileBlocks(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	blocks := testChainBlocks(t, testChain(t, privateKey, 5, 30))

	for _, test := range []struct {
		name    string
		numbers []int
		opened  bool
	}{
		{"block in the middle is not stored", []int{0, 1, 3, 4}, false},
		{"first block is not stored", []int{1, 2, 3, 4}, false},
		{"single block that is not the first one", []int{2}, false},
		{"blocks stored in another order, one is not stored", []int{4, 2, 1, 0}, false},
		{"blocks stored in another order", []int{3, 0, 4, 2, 1}, true},
		{"first blocks", []int{0, 1, 2}, true},
	} {
		path := filepath.Join(t.TempDir(), blockchainfile.FileName(publicKey))

		file, err := blockchainfile.Open(path, publicKey, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, number := range test.numbers {
			if err = file.Append(blocks[number], nil); err != nil {
				t.Fatal(err)
			}
		}
		if err = file.Close(); err != nil {
			t.Fatal(err)
		}

		written, _ := os.ReadFile(path)

		chain, err := Init(privateKey, filepath.Dir(path))
		if err == nil {
			t.Cleanup(func() { chain.Close() })
		}

		if (err == nil) != test.opened {
			t.Errorf("%s: opening the blockchain: %v", test.name, err)
		} else if !test.opened {
			if after, _ := os.ReadFile(path); !bytes.Equal(after, written) {
				t.Errorf("%s: the blockchain file was changed", test.name)
			}
		} else {
			testChainExpect(t, test.name, chain, 0, blocks[:len(test.numbers)])

			if chain.Rebuilt {
				t.Errorf("%s: the blockchain file was rebuilt", test.name)
			}
		}
	}
}

// TestBlockchainReplaceInterrupted checks a blockchain whose blocks were replaced by those of a new version up to the last step, as a crash leaves it:
// the new blockchain file lies beside the file as a temporary file. The blockchain is the one from before, and the temporary file is removed.
func TestBlockchainReplaceInterrupted(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	height := 3 + mathrand.Intn(10)
	data, blocks, _ := testChainFile(t, privateKey, height)

	// The file of the next version, as deleting the blockchain or records of it writes it.
	next := testChain(t, privateKey, height, 50)
	if status, err := next.DeleteBlockchain(); status != StatusOK {
		t.Fatal(err)
	}
	testChainAppend(t, next, 2, 50)
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}

	dataNext, err := os.ReadFile(next.path)
	if err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	path := filepath.Join(directory, filepath.Base(next.path))
	if err := os.WriteFile(path, data, 0666); err != nil {
		t.Fatal(err)
	} else if err = os.WriteFile(path+".tmp", dataNext, 0666); err != nil {
		t.Fatal(err)
	}

	chain, err := Init(privateKey, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chain.Close() })

	testChainExpect(t, "temporary file of the next version", chain, 0, blocks)

	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the temporary file is there: %v", err)
	}
}

// TestBlockchainBlockSize checks that a block of the maximum size is appended, and that records which give a block above it are refused.
func TestBlockchainBlockSize(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	chain := testChain(t, privateKey, mathrand.Intn(3), 100)
	_, height, _ := chain.Header()

	// The block has its header, and each record a header of its own.
	data := make([]byte, MaxBlockSize-blockHeaderSize-blockRecordHeaderSize+1)

	if _, _, status := chain.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: data}}); status != StatusCorruptBlock {
		t.Fatalf("block above the maximum size: status %d", status)
	} else if _, got, _ := chain.Header(); got != height {
		t.Fatalf("block above the maximum size: height %d, expected %d", got, height)
	}

	if _, _, status := chain.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: data[1:]}}); status != StatusOK {
		t.Fatalf("block of the maximum size: status %d", status)
	} else if raw := testChainBlock(t, chain, height); len(raw) != MaxBlockSize {
		t.Fatalf("block of the maximum size: block of %d bytes", len(raw))
	}

	chain = testChainReopen(t, "block of the maximum size", chain)
	if _, got, _ := chain.Header(); got != height+1 {
		t.Fatalf("opened again: height %d, expected %d", got, height+1)
	}
}

// TestBlockchainBlockDamaged checks a block that is damaged in the blockchain file while the blockchain is open: it is returned with the status StatusCorruptBlock,
// and the blockchain takes no change that reads it.
func TestBlockchainBlockDamaged(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	height := 3 + mathrand.Intn(5)
	chain := testChain(t, privateKey, height, 50)
	blocks := testChainBlocks(t, chain)
	last := uint64(height - 1)

	chain.BlockchainUpdate = func(*Blockchain, uint64, uint64, uint64, uint64) {
		t.Error("the callback was called")
	}

	// A byte of the last block changes in the file. The block lies at the end of it.
	handle, err := os.OpenFile(chain.path, os.O_RDWR, 0666)
	if err != nil {
		t.Fatal(err)
	}

	info, err := handle.Stat()
	if err != nil {
		t.Fatal(err)
	}

	var value [1]byte
	offset := info.Size() - 1 - int64(mathrand.Intn(len(blocks[last])))
	if _, err = handle.ReadAt(value[:], offset); err != nil {
		t.Fatal(err)
	}
	value[0] ^= byte(1 + mathrand.Intn(255))
	if _, err = handle.WriteAt(value[:], offset); err != nil {
		t.Fatal(err)
	} else if err = handle.Close(); err != nil {
		t.Fatal(err)
	}

	if raw, status, err := chain.GetBlockRaw(last); status != StatusCorruptBlock || err == nil || raw != nil {
		t.Errorf("reading the raw block: status %d (%v)", status, err)
	}
	if _, status, _ := chain.Read(last); status != StatusCorruptBlock {
		t.Errorf("reading the block: status %d", status)
	}
	if status := chain.Iterate(func(*Block) int { return StatusOK }); status != StatusCorruptBlock {
		t.Errorf("iterating over the blocks: status %d", status)
	}
	if _, _, status := chain.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: []byte{0, 0}}}); status != StatusCorruptBlock {
		t.Errorf("appending a block: status %d", status)
	}
	if _, _, status := chain.IterateDeleteRecord(nil, func(*BlockRecordRaw) (deleteAction int) { return 1 }); status != StatusCorruptBlock {
		t.Errorf("deleting records: status %d", status)
	}

	// The blocks before it are returned, and the blockchain is of the height and version from before.
	for n := uint64(0); n < last; n++ {
		if raw, status, _ := chain.GetBlockRaw(n); status != StatusOK || !bytes.Equal(raw, blocks[n]) {
			t.Errorf("block %d: status %d, or it differs from the block", n, status)
		}
	}

	if _, gotHeight, gotVersion := chain.Header(); gotHeight != uint64(height) || gotVersion != 0 {
		t.Errorf("blockchain of height %d and version %d, expected %d and 0", gotHeight, gotVersion, height)
	}
}

// TestBlockchainWriteFailed checks that the blockchain is as it was if the blockchain file cannot be written: the status is StatusWriteFailed and the callback is not called.
func TestBlockchainWriteFailed(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// A blockchain of the version 1.
	height := 3 + mathrand.Intn(10)
	chain := testChain(t, privateKey, 0, 0)
	if status, err := chain.DeleteBlockchain(); status != StatusOK {
		t.Fatalf("deleting the blockchain: status %d (%v)", status, err)
	}
	testChainAppend(t, chain, height, 50)
	blocks := testChainBlocks(t, chain)

	chain.BlockchainUpdate = func(*Blockchain, uint64, uint64, uint64, uint64) {
		t.Error("the callback was called")
	}

	// The blocks of a new version are written to a temporary file beside the blockchain file. A directory has its name.
	if err := os.MkdirAll(filepath.Join(chain.path+".tmp", "directory"), 0777); err != nil {
		t.Fatal(err)
	}

	if status, err := chain.DeleteBlockchain(); status != StatusWriteFailed || err == nil {
		t.Fatalf("deleting the blockchain: status %d (%v)", status, err)
	}
	testChainExpect(t, "deleting the blockchain", chain, 1, blocks)

	if _, _, status := chain.IterateDeleteRecord(nil, func(*BlockRecordRaw) (deleteAction int) { return 1 }); status != StatusWriteFailed {
		t.Fatalf("deleting records: status %d", status)
	}
	testChainExpect(t, "deleting records", chain, 1, blocks)

	// A block is written to a blockchain file that is closed.
	empty := testChain(t, privateKey, 0, 0)
	empty.BlockchainUpdate = chain.BlockchainUpdate
	if err := empty.file.Close(); err != nil {
		t.Fatal(err)
	}

	if gotHeight, gotVersion, status := empty.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: []byte{0, 0}}}); status != StatusWriteFailed || gotHeight != 0 || gotVersion != 0 {
		t.Fatalf("appending a block: status %d, height %d, version %d", status, gotHeight, gotVersion)
	} else if _, gotHeight, _ := empty.Header(); gotHeight != 0 {
		t.Fatalf("appending a block: blockchain of height %d", gotHeight)
	}

	// A block is appended to a blockchain with blocks whose file is closed: the block before it cannot be read.
	if err := chain.file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, _, status := chain.Append([]BlockRecordRaw{{Type: RecordTypeProfile, Data: []byte{0, 0}}}); status == StatusOK {
		t.Fatal("a block was appended to a blockchain whose file is closed")
	} else if _, gotHeight, _ := chain.Header(); gotHeight != uint64(height) {
		t.Fatalf("appending a block to a blockchain whose file is closed: blockchain of height %d, expected %d", gotHeight, height)
	}
}
