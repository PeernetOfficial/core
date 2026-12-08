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
	"math"
	mathrand "math/rand"
	"slices"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/store"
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

// testMultiStore returns a multi store held in memory.
func testMultiStore(t *testing.T) (multi *MultiStore) {
	multi, deleted, err := InitMultiStoreDatabase(store.NewMemoryStore())
	if err != nil || len(deleted) != 0 {
		t.Fatalf("new multi store: %d blockchains deleted (%v)", len(deleted), err)
	}

	return multi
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
// The header states the blocks stored as block ranges, their count, and the height: the count of blocks stored from block 0 on without a gap.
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
	size := uint64(0)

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
		size += uint64(len(raw))
		expect("block ingested")

		reject("block ingested a second time", raw)
		reject("block with the number of a block stored and other records", testBlockAlter(raw, len(raw)-1, privateKey))
	}

	for n := uint64(0); n < uint64(height); n++ {
		if raw, found := multi.ReadBlock(publicKey, 0, n); !found || !bytes.Equal(raw, testChainBlock(t, chain, n)) {
			t.Errorf("block %d: stored block found %t, or it differs from the block ingested", n, found)
		}
	}

	// Deleting the blockchain removes the header and all blocks.
	multi.DeleteBlockchain(header)

	if _, found, _ := multi.ReadBlockchainHeader(publicKey); found {
		t.Errorf("header found after the blockchain was deleted")
	}
	for n := uint64(0); n < uint64(height); n++ {
		if _, found := multi.ReadBlock(publicKey, 0, n); found {
			t.Errorf("block %d found after the blockchain was deleted", n)
		}
	}
}

// TestIngestBlockNeighbours checks a block against the blocks next to it that are stored: the first block contains 0 as hash, a block contains the hash of the block before it,
// and the block after it contains its hash. A block that is refused leaves the blocks stored as they are. Blocks that are stored with gaps are deleted with the blockchain.
func TestIngestBlockNeighbours(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey, 9, 20)

	multi := testMultiStore(t)
	header := NewBlockchainHeader(publicKey, 0)
	records := multi.Database.Count()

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

	// The blocks are stored with a gap. Deleting the blockchain removes the header and all blocks.
	if stored := multi.Database.Count(); stored != records+9 {
		t.Fatalf("%d records stored for the header, the size and 7 blocks, expected 9", stored-records)
	}

	multi.DeleteBlockchain(header)

	if stored := multi.Database.Count(); stored != records+1 || multi.Size() != 0 {
		t.Fatalf("blockchain deleted: %d records stored besides the size, size of the store %d", stored-records-1, multi.Size())
	}
}

// TestBlockchainHeaderRanges checks that a header is read with the block ranges that follow it, and that a header whose length differs from the count of block ranges it states is not read.
func TestBlockchainHeaderRanges(t *testing.T) {
	publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	multi := testMultiStore(t)

	ranges := []protocol.BlockRange{{Offset: 3, Limit: 2}, {Offset: 9, Limit: 1}, {Offset: 1 << 40, Limit: 7}}
	if err := multi.WriteBlockchainHeader(&MultiBlockchainHeader{PublicKey: publicKey, Version: 5, Blocks: ranges}); err != nil {
		t.Fatal(err)
	}

	raw, _ := multi.Database.Get(publicKey)
	if len(raw) != multiBlockchainHeaderSize+3*16 {
		t.Fatalf("header of %d bytes, expected %d", len(raw), multiBlockchainHeaderSize+3*16)
	}

	if header, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || header.Version != 5 || !slices.Equal(header.Blocks, ranges) || header.Count != 10 || header.Height != 0 {
		t.Fatalf("header found %t (%v)", found, err)
	}

	for _, size := range []int{multiBlockchainHeaderSize - 1, multiBlockchainHeaderSize, multiBlockchainHeaderSize + 2*16, multiBlockchainHeaderSize + 3*16 - 8, multiBlockchainHeaderSize + 3*16 + 8, multiBlockchainHeaderSize + 4*16} {
		invalid := make([]byte, size)
		copy(invalid, raw)
		multi.Database.Set(publicKey, invalid)

		if _, found, err := multi.ReadBlockchainHeader(publicKey); err == nil || found {
			t.Errorf("header of %d bytes that states 3 block ranges: found %t (%v)", size, found, err)
		}
	}
}

// TestInitMultiStoreFormat checks that a store without the current format is emptied when it is initialized, and that a store with it is kept.
func TestInitMultiStoreFormat(t *testing.T) {
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	chain := testChain(t, privateKey, 2, 20)

	// A store as an earlier version wrote it: a header with a list of block numbers, the blocks, no format record.
	database := store.NewMemoryStore()
	database.Set(publicKey, make([]byte, 56+2*8))
	database.Set(lookupKeyForBlock(publicKey, 0, 0), testChainBlock(t, chain, 0))
	database.Set(lookupKeyForBlock(publicKey, 0, 1), testChainBlock(t, chain, 1))

	multi, deleted, err := InitMultiStoreDatabase(database)
	if err != nil {
		t.Fatal(err)
	} else if len(deleted) != 1 || !deleted[0].Equal(publicKey) {
		t.Fatalf("store without format: %d blockchains deleted, expected the one stored", len(deleted))
	} else if database.Count() != 1 {
		t.Fatalf("store without format: %d records after it was initialized, expected the format record only", database.Count())
	}

	// A store in the current format is kept.
	header := NewBlockchainHeader(publicKey, 0)
	for n := uint64(0); n < 2; n++ {
		if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
			t.Fatal(err)
		}
	}

	reasons := map[uint8]MultiReason{3: {Since: time.Unix(1000, 0), Until: time.Unix(2000, 0)}}
	if err := multi.WriteReasons(publicKey, reasons); err != nil {
		t.Fatal(err)
	}

	multi, deleted, err = InitMultiStoreDatabase(database)
	if err != nil || len(deleted) != 0 {
		t.Fatalf("store in the current format: %d blockchains deleted (%v)", len(deleted), err)
	}
	if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Height != 2 {
		t.Fatalf("store in the current format: header found %t (%v)", found, err)
	}
	if stored, err := multi.ReadReasons(publicKey); err != nil || len(stored) != 1 || stored[3] != reasons[3] {
		t.Fatalf("store in the current format: %d reasons (%v), expected the one stored", len(stored), err)
	}
}

// TestReasons checks that the multi store returns the reasons for which a blockchain is kept as they were written.
func TestReasons(t *testing.T) {
	multi := testMultiStore(t)

	// testIterate returns the public keys of the blockchains that reasons are stored for.
	testIterate := func() (publicKeys []ed25519.PublicKey) {
		multi.IterateReasons(func(publicKey ed25519.PublicKey) {
			publicKeys = append(publicKeys, publicKey)
		})
		return publicKeys
	}

	publicKey1, privateKey1, _ := ed25519.GenerateKey(rand.Reader)
	publicKey2, _, _ := ed25519.GenerateKey(rand.Reader)

	// A blockchain with blocks and without reasons.
	chain := testChain(t, privateKey1, 2, 20)
	header := NewBlockchainHeader(publicKey1, 0)
	for n := uint64(0); n < 2; n++ {
		if _, err := multi.IngestBlock(header, testChainBlock(t, chain, n)); err != nil {
			t.Fatal(err)
		}
	}

	if reasons, err := multi.ReadReasons(publicKey1); err != nil || len(reasons) != 0 {
		t.Fatalf("no reasons written: %d reasons (%v)", len(reasons), err)
	} else if stored := testIterate(); len(stored) != 0 {
		t.Fatalf("no reasons written: reasons stored for %d blockchains", len(stored))
	}

	// Reasons with random numbers and times. Reason 0 asks for the copy of the blockchain, reason 1 keeps the blocks stored.
	written := map[uint8]MultiReason{0: {Since: time.Unix(5, 0), Until: time.Unix(6, 0), Copy: true}, 1: {Since: time.Unix(7, 0), Until: time.Unix(8, 0)}}
	for n := 0; n < 1+mathrand.Intn(10); n++ {
		written[uint8(2+mathrand.Intn(254))] = MultiReason{Since: time.Unix(mathrand.Int63n(1<<40), 0), Until: time.Unix(mathrand.Int63n(1<<40), 0), Copy: mathrand.Intn(2) == 1}
	}
	t.Logf("reasons %v", written)

	if err := multi.WriteReasons(publicKey1, written); err != nil {
		t.Fatal(err)
	} else if err := multi.WriteReasons(publicKey2, map[uint8]MultiReason{0: {Since: time.Unix(1, 0), Until: time.Unix(2, 0)}}); err != nil {
		t.Fatal(err)
	}

	reasons, err := multi.ReadReasons(publicKey1)
	if err != nil || len(reasons) != len(written) {
		t.Fatalf("%d reasons read (%v), expected %d", len(reasons), err, len(written))
	}
	for number, reason := range written {
		if !reasons[number].Since.Equal(reason.Since) || !reasons[number].Until.Equal(reason.Until) || reasons[number].Copy != reason.Copy {
			t.Fatalf("reason %d read as %v, expected %v", number, reasons[number], reason)
		}
	}

	if stored := testIterate(); len(stored) != 2 || !(stored[0].Equal(publicKey1) && stored[1].Equal(publicKey2) || stored[0].Equal(publicKey2) && stored[1].Equal(publicKey1)) {
		t.Fatalf("reasons stored for %d blockchains, expected the 2 written", len(stored))
	}

	// The header and the blocks are stored apart from the reasons.
	if stored, found, err := multi.ReadBlockchainHeader(publicKey1); err != nil || !found || stored.Height != 2 {
		t.Fatalf("header found %t (%v)", found, err)
	}
	multi.DeleteBlockchain(header)
	if reasons, err := multi.ReadReasons(publicKey1); err != nil || len(reasons) != len(written) {
		t.Fatalf("blockchain deleted: %d reasons read (%v), expected %d", len(reasons), err, len(written))
	}

	// Without a reason the record is deleted.
	if err := multi.WriteReasons(publicKey1, nil); err != nil {
		t.Fatal(err)
	} else if stored := testIterate(); len(stored) != 1 || !stored[0].Equal(publicKey2) {
		t.Fatalf("reasons removed: reasons stored for %d blockchains, expected 1", len(stored))
	}

	// A record of another length is not read.
	for _, size := range []int{multiReasonSize - 1, multiReasonSize + 1} {
		multi.Database.Set(lookupKeyForReasons(publicKey2), make([]byte, size))
		if _, err := multi.ReadReasons(publicKey2); err == nil {
			t.Fatalf("record of %d bytes: no error", size)
		}
	}
}

// testStoreFail is a store whose writes of blocks fail while fail is set.
type testStoreFail struct {
	store.Store
	fail bool
}

func (database *testStoreFail) Set(key []byte, data []byte) error {
	if database.fail && len(key) == ed25519.PublicKeySize+16 {
		return errors.New("write fails")
	}

	return database.Store.Set(key, data)
}

// TestStoreSize checks the size that the multi store keeps of each blockchain in its header and of all blockchains together:
// the size of the blocks stored, also after the store is initialized again.
func TestStoreSize(t *testing.T) {
	database := &testStoreFail{Store: store.NewMemoryStore()}
	multi, _, err := InitMultiStoreDatabase(database)
	if err != nil {
		t.Fatal(err)
	}

	// expect checks the size of the store, also after it is initialized again.
	expect := func(name string, size uint64) {
		t.Helper()

		if multi.Size() != size {
			t.Fatalf("%s: size of the store %d, expected %d", name, multi.Size(), size)
		}

		if multi, _, err = InitMultiStoreDatabase(database); err != nil {
			t.Fatal(err)
		} else if multi.Size() != size {
			t.Fatalf("%s: size of the store %d after it was initialized again, expected %d", name, multi.Size(), size)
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

		// The blocks are ingested in a random order.
		for _, block := range mathrand.Perm(height) {
			raw := testChainBlock(t, chain, uint64(block))
			sizes[n] += uint64(len(raw))

			if _, err := multi.IngestBlock(headers[n], raw); err != nil {
				t.Fatal(err)
			}
		}

		if stored, found, err := multi.ReadBlockchainHeader(publicKey); err != nil || !found || stored.Size != sizes[n] || headers[n].Size != sizes[n] {
			t.Fatalf("blockchain %d: header found %t (%v), size %d in memory, expected %d", n, found, err, headers[n].Size, sizes[n])
		}

		// A block that is rejected and a block whose write fails leave the sizes as they are.
		if _, err := multi.IngestBlock(headers[n], testChainBlock(t, chain, 0)); err == nil {
			t.Fatalf("blockchain %d: block 0 ingested a second time", n)
		}

		testChainAppend(t, chain, 1, 100)
		database.fail = true
		_, err := multi.IngestBlock(headers[n], testChainBlock(t, chain, uint64(height)))
		database.fail = false

		if err == nil || headers[n].Size != sizes[n] || headers[n].Height != uint64(height) || headers[n].Count != uint64(height) {
			t.Fatalf("blockchain %d: write of a block fails: error %v, height %d, count %d, size %d", n, err, headers[n].Height, headers[n].Count, headers[n].Size)
		}
	}
	t.Logf("blockchains of %d and %d bytes", sizes[0], sizes[1])

	expect("two blockchains", sizes[0]+sizes[1])

	multi.DeleteBlockchain(headers[0])
	expect("first blockchain deleted", sizes[1])

	multi.DeleteBlockchain(headers[1])
	expect("both blockchains deleted", 0)
}
