/*
File Name:  File Records_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testRecordsBackend returns a peer as testFindBackend does, whose search for the file records that are missing can be woken.
func testRecordsBackend(t *testing.T) (backend *Backend, network *Network) {
	backend, network = testFindBackend(t)
	backend.fileRecords = make(chan struct{}, 1)

	return backend, network
}

// testRecordsFile stores a file of random data in the warehouse of the backend and returns its hash. A backend without a warehouse gets one in a new directory.
func testRecordsFile(t *testing.T, backend *Backend) (hash []byte) {
	t.Helper()

	return testSwarmDownloaded(t, backend)
}

// testRecordsAdd stores that the file was downloaded for the file record of the blockchain with the File ID, which the block of the version holds.
func testRecordsAdd(t *testing.T, backend *Backend, hash []byte, key ed25519.PublicKey, id uuid.UUID, version, block uint64) {
	t.Helper()

	if added, status, err := backend.UserWarehouse.AddRecord(hash, warehouse.FileRecord{Blockchain: key, FileID: id, Version: version, Block: block}); !added || status != warehouse.StatusOK {
		t.Fatalf("adding a file record: added %t, status %d: %v", added, status, err)
	}
}

// testRecordsGet returns the file record of the blockchain with the File ID that the ledger lists for the file. found is false if it lists none.
func testRecordsGet(backend *Backend, hash []byte, key ed25519.PublicKey, id uuid.UUID) (record warehouse.FileRecord, found bool) {
	records, _, _ := backend.UserWarehouse.FileRecords(hash)
	for _, record := range records {
		if bytes.Equal(record.Blockchain, key) && record.FileID == id {
			return record, true
		}
	}

	return record, false
}

// testRecordsWoken returns whether the search for the file records that are missing was woken, and takes the signal.
func testRecordsWoken(backend *Backend) bool {
	select {
	case <-backend.fileRecords:
		return true
	default:
		return false
	}
}

// testRecordsStored returns whether the warehouse stores the file.
func testRecordsStored(backend *Backend, hash []byte) bool {
	_, _, status, _ := backend.UserWarehouse.FileExists(hash)

	return status == warehouse.StatusOK
}

// TestFileRecordResultOf checks the result of the search for a file record: it is found with the hash of the file, and gone with another hash,
// or if the search read the version that the owner states up to the height that it states. A search in a version below the one that the owner states has no result.
func TestFileRecordResultOf(t *testing.T) {
	hash, other := protocol.HashData([]byte{1}), protocol.HashData([]byte{2})
	file, fileOther := blockchain.BlockRecordFile{Hash: hash}, blockchain.BlockRecordFile{Hash: other}

	for _, test := range []struct {
		name    string
		found   fileFound
		err     error
		version uint64 // The version and the height that the owner states.
		height  uint64
		stated  bool
		result  fileRecordResult
	}{
		{"found, nothing stated", fileFound{file: file, version: 4, blockNumber: 7, end: 9}, nil, 0, 0, false, fileRecordResult{found: true, version: 4, blockNumber: 7}},
		{"found in the version stated", fileFound{file: file, version: 4, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{found: true, version: 4, blockNumber: 7}},
		{"found in a version above the one stated", fileFound{file: file, version: 5, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{found: true, version: 5, blockNumber: 7}},
		{"found in a version below the one stated", fileFound{file: file, version: 3, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{}},
		{"found in version 0, version 0 stated", fileFound{file: file, blockNumber: 2, end: 3}, nil, 0, 3, true, fileRecordResult{found: true, blockNumber: 2}},

		{"another hash, nothing stated", fileFound{file: fileOther, version: 4, blockNumber: 7, end: 9}, nil, 0, 0, false, fileRecordResult{gone: true}},
		{"another hash in the version stated", fileFound{file: fileOther, version: 4, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{gone: true}},
		{"another hash in a version above the one stated", fileFound{file: fileOther, version: 5, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{gone: true}},
		{"another hash in a version below the one stated", fileFound{file: fileOther, version: 3, blockNumber: 7, end: 9}, nil, 4, 20, true, fileRecordResult{}},

		{"not found, nothing stated", fileFound{version: 4, end: 20}, ErrFindFileNotFound, 0, 0, false, fileRecordResult{}},
		{"not found in version 0, nothing stated", fileFound{end: 20}, ErrFindFileNotFound, 0, 0, false, fileRecordResult{}},
		{"not found up to the height stated", fileFound{version: 4, end: 20}, ErrFindFileNotFound, 4, 20, true, fileRecordResult{gone: true}},
		{"not found above the height stated", fileFound{version: 4, end: 21}, ErrFindFileNotFound, 4, 20, true, fileRecordResult{gone: true}},
		{"not found below the height stated", fileFound{version: 4, end: 19}, ErrFindFileNotFound, 4, 20, true, fileRecordResult{}},
		{"not found in a version above the one stated", fileFound{version: 5, end: 20}, ErrFindFileNotFound, 4, 20, true, fileRecordResult{}},
		{"not found in a version below the one stated", fileFound{version: 3, end: 20}, ErrFindFileNotFound, 4, 20, true, fileRecordResult{}},
		{"not found in version 0 up to the height stated", fileFound{end: 3}, ErrFindFileNotFound, 0, 3, true, fileRecordResult{gone: true}},

		{"block not available, nothing stated", fileFound{}, ErrFindFileUnavailable, 0, 0, false, fileRecordResult{}},
		{"block not available", fileFound{}, ErrFindFileUnavailable, 4, 20, true, fileRecordResult{}},
		{"block not available in the version stated", fileFound{version: 4, end: 20}, ErrFindFileUnavailable, 4, 20, true, fileRecordResult{}},
		{"stopped", fileFound{version: 4, end: 20}, ErrFindFileStopped, 4, 20, true, fileRecordResult{}},

		// The owner states the height 0: its blockchain has no file record.
		{"height 0 stated, no block available", fileFound{}, ErrFindFileUnavailable, 4, 0, true, fileRecordResult{gone: true}},
		{"height 0 stated, no block available in the version", fileFound{version: 4, end: 2}, ErrFindFileUnavailable, 4, 0, true, fileRecordResult{gone: true}},
		{"height 0 stated, no block available in a version above", fileFound{version: 5, end: 2}, ErrFindFileUnavailable, 4, 0, true, fileRecordResult{}},
		{"height 0 stated, found in a version below", fileFound{file: file, version: 3, blockNumber: 7, end: 9}, nil, 4, 0, true, fileRecordResult{gone: true}},
		{"height 0 stated, not found in a version below", fileFound{version: 3, end: 9}, ErrFindFileNotFound, 4, 0, true, fileRecordResult{gone: true}},
		{"height 0 stated, found in the version", fileFound{file: file, version: 4, blockNumber: 1, end: 2}, nil, 4, 0, true, fileRecordResult{found: true, version: 4, blockNumber: 1}},
		{"height 0 stated, found in a version above", fileFound{file: file, version: 5, blockNumber: 1, end: 2}, nil, 4, 0, true, fileRecordResult{found: true, version: 5, blockNumber: 1}},
		{"height 0 stated, not found in a version above", fileFound{version: 5, end: 2}, ErrFindFileNotFound, 4, 0, true, fileRecordResult{}},
		{"height 0 not stated, no block available", fileFound{}, ErrFindFileUnavailable, 4, 0, false, fileRecordResult{}},
	} {
		if result := fileRecordResultOf(test.found, test.err, hash, test.version, test.height, test.stated); result != test.result {
			t.Errorf("%s: result %+v, expected %+v", test.name, result, test.result)
		}
	}
}

// TestFileRecordsStated checks the version and the height of a blockchain that its owner states: the highest version of the one in the peer list, the blocks that the owner stores as a source,
// and its blockchain record. Other peers state nothing.
func TestFileRecordsStated(t *testing.T) {
	backend, _ := testRecordsBackend(t)

	owner := testPeerConnections(t, backend, "10.0.0.1")
	other := testPeerConnections(t, backend, "10.0.0.2")
	key := owner.PublicKey

	expect := func(name string, sources []*blockSource, record *BlockchainStoring, expectVersion, expectHeight uint64, expectStated bool) {
		t.Helper()

		if version, height, stated := backend.fileRecordsStated(key, sources, record); version != expectVersion || height != expectHeight || stated != expectStated {
			t.Fatalf("%s: version %d, height %d, stated %t, expected %d, %d, %t", name, version, height, stated, expectVersion, expectHeight, expectStated)
		}
	}

	// Sources that are not the owner: the peer itself, and another peer that stores blocks of a higher version.
	local := &blockSource{version: 9, stored: testRanges(0, 50)}
	sourceOther := &blockSource{peer: other, version: 8, stored: testRanges(0, 40)}

	expect("nothing known", nil, nil, 0, 0, false)
	expect("sources that are not the owner", []*blockSource{local, sourceOther}, nil, 0, 0, false)
	expect("blockchain record of another peer", nil, &BlockchainStoring{Peer: other, Version: 7, Count: 30}, 0, 0, false)

	// The owner is in the peer list, at first without a blockchain reported.
	testPeerlistAdd(backend, owner)
	expect("owner without a blockchain", []*blockSource{local, sourceOther}, nil, 0, 0, false)

	owner.BlockchainVersion, owner.BlockchainHeight = 3, 10
	expect("peer list", []*blockSource{local, sourceOther}, nil, 3, 10, true)

	owner.BlockchainVersion, owner.BlockchainHeight = 3, 0
	expect("peer list, height 0", nil, nil, 3, 0, true)

	owner.BlockchainVersion, owner.BlockchainHeight = 0, 10
	expect("peer list, version 0", nil, nil, 0, 10, true)

	// The owner as a source, and its blockchain record: the highest version counts, and in one version the highest height.
	owner.BlockchainVersion, owner.BlockchainHeight = 3, 10
	sourceOwner := &blockSource{peer: owner, version: 4, stored: testRanges(0, 20)}

	expect("owner as a source", []*blockSource{local, sourceOther, sourceOwner}, nil, 4, 20, true)
	expect("owner as a source of a lower version", []*blockSource{{peer: owner, version: 2, stored: testRanges(0, 20)}}, nil, 3, 10, true)
	expect("owner as a source of the same version", []*blockSource{{peer: owner, version: 3, stored: testRanges(0, 12)}}, nil, 3, 12, true)
	expect("owner as a source with a lower height", []*blockSource{{peer: owner, version: 3, stored: testRanges(0, 8)}}, nil, 3, 10, true)

	expect("blockchain record", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 5, Count: 7, CompleteBlocks: true}, 5, 7, true)
	expect("blockchain record of a lower version", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 3, Count: 70, CompleteBlocks: true}, 4, 20, true)
	expect("blockchain record of the same version", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 4, Count: 21, CompleteBlocks: true}, 4, 21, true)
	expect("blockchain record without COMPLETE_BLOCKS", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 5, Count: 7}, 4, 20, true)

	// The owner is not in the peer list.
	delete(backend.peerList, publicKey2Array(key))
	expect("blockchain record alone", nil, &BlockchainStoring{Peer: owner, Version: 5, Count: 7, CompleteBlocks: true}, 5, 7, true)
	expect("source alone", []*blockSource{sourceOwner}, nil, 4, 20, true)
}

// TestFileRecordsMissing checks which file records are marked as missing: those whose block is outdated by what the owner of the blockchain reports in its messages,
// and those of a lower version than a block that is stored in the blockchain cache. A file record that is missing keeps its time, and the search is woken if one is marked.
func TestFileRecordsMissing(t *testing.T) {
	backend, _ := testRecordsBackend(t)
	key, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	// Without a warehouse nothing is marked.
	backend.fileRecordsMissing(key, time.Now(), func(version, blockNumber uint64) bool { return true })
	if testRecordsWoken(backend) {
		t.Fatalf("without a warehouse: the search is woken")
	}

	// File records of the blockchain in the blocks 5 and 9 of version 3, one of version 2 and one of version 4, and one of another blockchain.
	hash := testRecordsFile(t, backend)
	hash2 := testRecordsFile(t, backend)
	id1, id2, id3, id4, idOther := uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7()

	testRecordsAdd(t, backend, hash, key, id1, 3, 5)
	testRecordsAdd(t, backend, hash, key, id2, 3, 9)
	testRecordsAdd(t, backend, hash2, key, id3, 2, 1)
	testRecordsAdd(t, backend, hash2, key, id4, 4, 0)
	testRecordsAdd(t, backend, hash, other, idOther, 2, 9)

	// missing returns the times since which the file records are missing, in the order above.
	missing := func() (times [5]time.Time) {
		t.Helper()

		for n, file := range []struct {
			hash []byte
			key  ed25519.PublicKey
			id   uuid.UUID
		}{{hash, key, id1}, {hash, key, id2}, {hash2, key, id3}, {hash2, key, id4}, {hash, other, idOther}} {
			record, found := testRecordsGet(backend, file.hash, file.key, file.id)
			if !found || !record.Gone.IsZero() {
				t.Fatalf("file record %d: listed %t, gone since %s", n+1, found, record.Gone)
			}
			times[n] = record.Missing
		}

		return times
	}

	// expect checks which file records are missing, and that the search is woken or not.
	expect := func(name string, expectWoken bool, expected ...bool) {
		t.Helper()

		for n, value := range missing() {
			if value.IsZero() == expected[n] {
				t.Fatalf("%s: file record %d is missing since %s, expected missing %t", name, n+1, value, expected[n])
			}
		}
		if woken := testRecordsWoken(backend); woken != expectWoken {
			t.Fatalf("%s: search woken %t, expected %t", name, woken, expectWoken)
		}
	}

	backend.fileRecordsMissing(key, time.Now(), func(version, blockNumber uint64) bool { return false })
	expect("no block outdated", false, false, false, false, false, false)

	// A blockchain that no file was downloaded for.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	backend.fileRecordsMissing(unknown, time.Now(), func(version, blockNumber uint64) bool { return true })
	expect("blockchain without a file", false, false, false, false, false, false)

	// The owner reports version 3 with the height 10: the file records of the versions 2 and 4 are missing. No reason is set to keep the blockchain in the blockchain cache.
	cache := testBlockchainCache(t, backend)
	peer := &PeerInfo{Backend: backend, PublicKey: key, BlockchainVersion: 3, BlockchainHeight: 10}

	before := time.Now().Add(-time.Second)
	cache.SeenBlockchainVersion(peer)
	expect("version 3 and height 10 reported", true, false, false, true, true, false)

	times := missing()
	if times[2].Before(before) || times[2].After(time.Now()) || !times[3].Equal(times[2]) {
		t.Fatalf("version 3 and height 10 reported: missing since %s and %s", times[2], times[3])
	}

	// The same again: nothing is marked. With the height 9 the file record in block 9 is missing, and the others keep their time.
	cache.SeenBlockchainVersion(peer)
	expect("the same reported again", false, false, false, true, true, false)

	backend.fileRecordsMissing(key, time.Now().Add(time.Hour), func(version, blockNumber uint64) bool { return version != 3 || blockNumber >= 9 })
	expect("version 3 and height 9 reported", true, false, true, true, true, false)

	if after := missing(); !after[2].Equal(times[2]) || !after[3].Equal(times[3]) || !after[1].After(times[2].Add(30*time.Minute)) {
		t.Fatalf("version 3 and height 9 reported: missing since %v, before %v", after, times)
	}

	peer.BlockchainHeight = 5
	cache.SeenBlockchainVersion(peer)
	expect("version 3 and height 5 reported", true, true, true, true, true, false)

	// The file records are found again: file record 1 in version 3, the others in version 4. A block of version 3 that is stored marks none, and a block of version 4 the one of version 3.
	if _, err := backend.UserWarehouse.UpdateRecords(key, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if record.Missing = (time.Time{}); record.FileID != id1 {
			record.Version = 4
		}
		return record, true
	}); err != nil {
		t.Fatal(err)
	}
	expect("found again", false, false, false, false, false, false)

	if err := cache.downloaded(key); err != nil {
		t.Fatal(err)
	}

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("storing a block of version 3: %v", err)
	}
	expect("block of version 3 stored", false, false, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 2)[1], cacheReasonURI); err != nil {
		t.Fatalf("storing a second block of version 3: %v", err)
	}
	expect("second block of version 3 stored", false, false, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 4, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("storing a block of version 4: %v", err)
	}
	expect("block of version 4 stored", true, true, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 1)[0], cacheReasonURI); err == nil {
		t.Fatalf("a block of version 3 is stored after one of version 4")
	}
	expect("block of version 3 refused", false, true, false, false, false, false)
}

// TestFileRecordsApply checks how the results of a search are stored in the ledger: a file record that is found is set to its block, one that is gone gets the time of the first search that showed it,
// and one that is gone since 3 days is removed, unless this search found it: its file is then deleted. A file record that is not missing is left as it is.
func TestFileRecordsApply(t *testing.T) {
	testRootPeers(t)

	backend, _ := testRecordsBackend(t)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	now := time.Unix(time.Now().Unix(), 0).UTC()
	since := now.Add(-10 * time.Hour) // The time since which the file records are missing.
	found, gone := fileRecordResult{found: true, version: 4, blockNumber: 7}, fileRecordResult{gone: true}

	type testRecord struct {
		name    string
		missing bool             // Whether the file record is missing.
		gone    time.Duration    // The time that the file record is gone since, before the time now. 0 for a file record that is not gone.
		result  fileRecordResult // The result of the search.

		expectListed  bool
		expectVersion uint64
		expectBlock   uint64
		expectMissing bool
		expectGone    time.Duration // The time that the file record is gone since after the search, before the time now. -1 for a file record that is not gone.

		hash []byte
		id   uuid.UUID
	}

	records := []*testRecord{
		{name: "missing, no result", missing: true, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true, expectGone: -1},
		{name: "missing, found", missing: true, result: found, expectListed: true, expectVersion: 4, expectBlock: 7, expectGone: -1},
		{name: "missing, gone", missing: true, result: gone, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true, expectGone: 0},
		{name: "gone since an hour, gone", missing: true, gone: time.Hour, result: gone, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true, expectGone: time.Hour},
		{name: "gone since an hour, no result", missing: true, gone: time.Hour, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true, expectGone: time.Hour},
		{name: "gone since an hour, found", missing: true, gone: time.Hour, result: found, expectListed: true, expectVersion: 4, expectBlock: 7, expectGone: -1},
		{name: "gone since a second less than 3 days, gone", missing: true, gone: fileRecordGrace - time.Second, result: gone, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true, expectGone: fileRecordGrace - time.Second},
		{name: "gone since 3 days, gone", missing: true, gone: fileRecordGrace, result: gone},
		{name: "gone since 3 days, no result", missing: true, gone: fileRecordGrace},
		{name: "gone since 4 days, no result", missing: true, gone: fileRecordGrace + 24*time.Hour},
		{name: "gone since 3 days, found", missing: true, gone: fileRecordGrace, result: found, expectListed: true, expectVersion: 4, expectBlock: 7, expectGone: -1},
		{name: "gone since 3 days and not missing, no result", gone: fileRecordGrace},
		{name: "gone since an hour and not missing, found", gone: time.Hour, result: found, expectListed: true, expectVersion: 4, expectBlock: 7, expectGone: -1},
		{name: "not missing, gone", result: gone, expectListed: true, expectVersion: 3, expectBlock: 5, expectGone: -1},
		{name: "not missing, found", result: found, expectListed: true, expectVersion: 3, expectBlock: 5, expectGone: -1},
	}

	// Each file record has its own file. The results name a file record by the hash of its file and its File ID.
	results := make(map[fileRecordKey]fileRecordResult)

	for _, record := range records {
		record.hash, record.id = testRecordsFile(t, backend), uuid.NewV7()
		testRecordsAdd(t, backend, record.hash, key, record.id, 3, 5)

		if record.result != (fileRecordResult{}) {
			results[fileRecordKey{hash: [32]byte(record.hash), fileID: record.id}] = record.result
		}
	}

	wh := backend.UserWarehouse

	// A file with the File ID of a file record that is found: the result is the one of the other file.
	hashSame := testRecordsFile(t, backend)
	testRecordsAdd(t, backend, hashSame, key, records[1].id, 3, 5)

	if _, err := wh.UpdateRecords(key, func(hash []byte, stored warehouse.FileRecord) (warehouse.FileRecord, bool) {
		for _, record := range records {
			if bytes.Equal(hash, record.hash) {
				if record.missing {
					stored.Missing = since
				}
				if record.gone != 0 {
					stored.Gone = now.Add(-record.gone)
				}
			}
		}
		if bytes.Equal(hash, hashSame) {
			stored.Missing = since
		}

		return stored, true
	}); err != nil {
		t.Fatal(err)
	}

	// The file records that are searched for are those that are missing or gone, and the one of the file with the same File ID.
	targets := backend.fileRecordsTargets(key)
	expectTargets := 1

	for _, record := range records {
		isTarget := slices.Contains(targets, fileRecordKey{hash: [32]byte(record.hash), fileID: record.id})
		if isTarget != (record.missing || record.gone != 0) {
			t.Fatalf("%s: searched for %t", record.name, isTarget)
		} else if isTarget {
			expectTargets++
		}
	}
	if len(targets) != expectTargets || !slices.Contains(targets, fileRecordKey{hash: [32]byte(hashSame), fileID: records[1].id}) {
		t.Fatalf("%d file records are searched for, expected %d", len(targets), expectTargets)
	}

	backend.fileRecordsApply(key, results, now)

	for _, record := range records {
		stored, listed := testRecordsGet(backend, record.hash, key, record.id)
		if listed != record.expectListed || testRecordsStored(backend, record.hash) != record.expectListed {
			t.Fatalf("%s: listed %t, file stored %t, expected %t", record.name, listed, testRecordsStored(backend, record.hash), record.expectListed)
		} else if !listed {
			continue
		}

		var expectMissing, expectGone time.Time
		if record.expectMissing {
			expectMissing = since
		}
		if record.expectGone >= 0 {
			expectGone = now.Add(-record.expectGone)
		}

		if stored.Version != record.expectVersion || stored.Block != record.expectBlock || !stored.Missing.Equal(expectMissing) || !stored.Gone.Equal(expectGone) {
			t.Fatalf("%s: file record %+v, expected version %d, block %d, missing since %s, gone since %s", record.name, stored, record.expectVersion, record.expectBlock, expectMissing, expectGone)
		}
	}

	if stored, listed := testRecordsGet(backend, hashSame, key, records[1].id); !listed || stored.Version != 3 || stored.Block != 5 || !stored.Missing.Equal(since) || !stored.Gone.IsZero() {
		t.Fatalf("file with the File ID of another file: listed %t, file record %+v", listed, stored)
	}

	if fileRecordGrace != 72*time.Hour || fileRecordSearch != time.Hour {
		t.Fatalf("file records are searched for every %s and removed after %s", fileRecordSearch, fileRecordGrace)
	}

	// A search without a peer has no result: a file record that is missing stays, and one that is gone since 3 days is removed, also one that is not missing.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	hash1, hash2, hash3 := testRecordsFile(t, backend), testRecordsFile(t, backend), testRecordsFile(t, backend)
	id1, id2, id3 := uuid.NewV7(), uuid.NewV7(), uuid.NewV7()

	testRecordsAdd(t, backend, hash1, other, id1, 3, 5)
	testRecordsAdd(t, backend, hash2, other, id2, 3, 5)
	testRecordsAdd(t, backend, hash3, other, id3, 3, 5)

	if _, err := wh.UpdateRecords(other, func(hash []byte, stored warehouse.FileRecord) (warehouse.FileRecord, bool) {
		switch {
		case bytes.Equal(hash, hash1):
			stored.Missing = since
		case bytes.Equal(hash, hash2):
			stored.Gone = now.Add(-fileRecordGrace)
		}
		return stored, true
	}); err != nil {
		t.Fatal(err)
	}

	backend.fileRecordsDue(now)

	if stored, listed := testRecordsGet(backend, hash1, other, id1); !listed || !stored.Missing.Equal(since) || !stored.Gone.IsZero() || stored.Version != 3 || stored.Block != 5 {
		t.Fatalf("search without a peer: file record that is missing: listed %t, %+v", listed, stored)
	}
	if _, listed := testRecordsGet(backend, hash2, other, id2); listed || testRecordsStored(backend, hash2) {
		t.Fatalf("search without a peer: file record that is gone since 3 days: listed %t, file stored %t", listed, testRecordsStored(backend, hash2))
	}
	if stored, listed := testRecordsGet(backend, hash3, other, id3); !listed || !stored.Missing.IsZero() || !stored.Gone.IsZero() || !testRecordsStored(backend, hash3) {
		t.Fatalf("search without a peer: file record that is not missing: listed %t, %+v", listed, stored)
	}
}

// TestFileRecordsLookup checks which blockchain records of the lookup before a Join mark file records as missing: the one of the owner of the blockchain with a higher version.
func TestFileRecordsLookup(t *testing.T) {
	testRootPeers(t)

	backend, network := testRecordsBackend(t)
	other, networkOther := testFindBackend(t)
	peer := testFindConnect(backend, network, other, networkOther)

	key, _, _ := ed25519.GenerateKey(rand.Reader)
	id := uuid.NewV7()
	hash := testRecordsFile(t, backend)
	testRecordsAdd(t, backend, hash, key, id, 3, 5)

	// The peer that the lookup asks reports the storing peers.
	var storing []*dht.Node
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info, Storing: storing})
			request.Done()
		}
	}

	owner := &PeerInfo{Backend: backend, PublicKey: key, isVirtual: true}

	for _, test := range []struct {
		name    string
		peer    *PeerInfo
		version uint64
		missing bool
	}{
		{"another peer with a higher version", peer, 9, false},
		{"owner with a lower version", owner, 2, false},
		{"owner with the same version", owner, 3, false},
		{"owner with a higher version", owner, 4, true},
	} {
		storing = []*dht.Node{{ID: key, Info: &BlockchainStoring{Peer: test.peer, Version: test.version, Count: 20, CompleteBlocks: true, Time: time.Now()}}}

		backend.swarmClosest(key)

		if stored, _ := testRecordsGet(backend, hash, key, id); stored.Missing.IsZero() == test.missing || testRecordsWoken(backend) != test.missing {
			t.Fatalf("%s: file record missing since %s, expected missing %t", test.name, stored.Missing, test.missing)
		}
	}
}

// TestFileRecordsSearch checks the search for the file records of downloaded files after the publisher deleted file records, which is a new version of its blockchain.
// The lookup before a Join marks the file records as missing. The search finds those that the blockchain still has, in their new block, and stores the blocks that it reads.
// A file record that the blockchain has no more, and one with another hash, is gone: after 3 days it is removed, and its file is deleted unless another file record names it.
func TestFileRecordsSearch(t *testing.T) {
	testRootPeers(t)

	owner, networkOwner := testFindBackend(t)
	key := owner.peerPublicKey
	chain := owner.UserBlockchain

	backend, network := testRecordsBackend(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	// The files of the peer, and the file records that the publisher has for them: one per block from block 1 on, with File IDs in the order of their time.
	// A stays. B is deleted. C has another hash in the blockchain. D stays, with a File ID of UUID version 4. E is deleted, and the own blockchain of the peer names its file.
	// F is deleted, and its file was also downloaded for another blockchain. G is deleted and added again later, with a File ID of UUID version 4.
	type testFile struct {
		name  string
		hash  []byte
		id    uuid.UUID
		block uint64 // Block of version 0
	}

	base := uint64(time.Now().UnixMilli())
	var files []*testFile

	testFileBlock(t, chain)
	for n, name := range []string{"A", "B", "C", "D", "E", "F", "G"} {
		file := &testFile{name: name, hash: testRecordsFile(t, backend), id: testFileIDTime(base + uint64(n)), block: uint64(n + 1)}
		if name == "D" || name == "G" {
			file.id = uuid.New()
		}

		record := testFileRecord(file.id, "Files", name)
		if record.Hash = file.hash; name == "C" {
			record.Hash = protocol.HashData(file.hash)
		}
		testFileBlock(t, chain, record)

		testRecordsAdd(t, backend, file.hash, key, file.id, 0, file.block)
		files = append(files, file)
	}
	fileA, fileB, fileC, fileD, fileE, fileF, fileG := files[0], files[1], files[2], files[3], files[4], files[5], files[6]

	ownRecord := testFileRecord(uuid.NewV7(), "Own", "E")
	ownRecord.Hash = fileE.hash
	testFileBlock(t, backend.UserBlockchain)
	testFileBlock(t, backend.UserBlockchain, ownRecord)

	idOther := uuid.NewV7()
	testRecordsAdd(t, backend, fileF.hash, other, idOther, 2, 3)

	wh := backend.UserWarehouse

	// get returns the file record of the publisher that the ledger lists for the file.
	get := func(name string, file *testFile) (record warehouse.FileRecord) {
		t.Helper()

		record, found := testRecordsGet(backend, file.hash, key, file.id)
		if !found {
			t.Fatalf("%s: the ledger does not list the file record of file %s", name, file.name)
		}

		return record
	}

	// Nothing is missing: no packet is sent.
	testFindConnect(backend, network, owner, networkOwner)
	packets := testFindWatch(backend)

	backend.fileRecordsDue(time.Now())
	backend.fileRecordsSearch(key, time.Now())
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 || len(wh.MissingBlockchains()) != 0 {
		t.Fatalf("nothing missing: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}

	// The lookup before a Join reports the publisher with version 0: nothing is marked.
	backend.swarmClosest(key)
	if len(wh.MissingBlockchains()) != 0 || testRecordsWoken(backend) {
		t.Fatalf("lookup with the version of the file records: file records are missing")
	}

	// The publisher deletes the file records B, E, F and G: its blockchain is of version 1. The lookup before a Join reports it, and each file record is missing.
	if _, version, deleted, status := chain.DeleteFiles([]uuid.UUID{fileB.id, fileE.id, fileF.id, fileG.id}); status != blockchain.StatusOK || len(deleted) != 4 || version != 1 {
		t.Fatalf("deleting file records: status %d, %d deleted, version %d", status, len(deleted), version)
	}
	_, height, _ := chain.Header()

	started := time.Now().Add(-time.Second)
	backend.swarmClosest(key)

	if blockchains := wh.MissingBlockchains(); len(blockchains) != 1 || !bytes.Equal(blockchains[0], key) || !testRecordsWoken(backend) {
		t.Fatalf("lookup with a higher version: %d blockchains with a file record that is missing", len(blockchains))
	}

	missing := make(map[string]time.Time)
	for _, file := range files {
		record := get("lookup with a higher version", file)
		if record.Missing.Before(started) || record.Missing.After(time.Now()) || !record.Gone.IsZero() || record.Version != 0 || record.Block != file.block {
			t.Fatalf("lookup with a higher version: file record of file %s is %+v", file.name, record)
		}
		missing[file.name] = record.Missing
	}
	if record, _ := testRecordsGet(backend, fileF.hash, other, idOther); !record.Missing.IsZero() {
		t.Fatalf("lookup with a higher version: the file record of another blockchain is missing")
	}

	// expectBlock returns the block of the blockchain of the publisher that holds the file record.
	expectBlock := func(file *testFile) uint64 {
		t.Helper()

		_, version, blockNumber, _, err := owner.FindFile(&URI{PeerID: key, Type: URIFileID, FileID: file.id}, nil)
		if err != nil || version != 1 {
			t.Fatalf("file record of file %s in the blockchain of the publisher: version %d: %v", file.name, version, err)
		}

		return blockNumber
	}

	// expect checks the file records of the publisher in the ledger: found in version 1, or missing, or gone since the time.
	expect := func(name string, gone time.Time, expectFound, expectGone []*testFile) {
		t.Helper()

		for _, file := range expectFound {
			if record := get(name, file); !record.Missing.IsZero() || !record.Gone.IsZero() || record.Version != 1 || record.Block != expectBlock(file) {
				t.Fatalf("%s: file record of file %s is %+v, expected in block %d of version 1", name, file.name, record, expectBlock(file))
			}
		}
		for _, file := range expectGone {
			if record := get(name, file); !record.Missing.Equal(missing[file.name]) || !record.Gone.Equal(gone) || record.Version != 0 || record.Block != file.block {
				t.Fatalf("%s: file record of file %s is %+v, expected gone since %s", name, file.name, record, gone)
			}
		}
		for _, file := range files {
			if !testRecordsStored(backend, file.hash) {
				t.Fatalf("%s: file %s is deleted", name, file.name)
			}
		}
	}

	// The search: the blocks that it reads are stored in the blockchain cache, which keeps the blocks of the blockchain for its files.
	cache := testBlockchainCache(t, backend)
	if err := cache.downloaded(key); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(time.Now().Unix(), 0).UTC()

	backend.fileRecordsSearch(key, now)
	expect("search", now, []*testFile{fileA, fileD}, []*testFile{fileB, fileC, fileE, fileF, fileG})

	if announcements, getBlocks, swarms, _ := packets.reset(); announcements == 0 || getBlocks == 0 || swarms == 0 {
		t.Fatalf("search: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}

	header, found, err := cache.Store.ReadBlockchainHeader(key)
	if err != nil || !found || header.Version != 1 || header.Count == 0 || !header.IsStored(expectBlock(fileA)) || !header.IsStored(expectBlock(fileD)) {
		t.Fatalf("search: the blockchain cache stores %d blocks of version %d, found %t: %v", header.Count, header.Version, found, err)
	}
	t.Logf("blockchain of %d blocks in version 1, %d of them stored after the search", height, header.Count)

	// The publisher adds the file record G again, in a new block. The search an hour later finds it, and the others stay gone since the first search.
	recordG := testFileRecord(fileG.id, "Files", "G again")
	recordG.Hash = fileG.hash
	testFileBlock(t, chain, recordG)

	packets.reset()
	backend.fileRecordsSearch(key, now.Add(time.Hour))
	expect("file record added again", now, []*testFile{fileA, fileD, fileG}, []*testFile{fileB, fileC, fileE, fileF})

	// The blocks that the first search stored are read from the blockchain cache: the new block is the one that is requested.
	if _, _, _, requested := packets.reset(); len(requested) != 1 || requested[0].Offset != height {
		t.Fatalf("file record added again: blocks requested %v, expected block %d", requested, height)
	}

	if block := get("file record added again", fileG).Block; block != height {
		t.Fatalf("file record added again: in block %d, expected %d", block, height)
	}

	// One second before the 3 days are over nothing is removed.
	backend.fileRecordsSearch(key, now.Add(fileRecordGrace-time.Second))
	expect("one second before 3 days", now, []*testFile{fileA, fileD, fileG}, []*testFile{fileB, fileC, fileE, fileF})

	// After 3 days the file records that are gone are removed. The files B and C are deleted. File E stays for the own blockchain, and file F for the other blockchain.
	backend.fileRecordsSearch(key, now.Add(fileRecordGrace))

	for _, file := range []*testFile{fileB, fileC, fileE, fileF} {
		if _, found := testRecordsGet(backend, file.hash, key, file.id); found {
			t.Fatalf("after 3 days: the ledger lists the file record of file %s", file.name)
		}
	}
	for _, file := range files {
		if stored, expected := testRecordsStored(backend, file.hash), file != fileB && file != fileC; stored != expected {
			t.Fatalf("after 3 days: file %s stored %t, expected %t", file.name, stored, expected)
		}
	}

	if _, _, listed := wh.FileRecords(fileE.hash); listed {
		t.Fatalf("after 3 days: the ledger lists file E")
	}
	if records, _, listed := wh.FileRecords(fileF.hash); !listed || len(records) != 1 || !bytes.Equal(records[0].Blockchain, other) || records[0].FileID != idOther || records[0].Version != 2 || records[0].Block != 3 {
		t.Fatalf("after 3 days: file F has the file records %+v", records)
	}

	for _, file := range []*testFile{fileA, fileD, fileG} {
		if record := get("after 3 days", file); !record.Missing.IsZero() || !record.Gone.IsZero() || record.Version != 1 {
			t.Fatalf("after 3 days: file record of file %s is %+v", file.name, record)
		}
	}

	// Nothing is missing any more: no packet is sent.
	packets.reset()
	backend.fileRecordsDue(now.Add(fileRecordGrace + time.Hour))
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 || len(wh.MissingBlockchains()) != 0 {
		t.Fatalf("nothing missing any more: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}
}

// TestFileRecordsDeleted checks the search for the file records of a publisher that deleted each of its file records: its blockchain has no block,
// and the file records are gone with the height 0 that it reports.
func TestFileRecordsDeleted(t *testing.T) {
	testRootPeers(t)

	owner, networkOwner := testFindBackend(t)
	key := owner.peerPublicKey

	backend, network := testRecordsBackend(t)
	testBlockchainCache(t, backend)

	hash1, hash2 := testRecordsFile(t, backend), testRecordsFile(t, backend)
	id1, id2 := uuid.NewV7(), uuid.NewV7()

	for n, id := range []uuid.UUID{id1, id2} {
		record := testFileRecord(id, "Files", id.String())
		record.Hash = [][]byte{hash1, hash2}[n]
		testFileBlock(t, owner.UserBlockchain, record)

		testRecordsAdd(t, backend, record.Hash, key, id, 0, uint64(n))
	}

	if height, version, deleted, status := owner.UserBlockchain.DeleteFiles([]uuid.UUID{id1, id2}); status != blockchain.StatusOK || len(deleted) != 2 || version != 1 || height != 0 {
		t.Fatalf("deleting the file records: status %d, %d deleted, version %d, height %d", status, len(deleted), version, height)
	}

	now := time.Unix(time.Now().Unix(), 0).UTC()
	backend.fileRecordsMissing(key, now, func(version, blockNumber uint64) bool { return true })

	// The publisher is in the peer list, and reports the version 1 and the height 0 in its answer to the lookup.
	peer := testFindConnect(backend, network, owner, networkOwner)

	backend.fileRecordsSearch(key, now.Add(time.Minute))

	if peer.BlockchainVersion != 1 || peer.BlockchainHeight != 0 {
		t.Fatalf("the publisher reported the version %d and the height %d", peer.BlockchainVersion, peer.BlockchainHeight)
	}

	for n, file := range []struct {
		hash []byte
		id   uuid.UUID
	}{{hash1, id1}, {hash2, id2}} {
		if record, found := testRecordsGet(backend, file.hash, key, file.id); !found || !record.Missing.Equal(now) || !record.Gone.Equal(now.Add(time.Minute)) {
			t.Fatalf("file record %d: listed %t, record %+v", n+1, found, record)
		}
	}
}

// TestFileRecordsRebuild checks that a ledger of the warehouse that was lost is set anew at start from the blocks that the blockchain cache stores:
// each file that the warehouse stores data of is listed with the file records that have its hash, in the version and the block stored.
func TestFileRecordsRebuild(t *testing.T) {
	backend, _ := testRecordsBackend(t)
	cache := testBlockchainCache(t, backend)

	// The files of the warehouse. File 1 has a file record in each of two blockchains, file 2 has two in one. The file record of file 3 is in a block that is not stored.
	// File 4 has no file record. A file record names a file that the warehouse does not store.
	hash1, hash2, hash3, hash4 := testRecordsFile(t, backend), testRecordsFile(t, backend), testRecordsFile(t, backend), testRecordsFile(t, backend)
	directory := backend.UserWarehouse.Directory

	record := func(hash []byte) (file blockchain.BlockRecordFile) {
		file = testFileRecord(uuid.NewV7(), "Files", "file")
		file.Hash = hash
		return file
	}

	chainA, chainB, chainC := testFileChainNew(t), testFileChainNew(t), testFileChainNew(t)
	record1A, record2A, record2A2, record3A, recordNone := record(hash1), record(hash2), record(hash2), record(hash3), record(protocol.HashData(hash1))
	record1B := record(hash1)

	chainA.add()
	chainA.add(record1A, recordNone)
	chainA.add(record2A)
	chainA.add(record3A)
	chainA.add()
	chainA.add(record2A2)
	chainB.add(record1B)
	chainC.add()

	// A version above 0 for blockchain A: a file record in a further block is deleted.
	deleted := record(hash4)
	chainA.add(deleted)
	if _, version, _, status := chainA.chain.DeleteFiles([]uuid.UUID{deleted.ID}); status != blockchain.StatusOK || version != 1 {
		t.Fatalf("deleting a file record: status %d, version %d", status, version)
	}

	// store stores the blocks with the numbers of the blockchain in the blockchain cache.
	store := func(chain *testFileChain, numbers ...uint64) {
		t.Helper()

		version, blocks := chain.blocks()
		header := blockchain.NewBlockchainHeader(chain.publicKey, version)

		for _, number := range numbers {
			if _, err := cache.Store.IngestBlock(header, blocks[number]); err != nil {
				t.Fatalf("storing block %d: %v", number, err)
			}
		}
	}

	store(chainA, 0, 1, 2, 4, 5)
	store(chainB, 0)
	store(chainC, 0)

	// reopen opens the warehouse again, after its file with the ledger was set to the content. Without a content the file is removed.
	reopen := func(content string) {
		t.Helper()

		path := filepath.Join(directory, "swarm.json")
		if content == "" {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte(content), 0666); err != nil {
			t.Fatal(err)
		}

		var err error
		if backend.UserWarehouse, err = warehouse.Init(directory); err != nil {
			t.Fatal(err)
		}
	}

	// expect checks the file records that the ledger lists for a file.
	expect := func(name string, hash []byte, expected ...warehouse.FileRecord) {
		t.Helper()

		records, whole, listed := backend.UserWarehouse.FileRecords(hash)
		if listed != (len(expected) > 0) || listed && !whole || len(records) != len(expected) {
			t.Fatalf("%s: file %x listed %t, whole %t, with %d file records, expected %d", name, hash[:4], listed, whole, len(records), len(expected))
		}

		for _, record := range expected {
			if stored, found := testRecordsGet(backend, hash, record.Blockchain, record.FileID); !found || stored.Version != record.Version || stored.Block != record.Block || !stored.Missing.IsZero() || !stored.Gone.IsZero() {
				t.Fatalf("%s: file %x has the file record %+v, found %t, expected %+v", name, hash[:4], stored, found, record)
			}
		}
	}

	expectAll := func(name string) {
		t.Helper()

		expect(name, hash1, warehouse.FileRecord{Blockchain: chainA.publicKey, FileID: record1A.ID, Version: 1, Block: 1}, warehouse.FileRecord{Blockchain: chainB.publicKey, FileID: record1B.ID, Version: 0, Block: 0})
		expect(name, hash2, warehouse.FileRecord{Blockchain: chainA.publicKey, FileID: record2A.ID, Version: 1, Block: 2}, warehouse.FileRecord{Blockchain: chainA.publicKey, FileID: record2A2.ID, Version: 1, Block: 5})
		expect(name, hash3)
		expect(name, hash4)

		if blockchains := backend.UserWarehouse.Blockchains(); len(blockchains) != 2 || backend.UserWarehouse.LedgerLost() {
			t.Fatalf("%s: the ledger lists %d blockchains, lost %t", name, len(blockchains), backend.UserWarehouse.LedgerLost())
		}
		for _, hash := range [][]byte{hash1, hash2, hash3, hash4} {
			if !testRecordsStored(backend, hash) {
				t.Fatalf("%s: file %x is deleted", name, hash[:4])
			}
		}
	}

	// The file with the ledger is missing.
	reopen("")
	backend.fileRecordsRebuild()
	expectAll("file with the ledger missing")

	// The ledger is read from the file that was written.
	content, err := os.ReadFile(filepath.Join(directory, "swarm.json"))
	if err != nil {
		t.Fatal(err)
	}
	reopen(string(content))
	expectAll("opened again")

	// A ledger that is not lost is left as it is: the file record of blockchain B is removed, and stays removed.
	if _, err := backend.UserWarehouse.UpdateRecords(chainB.publicKey, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		return record, false
	}); err != nil {
		t.Fatal(err)
	}
	backend.fileRecordsRebuild()
	expect("ledger that is not lost", hash1, warehouse.FileRecord{Blockchain: chainA.publicKey, FileID: record1A.ID, Version: 1, Block: 1})

	// The file with the ledger is not decoded.
	reopen("{\"files\": [")
	backend.fileRecordsRebuild()
	expectAll("file with the ledger not decoded")

	// Without a blockchain cache the ledger stays lost, and without a warehouse nothing is done.
	reopen("")
	backend.GlobalBlockchainCache = nil
	backend.fileRecordsRebuild()
	if !backend.UserWarehouse.LedgerLost() || len(backend.UserWarehouse.Blockchains()) != 0 {
		t.Fatalf("without a blockchain cache: the ledger is not lost")
	}

	backend.GlobalBlockchainCache, backend.UserWarehouse = cache, nil
	backend.fileRecordsRebuild()
}

// TestFileRecordsRenamed checks the search for the file records of downloaded files after the publisher gave one of its files another name, which is a new version of its blockchain:
// each file record is found again in its block, also the one that was replaced, and none is gone.
func TestFileRecordsRenamed(t *testing.T) {
	testRootPeers(t)

	owner, networkOwner := testFindBackend(t)
	key := owner.peerPublicKey
	chain := owner.UserBlockchain

	backend, network := testRecordsBackend(t)
	cache := testBlockchainCache(t, backend)
	if err := cache.downloaded(key); err != nil {
		t.Fatal(err)
	}

	// The publisher has 10 file records, one per block from block 1 on, with the File IDs that its blockchain sets. The peer downloaded the files 0, 4 and 9.
	testFileBlock(t, chain)

	var published []blockchain.BlockRecordFile
	hashes := make(map[int][]byte)

	for n := 0; n < 10; n++ {
		file := testFileRecord(uuid.Nil(), "Files", fmt.Sprintf("file %d", n))
		if n == 0 || n == 4 || n == 9 {
			hashes[n] = testRecordsFile(t, backend)
			file.Hash = hashes[n]
		}

		list := []blockchain.BlockRecordFile{file}
		if _, _, status := chain.AddFiles(list); status != blockchain.StatusOK {
			t.Fatalf("adding file %d: status %d", n, status)
		}
		published = append(published, list[0])

		if hash, ok := hashes[n]; ok {
			testRecordsAdd(t, backend, hash, key, list[0].ID, 0, uint64(n+1))
		}

		time.Sleep(2 * time.Millisecond)
	}

	testFindConnect(backend, network, owner, networkOwner)

	// The files 0 and 9 get another name, one after the other. After each one the file records are missing, and the search finds each one in its block of the new version.
	for round, n := range []int{0, 9} {
		version := uint64(round + 1)

		published[n].Tags = []blockchain.BlockRecordFileTag{blockchain.TagFromText(blockchain.TagName, fmt.Sprintf("renamed %d", n))}
		if height, newVersion, status := chain.ReplaceFiles([]blockchain.BlockRecordFile{published[n]}); status != blockchain.StatusOK || height != 11 || newVersion != version {
			t.Fatalf("file %d renamed: status %d, height %d, version %d", n, status, height, newVersion)
		}

		now := time.Unix(time.Now().Unix(), 0).UTC()
		backend.fileRecordsMissing(key, now, func(recordVersion, blockNumber uint64) bool { return recordVersion < version })

		for number, hash := range hashes {
			if record, found := testRecordsGet(backend, hash, key, published[number].ID); !found || !record.Missing.Equal(now) {
				t.Fatalf("file %d renamed: file record of file %d listed %t, missing since %s", n, number, found, record.Missing)
			}
		}

		backend.fileRecordsSearch(key, now)

		for number, hash := range hashes {
			record, found := testRecordsGet(backend, hash, key, published[number].ID)
			if !found || !record.Missing.IsZero() || !record.Gone.IsZero() || record.Version != version || record.Block != uint64(number+1) {
				t.Fatalf("file %d renamed: file record of file %d listed %t, %+v, expected block %d of version %d", n, number, found, record, number+1, version)
			} else if !testRecordsStored(backend, hash) {
				t.Fatalf("file %d renamed: file %d is deleted", n, number)
			}
		}
	}

	if len(backend.UserWarehouse.MissingBlockchains()) != 0 {
		t.Fatalf("a file record is missing after the search")
	}
}
