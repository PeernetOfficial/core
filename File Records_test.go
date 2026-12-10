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
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testRecordsBackend returns a peer as testFindBackend does, which can be signalled that a search for the file records that are missing is due.
func testRecordsBackend(t *testing.T) (backend *Backend, network *Network) {
	backend, network = testFindBackend(t)
	backend.fileRecords.wake = make(chan struct{}, 1)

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

// testRecordsSince sets the time since which the file record of the blockchain with the File ID is missing.
func testRecordsSince(t *testing.T, backend *Backend, key ed25519.PublicKey, id uuid.UUID, since time.Time) {
	t.Helper()

	if _, err := backend.UserWarehouse.UpdateRecords(key, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if record.FileID == id {
			record.Missing = since
		}
		return record, true
	}); err != nil {
		t.Fatal(err)
	}
}

// testRecordsDue returns whether a search for the file records of the blockchain that are missing is due, and takes what is due: no search is due after it.
// It fails the test if a search is due for another blockchain, if one is due without the signal for it, and if the signal is set without one.
func testRecordsDue(t *testing.T, backend *Backend, key ed25519.PublicKey) (due bool) {
	t.Helper()

	backend.fileRecords.Lock()
	pending := backend.fileRecords.pending
	backend.fileRecords.pending = nil
	backend.fileRecords.Unlock()

	woken := false
	select {
	case <-backend.fileRecords.wake:
		woken = true
	default:
	}

	_, due = pending[publicKey2Array(key)]

	if woken != (len(pending) > 0) {
		t.Fatalf("search signalled %t, with %d blockchains that a search is due for", woken, len(pending))
	} else if len(pending) > 1 || len(pending) == 1 && !due {
		t.Fatalf("a search is due for %d blockchains, for the blockchain %t", len(pending), due)
	}

	return due
}

// testRecordsStored returns whether the warehouse stores the file.
func testRecordsStored(backend *Backend, hash []byte) bool {
	_, _, status, _ := backend.UserWarehouse.FileExists(hash)

	return status == warehouse.StatusOK
}

// TestFileRecordIsFound checks when a search found a file record: it returned one with the hash of the file, in the version given or in a higher one.
func TestFileRecordIsFound(t *testing.T) {
	hash, other := protocol.HashData([]byte{1}), protocol.HashData([]byte{2})
	file, fileOther := blockchain.BlockRecordFile{Hash: hash}, blockchain.BlockRecordFile{Hash: other}

	for _, test := range []struct {
		name    string
		result  fileFound
		err     error
		version uint64 // The version from which on the file record is searched for.
		found   bool
	}{
		{"found in the version", fileFound{file: file, version: 4, blockNumber: 7}, nil, 4, true},
		{"found in a version above", fileFound{file: file, version: 5, blockNumber: 7}, nil, 4, true},
		{"found in a version below", fileFound{file: file, version: 3, blockNumber: 7}, nil, 4, false},
		{"found in version 0, searched for from version 0 on", fileFound{file: file, blockNumber: 2}, nil, 0, true},
		{"found in version 4, searched for from version 0 on", fileFound{file: file, version: 4, blockNumber: 2}, nil, 0, true},
		{"found in version 0, searched for from version 1 on", fileFound{file: file, blockNumber: 2}, nil, 1, false},

		{"another hash", fileFound{file: fileOther, version: 4, blockNumber: 7}, nil, 4, false},
		{"another hash, searched for from version 0 on", fileFound{file: fileOther, version: 4, blockNumber: 7}, nil, 0, false},
		{"a folder, which has no file record", fileFound{version: 4, folder: true}, nil, 4, false},

		{"not found", fileFound{version: 4}, ErrFindFileNotFound, 4, false},
		{"not found, searched for from version 0 on", fileFound{}, ErrFindFileNotFound, 0, false},
		{"block not available", fileFound{}, ErrFindFileUnavailable, 4, false},
		{"stopped", fileFound{version: 4}, ErrFindFileStopped, 4, false},
		{"file record with an error", fileFound{file: file, version: 4, blockNumber: 7}, ErrFindFileUnavailable, 4, false},
	} {
		if found := fileRecordIsFound(test.result, test.err, hash, test.version); found != test.found {
			t.Errorf("%s: found %t, expected %t", test.name, found, test.found)
		}
	}
}

// TestFileRecordsStated checks the version of a blockchain that its owner states: the highest of the one in the peer list, the one of the blocks that the owner stores as a source,
// and the one of its blockchain record. Other peers state nothing: the version is 0.
func TestFileRecordsStated(t *testing.T) {
	backend, _ := testRecordsBackend(t)

	owner := testPeerConnections(t, backend, "10.0.0.1")
	other := testPeerConnections(t, backend, "10.0.0.2")
	key := owner.PublicKey

	expect := func(name string, sources []*blockSource, record *BlockchainStoring, expected uint64) {
		t.Helper()

		if version := backend.fileRecordsStated(key, sources, record); version != expected {
			t.Fatalf("%s: version %d, expected %d", name, version, expected)
		}
	}

	// Sources that are not the owner: the peer itself, and another peer that stores blocks of a higher version.
	local := &blockSource{version: 9, stored: testRanges(0, 50)}
	sourceOther := &blockSource{peer: other, version: 8, stored: testRanges(0, 40)}

	expect("nothing known", nil, nil, 0)
	expect("sources that are not the owner", []*blockSource{local, sourceOther}, nil, 0)

	// The owner is in the peer list, at first without a blockchain reported.
	testPeerlistAdd(backend, owner)
	expect("owner without a blockchain", []*blockSource{local, sourceOther}, nil, 0)

	owner.BlockchainVersion, owner.BlockchainHeight = 3, 10
	expect("peer list", []*blockSource{local, sourceOther}, nil, 3)

	owner.BlockchainVersion, owner.BlockchainHeight = 3, 0
	expect("peer list, height 0", nil, nil, 3)

	// The owner as a source, and its blockchain record: the highest version counts.
	owner.BlockchainVersion, owner.BlockchainHeight = 3, 10
	sourceOwner := &blockSource{peer: owner, version: 4, stored: testRanges(0, 20)}

	expect("owner as a source", []*blockSource{local, sourceOther, sourceOwner}, nil, 4)
	expect("owner as a source of a lower version", []*blockSource{{peer: owner, version: 2, stored: testRanges(0, 20)}}, nil, 3)
	expect("owner as a source of the same version", []*blockSource{{peer: owner, version: 3, stored: testRanges(0, 12)}}, nil, 3)

	expect("blockchain record", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 5, Count: 7, CompleteBlocks: true}, 5)
	expect("blockchain record of a lower version", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 3, Count: 70, CompleteBlocks: true}, 4)
	expect("blockchain record of the same version", []*blockSource{sourceOwner}, &BlockchainStoring{Peer: owner, Version: 4, Count: 21, CompleteBlocks: true}, 4)
	expect("blockchain record of a lower version than the peer list", nil, &BlockchainStoring{Peer: owner, Version: 2, Count: 70, CompleteBlocks: true}, 3)

	// The owner is not in the peer list.
	delete(backend.peerList, publicKey2Array(key))
	expect("blockchain record alone", nil, &BlockchainStoring{Peer: owner, Version: 5, Count: 7, CompleteBlocks: true}, 5)
	expect("source alone", []*blockSource{sourceOwner}, nil, 4)
	expect("source of a lower version than the blockchain record", []*blockSource{{peer: owner, version: 2, stored: testRanges(0, 20)}}, &BlockchainStoring{Peer: owner, Version: 5, Count: 7, CompleteBlocks: true}, 5)
}

// TestFileRecordsMissing checks which file records are marked as missing: those whose block is outdated by what the owner of the blockchain reports in its messages,
// and those of a lower version than a block that is stored in the blockchain cache. A file record that is missing keeps its time, and is set to each higher version that the peer learns of.
// A search is due if a file record is marked, and if one that is missing is set to a higher version.
func TestFileRecordsMissing(t *testing.T) {
	backend, _ := testRecordsBackend(t)
	key, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	all := func(version, blockNumber uint64) bool { return true }
	none := func(version, blockNumber uint64) bool { return false }

	// Without a warehouse nothing is marked.
	backend.fileRecordsMissing(key, time.Now(), 3, all)
	if testRecordsDue(t, backend, key) {
		t.Fatalf("without a warehouse: a search is due")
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

	// records returns the file records, in the order above.
	records := func() (list [5]warehouse.FileRecord) {
		t.Helper()

		for n, file := range []struct {
			hash []byte
			key  ed25519.PublicKey
			id   uuid.UUID
		}{{hash, key, id1}, {hash, key, id2}, {hash2, key, id3}, {hash2, key, id4}, {hash, other, idOther}} {
			record, found := testRecordsGet(backend, file.hash, file.key, file.id)
			if !found {
				t.Fatalf("file record %d is not listed", n+1)
			}
			list[n] = record
		}

		return list
	}

	// expect checks whether a search is due, the versions of the file records, and which ones are missing. Each file record keeps its block.
	expect := func(name string, expectDue bool, versions [5]uint64, missing ...bool) {
		t.Helper()

		for n, record := range records() {
			if record.Missing.IsZero() == missing[n] || record.Version != versions[n] || record.Block != [5]uint64{5, 9, 1, 0, 9}[n] {
				t.Fatalf("%s: file record %d is missing since %s, in block %d of version %d, expected missing %t, version %d", name, n+1, record.Missing, record.Block, record.Version, missing[n], versions[n])
			}
		}
		if due := testRecordsDue(t, backend, key); due != expectDue {
			t.Fatalf("%s: search due %t, expected %t", name, due, expectDue)
		}
	}

	// A file record that is not missing keeps its version, whatever version the peer learns of.
	backend.fileRecordsMissing(key, time.Now(), 9, none)
	expect("no block outdated", false, [5]uint64{3, 3, 2, 4, 2}, false, false, false, false, false)

	// A blockchain that no file was downloaded for.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	backend.fileRecordsMissing(unknown, time.Now(), 9, all)
	if testRecordsDue(t, backend, unknown) {
		t.Fatalf("blockchain without a file: a search is due")
	}
	expect("blockchain without a file", false, [5]uint64{3, 3, 2, 4, 2}, false, false, false, false, false)

	// The owner reports version 3 with the height 10: the file records of the versions 2 and 4 are missing. The one of version 2 is set to version 3, the one of version 4 keeps its version.
	// No reason is set to keep the blockchain in the blockchain cache.
	cache := testBlockchainCache(t, backend)
	peer := &PeerInfo{Backend: backend, PublicKey: key, BlockchainVersion: 3, BlockchainHeight: 10}

	before := time.Now().Add(-time.Second)
	cache.SeenBlockchainVersion(peer)
	expect("version 3 and height 10 reported", true, [5]uint64{3, 3, 3, 4, 2}, false, false, true, true, false)

	times := records()
	if times[2].Missing.Before(before) || times[2].Missing.After(time.Now()) || !times[3].Missing.Equal(times[2].Missing) {
		t.Fatalf("version 3 and height 10 reported: missing since %s and %s", times[2].Missing, times[3].Missing)
	}

	// The same again: nothing is marked, and no search is due. Neither is one with a higher height that marks nothing.
	cache.SeenBlockchainVersion(peer)
	expect("the same reported again", false, [5]uint64{3, 3, 3, 4, 2}, false, false, true, true, false)

	peer.BlockchainHeight = 11
	cache.SeenBlockchainVersion(peer)
	expect("version 3 and height 11 reported", false, [5]uint64{3, 3, 3, 4, 2}, false, false, true, true, false)

	// With the height 9 the file record in block 9 is missing, and the others keep their time.
	backend.fileRecordsMissing(key, time.Now().Add(time.Hour), 3, func(version, blockNumber uint64) bool { return version != 3 || blockNumber >= 9 })
	expect("version 3 and height 9 reported", true, [5]uint64{3, 3, 3, 4, 2}, false, true, true, true, false)

	if after := records(); !after[2].Missing.Equal(times[2].Missing) || !after[3].Missing.Equal(times[3].Missing) || !after[1].Missing.After(times[2].Missing.Add(30*time.Minute)) {
		t.Fatalf("version 3 and height 9 reported: missing since %s, %s and %s", after[1].Missing, after[2].Missing, after[3].Missing)
	}

	// A lower version that marks nothing has no search follow. A higher one has, once: the file records that are missing are set to it.
	backend.fileRecordsMissing(key, time.Now(), 2, none)
	expect("version 2 known", false, [5]uint64{3, 3, 3, 4, 2}, false, true, true, true, false)

	backend.fileRecordsMissing(key, time.Now(), 4, none)
	expect("version 4 known", true, [5]uint64{3, 4, 4, 4, 2}, false, true, true, true, false)

	backend.fileRecordsMissing(key, time.Now(), 5, none)
	expect("version 5 known", true, [5]uint64{3, 5, 5, 5, 2}, false, true, true, true, false)

	backend.fileRecordsMissing(key, time.Now(), 5, none)
	expect("version 5 known again", false, [5]uint64{3, 5, 5, 5, 2}, false, true, true, true, false)

	backend.fileRecordsMissing(key, time.Now(), 4, none)
	expect("version 4 known after version 5", false, [5]uint64{3, 5, 5, 5, 2}, false, true, true, true, false)

	// A file record that is marked has a search follow with any version: the height 5 of version 3 marks the file record in block 5.
	peer.BlockchainHeight = 5
	cache.SeenBlockchainVersion(peer)
	expect("version 3 and height 5 reported", true, [5]uint64{3, 5, 5, 5, 2}, true, true, true, true, false)

	// A file record that is marked with a higher version is set to it.
	backend.fileRecordsMissing(other, time.Now(), 7, all)
	if !testRecordsDue(t, backend, other) {
		t.Fatalf("other blockchain marked with version 7: no search is due")
	}
	if record := records()[4]; record.Missing.IsZero() || record.Version != 7 || record.Block != 9 {
		t.Fatalf("other blockchain marked with version 7: file record %+v", record)
	}
	testRecordsSince(t, backend, other, idOther, time.Time{})

	// The file records are found again: file record 1 in version 3, the others in version 4. Nothing is missing, and no search is due with a higher version.
	if _, err := backend.UserWarehouse.UpdateRecords(key, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if record.Missing, record.Version = (time.Time{}), 4; record.FileID == id1 {
			record.Version = 3
		}
		return record, true
	}); err != nil {
		t.Fatal(err)
	}
	expect("found again", false, [5]uint64{3, 4, 4, 4, 7}, false, false, false, false, false)

	backend.fileRecordsMissing(key, time.Now(), 6, none)
	expect("version 6 known, nothing missing", false, [5]uint64{3, 4, 4, 4, 7}, false, false, false, false, false)

	// A block of version 3 that is stored marks none, and a block of version 4 the one of version 3.
	if err := cache.downloaded(key); err != nil {
		t.Fatal(err)
	}

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("storing a block of version 3: %v", err)
	}
	expect("block of version 3 stored", false, [5]uint64{3, 4, 4, 4, 7}, false, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 2)[1], cacheReasonURI); err != nil {
		t.Fatalf("storing a second block of version 3: %v", err)
	}
	expect("second block of version 3 stored", false, [5]uint64{3, 4, 4, 4, 7}, false, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 4, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("storing a block of version 4: %v", err)
	}
	expect("block of version 4 stored", true, [5]uint64{4, 4, 4, 4, 7}, true, false, false, false, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 3, 1)[0], cacheReasonURI); err == nil {
		t.Fatalf("a block of version 3 is stored after one of version 4")
	}
	expect("block of version 3 refused", false, [5]uint64{4, 4, 4, 4, 7}, true, false, false, false, false)

	// Each file record is missing: a block of a higher version marks none, and has a search follow.
	backend.fileRecordsMissing(key, time.Now(), 4, all)
	expect("each file record missing", true, [5]uint64{4, 4, 4, 4, 7}, true, true, true, true, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 5, 1)[0], cacheReasonURI); err != nil {
		t.Fatalf("storing a block of version 5: %v", err)
	}
	expect("block of version 5 stored", true, [5]uint64{5, 5, 5, 5, 7}, true, true, true, true, false)

	if err := cache.storeBlock(key, testBlocksVersion(privateKey, 5, 2)[1], cacheReasonURI); err != nil {
		t.Fatalf("storing a second block of version 5: %v", err)
	}
	expect("second block of version 5 stored", false, [5]uint64{5, 5, 5, 5, 7}, true, true, true, true, false)
}

// TestFileRecordsApply checks how what a search found is stored in the ledger: a file record that is found is set to its block. One that is not found stays missing,
// and is removed once it is missing since 3 days: its file is then deleted. A search that reached no peer removes none. A file record that is not missing is left as it is.
func TestFileRecordsApply(t *testing.T) {
	backend, _ := testRecordsBackend(t)
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	now := time.Unix(time.Now().Unix(), 0).UTC()
	found := fileRecordFound{version: 4, blockNumber: 7}

	type testRecord struct {
		name    string
		missing time.Duration // The time that the file record is missing since, before the time now. 0 for a file record that is not missing.
		found   bool          // Whether the search found the file record.

		expectListed  bool
		expectVersion uint64
		expectBlock   uint64
		expectMissing bool

		hash []byte
		id   uuid.UUID
	}

	// add stores the file records in block 5 of version 3 of the blockchain, each one for its own file, and returns what the search found: it names a file record by the hash of its file and its File ID.
	add := func(blockchainKey ed25519.PublicKey, records []*testRecord) (results map[fileRecordKey]fileRecordFound) {
		t.Helper()

		results = make(map[fileRecordKey]fileRecordFound)

		for _, record := range records {
			record.hash, record.id = testRecordsFile(t, backend), uuid.NewV7()
			testRecordsAdd(t, backend, record.hash, blockchainKey, record.id, 3, 5)

			if record.missing != 0 {
				testRecordsSince(t, backend, blockchainKey, record.id, now.Add(-record.missing))
			}
			if record.found {
				results[fileRecordKey{hash: [32]byte(record.hash), fileID: record.id}] = found
			}
		}

		return results
	}

	// expect checks the file records in the ledger, and that the file of each one that is not listed is deleted.
	expect := func(blockchainKey ed25519.PublicKey, records []*testRecord) {
		t.Helper()

		for _, record := range records {
			stored, listed := testRecordsGet(backend, record.hash, blockchainKey, record.id)
			if listed != record.expectListed || testRecordsStored(backend, record.hash) != record.expectListed {
				t.Fatalf("%s: listed %t, file stored %t, expected %t", record.name, listed, testRecordsStored(backend, record.hash), record.expectListed)
			} else if !listed {
				continue
			}

			var expectMissing time.Time
			if record.expectMissing {
				expectMissing = now.Add(-record.missing)
			}

			if stored.Version != record.expectVersion || stored.Block != record.expectBlock || !stored.Missing.Equal(expectMissing) {
				t.Fatalf("%s: file record %+v, expected version %d, block %d, missing since %s", record.name, stored, record.expectVersion, record.expectBlock, expectMissing)
			}
		}
	}

	// A search that reached a peer.
	records := []*testRecord{
		{name: "missing since 10 hours, not found", missing: 10 * time.Hour, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true},
		{name: "missing since 10 hours, found", missing: 10 * time.Hour, found: true, expectListed: true, expectVersion: 4, expectBlock: 7},
		{name: "missing since a second less than 3 days, not found", missing: fileRecordGrace - time.Second, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true},
		{name: "missing since 3 days, not found", missing: fileRecordGrace},
		{name: "missing since 4 days, not found", missing: fileRecordGrace + 24*time.Hour},
		{name: "missing since 3 days, found", missing: fileRecordGrace, found: true, expectListed: true, expectVersion: 4, expectBlock: 7},
		{name: "not missing, not found", expectListed: true, expectVersion: 3, expectBlock: 5},
		{name: "not missing, found", found: true, expectListed: true, expectVersion: 3, expectBlock: 5},
	}
	results := add(key, records)

	// A file with the File ID of a file record that is found: what was found is the file record of the other file.
	hashSame := testRecordsFile(t, backend)
	testRecordsAdd(t, backend, hashSame, key, records[1].id, 3, 5)

	if _, err := backend.UserWarehouse.UpdateRecords(key, func(hash []byte, stored warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if bytes.Equal(hash, hashSame) {
			stored.Missing = now.Add(-10 * time.Hour)
		}
		return stored, true
	}); err != nil {
		t.Fatal(err)
	}

	// The file records that are searched for are those that are missing, and the one of the file with the same File ID: each one from its version in the ledger on.
	if _, err := backend.UserWarehouse.UpdateRecords(key, func(hash []byte, stored warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if stored.FileID == records[2].id {
			stored.Version = 8
		}
		return stored, true
	}); err != nil {
		t.Fatal(err)
	}
	records[2].expectVersion = 8

	targets := backend.fileRecordsTargets(key)
	expectTargets := 1

	for n, record := range records {
		expectVersion := uint64(3)
		if n == 2 {
			expectVersion = 8
		}

		version, isTarget := targets[fileRecordKey{hash: [32]byte(record.hash), fileID: record.id}]
		if isTarget != (record.missing != 0) || isTarget && version != expectVersion {
			t.Fatalf("%s: searched for %t, from version %d on", record.name, isTarget, version)
		} else if isTarget {
			expectTargets++
		}
	}
	if version, isTarget := targets[fileRecordKey{hash: [32]byte(hashSame), fileID: records[1].id}]; len(targets) != expectTargets || !isTarget || version != 3 {
		t.Fatalf("%d file records are searched for, expected %d", len(targets), expectTargets)
	}

	// A search that reached no peer.
	recordsOther := []*testRecord{
		{name: "no peer reached: missing since 10 hours, not found", missing: 10 * time.Hour, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true},
		{name: "no peer reached: missing since 3 days, not found", missing: fileRecordGrace, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true},
		{name: "no peer reached: missing since 4 days, not found", missing: fileRecordGrace + 24*time.Hour, expectListed: true, expectVersion: 3, expectBlock: 5, expectMissing: true},
		{name: "no peer reached: missing since 4 days, found", missing: fileRecordGrace + 24*time.Hour, found: true, expectListed: true, expectVersion: 4, expectBlock: 7},
	}
	resultsOther := add(other, recordsOther)

	backend.fileRecordsApply(key, results, true, now)
	backend.fileRecordsApply(other, resultsOther, false, now)

	expect(key, records)
	expect(other, recordsOther)

	if stored, listed := testRecordsGet(backend, hashSame, key, records[1].id); !listed || stored.Version != 3 || stored.Block != 5 || !stored.Missing.Equal(now.Add(-10*time.Hour)) {
		t.Fatalf("file with the File ID of another file: listed %t, file record %+v", listed, stored)
	}

	if fileRecordGrace != 72*time.Hour || fileRecordCheck != time.Hour {
		t.Fatalf("file records are removed after %s, checked every %s", fileRecordGrace, fileRecordCheck)
	}
}

// TestFileRecordsDue checks which blockchains are searched for their file records that are missing: those that a search is due for, and those with a file record that is missing since 3 days.
// At start each one with a file record that is missing is searched. The peer has no connection. A file record in a block that the peer stores is found, unless the peer learned of a higher version
// than the one of the block. One that is not found stays: the search reached no peer.
func TestFileRecordsDue(t *testing.T) {
	testRootPeers(t)

	backend, _ := testRecordsBackend(t)
	cache := testBlockchainCache(t, backend)

	now := time.Unix(time.Now().Unix(), 0).UTC()

	type testChain struct {
		name        string
		since       time.Duration // The time that the file record is missing since, before the time now.
		due         bool          // Whether a search is due for the blockchain.
		version     uint64        // The version of the blockchain that the peer learned of. The blocks of the publisher are of version 0.
		stored      bool          // Whether the blockchain cache stores the blocks of the blockchain.
		expectFound bool
		expectStart bool // Whether the file record is found by the search at start.

		key  ed25519.PublicKey
		hash []byte
		id   uuid.UUID
	}

	chains := []*testChain{
		{name: "search due", since: time.Hour, due: true, stored: true, expectFound: true},
		{name: "no search due", since: time.Hour, stored: true, expectStart: true},
		{name: "no search due, missing since a second less than 3 days", since: fileRecordGrace - time.Second, stored: true, expectStart: true},
		{name: "missing since 3 days", since: fileRecordGrace, stored: true, expectFound: true},
		{name: "missing since 4 days, no block stored", since: fileRecordGrace + 24*time.Hour},
		{name: "search due, no block stored", since: time.Hour, due: true},
		{name: "search due, version 1 known", since: time.Hour, due: true, version: 1, stored: true},
		{name: "missing since 3 days, version 1 known", since: fileRecordGrace, version: 1, stored: true},
	}

	for _, chain := range chains {
		// The publisher has the file record in block 1 of version 0. The ledger names block 9.
		publisher := testFileChainNew(t)
		chain.key, chain.hash, chain.id = publisher.publicKey, testRecordsFile(t, backend), uuid.NewV7()

		record := testFileRecord(chain.id, "Files", chain.name)
		record.Hash = chain.hash
		publisher.add()
		publisher.add(record)

		testRecordsAdd(t, backend, chain.hash, chain.key, chain.id, 0, 9)

		if chain.stored {
			version, blocks := publisher.blocks()
			header := blockchain.NewBlockchainHeader(chain.key, version)

			for number, raw := range blocks {
				if _, err := cache.Store.IngestBlock(header, raw); err != nil {
					t.Fatalf("%s: storing block %d: %v", chain.name, number, err)
				}
			}
		}

		// The file record is missing with the version that the peer learned of. Marking it makes a search due.
		if since := now.Add(-chain.since); chain.due {
			backend.fileRecordsMissing(chain.key, since, chain.version, func(version, blockNumber uint64) bool { return true })
		} else if _, err := backend.UserWarehouse.UpdateRecords(chain.key, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
			record.Missing, record.Version = since, chain.version
			return record, true
		}); err != nil {
			t.Fatal(err)
		}
	}

	// expect checks the file records: found in block 1 of version 0, or missing in the version that the peer learned of. No file is deleted.
	expect := func(name string, isFound func(chain *testChain) bool) {
		t.Helper()

		for _, chain := range chains {
			record, listed := testRecordsGet(backend, chain.hash, chain.key, chain.id)
			if !listed || !testRecordsStored(backend, chain.hash) {
				t.Fatalf("%s, %s: file record listed %t, file stored %t", name, chain.name, listed, testRecordsStored(backend, chain.hash))
			}

			if found := isFound(chain); found && (!record.Missing.IsZero() || record.Version != 0 || record.Block != 1) {
				t.Fatalf("%s, %s: file record %+v, expected in block 1", name, chain.name, record)
			} else if !found && (!record.Missing.Equal(now.Add(-chain.since)) || record.Version != chain.version || record.Block != 9) {
				t.Fatalf("%s, %s: file record %+v, expected missing since %s in version %d", name, chain.name, record, now.Add(-chain.since), chain.version)
			}
		}

		// No search is due any more.
		backend.fileRecords.Lock()
		pending := len(backend.fileRecords.pending)
		backend.fileRecords.Unlock()

		if pending != 0 {
			t.Fatalf("%s: a search is due for %d blockchains after the searches", name, pending)
		}
	}

	backend.fileRecordsDue(now, false)
	expect("search", func(chain *testChain) bool { return chain.expectFound })

	// The same again changes nothing.
	backend.fileRecordsDue(now, false)
	expect("second search", func(chain *testChain) bool { return chain.expectFound })

	// At start each blockchain with a file record that is missing is searched.
	backend.fileRecordsDue(now, true)
	expect("search at start", func(chain *testChain) bool { return chain.expectFound || chain.expectStart })

	// Without a warehouse nothing is searched.
	backend.UserWarehouse = nil
	backend.fileRecordsDue(now, false)
	backend.fileRecordsDue(now, true)
}

// TestFileRecordsStart checks that the file records that are missing are searched for once at start, also those that no search is due for and that are not missing since 3 days.
// After the start a file record that is missing is searched for when a search becomes due for its blockchain, and not with the search for another blockchain.
func TestFileRecordsStart(t *testing.T) {
	testRootPeers(t)

	backend, _ := testRecordsBackend(t)
	cache := testBlockchainCache(t, backend)

	// The publisher has the file record in block 1, and the peer stores its blocks. The ledger names block 9, and the file record is missing since an hour.
	publisher := testFileChainNew(t)
	hash, id := testRecordsFile(t, backend), uuid.NewV7()

	record := testFileRecord(id, "Files", "file")
	record.Hash = hash
	publisher.add()
	publisher.add(record)

	version, blocks := publisher.blocks()
	header := blockchain.NewBlockchainHeader(publisher.publicKey, version)
	for number, raw := range blocks {
		if _, err := cache.Store.IngestBlock(header, raw); err != nil {
			t.Fatalf("storing block %d: %v", number, err)
		}
	}

	testRecordsAdd(t, backend, hash, publisher.publicKey, id, 0, 9)
	testRecordsSince(t, backend, publisher.publicKey, id, time.Now().Add(-time.Hour))

	// A second file that was downloaded for the same file record, and a file record of another blockchain that no block is stored of.
	hash2, hash3, id3 := testRecordsFile(t, backend), testRecordsFile(t, backend), uuid.NewV7()
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	testRecordsAdd(t, backend, hash2, publisher.publicKey, id, 0, 8)
	testRecordsAdd(t, backend, hash3, other, id3, 0, 9)

	// found waits until the file record of the first file is found, for at most 5 seconds.
	found := func(name string) {
		t.Helper()

		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if stored, _ := testRecordsGet(backend, hash, publisher.publicKey, id); stored.Missing.IsZero() && stored.Block == 1 {
				return
			} else if time.Now().After(end) {
				t.Fatalf("%s: the file record was not searched for: %+v", name, stored)
			}
		}
	}

	go backend.autoFileRecords()
	found("start")

	// The file record is missing again since an hour, and a search becomes due for the other blockchain: the blockchain is not searched.
	since := time.Now().Add(-time.Hour)
	if _, err := backend.UserWarehouse.UpdateRecords(publisher.publicKey, func(fileHash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
		if bytes.Equal(fileHash, hash) {
			record.Block, record.Missing = 9, since
		}
		return record, true
	}); err != nil {
		t.Fatal(err)
	}

	backend.fileRecordsMissing(other, time.Now(), 0, func(version, blockNumber uint64) bool { return true })

	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		backend.fileRecords.Lock()
		pending := len(backend.fileRecords.pending)
		backend.fileRecords.Unlock()

		if pending == 0 {
			break
		} else if time.Now().After(end) {
			t.Fatalf("the search that is due for the other blockchain did not run")
		}
	}
	time.Sleep(200 * time.Millisecond)

	if stored, _ := testRecordsGet(backend, hash, publisher.publicKey, id); !stored.Missing.Equal(time.Unix(since.Unix(), 0)) || stored.Block != 9 {
		t.Fatalf("search due for another blockchain: the file record was searched for: %+v", stored)
	}

	// A search becomes due for the blockchain: the file record of the second file is marked. Both are searched for, and the first one is found.
	backend.fileRecordsMissing(publisher.publicKey, time.Now(), 0, func(version, blockNumber uint64) bool { return blockNumber == 8 })
	found("search due")
}

// TestFileRecordsLookup checks which blockchain records of the lookup before a Join mark file records as missing: the one of the owner of the blockchain with a higher version.
// A search is due with it, and with each higher version while the file record is missing: the file record is set to that version.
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
		due     bool
		expect  uint64 // The version of the file record in the ledger.
	}{
		{"another peer with a higher version", peer, 9, false, false, 3},
		{"owner with a lower version", owner, 2, false, false, 3},
		{"owner with the same version", owner, 3, false, false, 3},
		{"owner with a higher version", owner, 4, true, true, 4},
		{"owner with that version again", owner, 4, true, false, 4},
		{"another peer with a version above it", peer, 9, true, false, 4},
		{"owner with a version above it", owner, 6, true, true, 6},
		{"owner with a version below it", owner, 5, true, false, 6},
	} {
		storing = []*dht.Node{{ID: key, Info: &BlockchainStoring{Peer: test.peer, Version: test.version, Count: 20, CompleteBlocks: true, Time: time.Now()}}}

		backend.swarmClosest(key)

		if stored, _ := testRecordsGet(backend, hash, key, id); stored.Missing.IsZero() == test.missing || stored.Version != test.expect || stored.Block != 5 {
			t.Fatalf("%s: file record missing since %s, in block %d of version %d, expected missing %t, version %d", test.name, stored.Missing, stored.Block, stored.Version, test.missing, test.expect)
		} else if due := testRecordsDue(t, backend, key); due != test.due {
			t.Fatalf("%s: search due %t, expected %t", test.name, due, test.due)
		}
	}
}

// TestFileRecordsSearch checks the search for the file records of downloaded files after the publisher deleted file records, which is a new version of its blockchain.
// The lookup before a Join marks the file records as missing. The search finds those that the blockchain still has, in their new block, and stores the blocks that it reads.
// A file record that the blockchain has no more, and one with another hash, stays missing: after 3 days it is removed, and its file is deleted unless another file record names it.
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
	farFuture := time.Now().Add(24 * 365 * time.Hour)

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

	backend.fileRecordsDue(farFuture, true)
	backend.fileRecordsSearch(key, time.Now())
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 || len(wh.MissingBlockchains(farFuture)) != 0 {
		t.Fatalf("nothing missing: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}

	// The lookup before a Join reports the publisher with version 0: nothing is marked.
	backend.swarmClosest(key)
	if len(wh.MissingBlockchains(farFuture)) != 0 || testRecordsDue(t, backend, key) {
		t.Fatalf("lookup with the version of the file records: file records are missing")
	}

	// The publisher deletes the file records B, E, F and G: its blockchain is of version 1. The lookup before a Join reports it, and each file record is missing, with the version 1 and the block that it had.
	if _, version, deleted, status := chain.DeleteFiles([]uuid.UUID{fileB.id, fileE.id, fileF.id, fileG.id}); status != blockchain.StatusOK || len(deleted) != 4 || version != 1 {
		t.Fatalf("deleting file records: status %d, %d deleted, version %d", status, len(deleted), version)
	}
	_, height, _ := chain.Header()

	started := time.Now().Add(-time.Second)
	backend.swarmClosest(key)

	if blockchains := wh.MissingBlockchains(time.Now()); len(blockchains) != 1 || !bytes.Equal(blockchains[0], key) || !testRecordsDue(t, backend, key) {
		t.Fatalf("lookup with a higher version: %d blockchains with a file record that is missing", len(blockchains))
	}

	since := get("lookup with a higher version", fileA).Missing
	for _, file := range files {
		record := get("lookup with a higher version", file)
		if record.Missing.Before(started) || record.Missing.After(time.Now()) || !record.Missing.Equal(since) || record.Version != 1 || record.Block != file.block {
			t.Fatalf("lookup with a higher version: file record of file %s is %+v", file.name, record)
		}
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

	// expect checks the file records of the publisher in the ledger: found in version 1, or still missing. No file is deleted.
	expect := func(name string, expectFound, expectMissing []*testFile) {
		t.Helper()

		for _, file := range expectFound {
			if record := get(name, file); !record.Missing.IsZero() || record.Version != 1 || record.Block != expectBlock(file) {
				t.Fatalf("%s: file record of file %s is %+v, expected in block %d of version 1", name, file.name, record, expectBlock(file))
			}
		}
		for _, file := range expectMissing {
			if record := get(name, file); !record.Missing.Equal(since) || record.Version != 1 || record.Block != file.block {
				t.Fatalf("%s: file record of file %s is %+v, expected missing since %s", name, file.name, record, since)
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

	backend.fileRecordsSearch(key, since)
	expect("search", []*testFile{fileA, fileD}, []*testFile{fileB, fileC, fileE, fileF, fileG})

	if announcements, getBlocks, swarms, _ := packets.reset(); announcements == 0 || getBlocks == 0 || swarms == 0 {
		t.Fatalf("search: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}

	header, found, err := cache.Store.ReadBlockchainHeader(key)
	if err != nil || !found || header.Version != 1 || header.Count == 0 || !header.IsStored(expectBlock(fileA)) || !header.IsStored(expectBlock(fileD)) {
		t.Fatalf("search: the blockchain cache stores %d blocks of version %d, found %t: %v", header.Count, header.Version, found, err)
	}
	t.Logf("blockchain of %d blocks in version 1, %d of them stored after the search", height, header.Count)

	// The search stored blocks of the version that it became due with: no further search is due.
	if testRecordsDue(t, backend, key) {
		t.Fatalf("search: a further search is due")
	}

	// The publisher adds the file record G again, in a new block. A search an hour later finds it, and the others stay missing.
	recordG := testFileRecord(fileG.id, "Files", "G again")
	recordG.Hash = fileG.hash
	testFileBlock(t, chain, recordG)

	packets.reset()
	backend.fileRecordsSearch(key, since.Add(time.Hour))
	expect("file record added again", []*testFile{fileA, fileD, fileG}, []*testFile{fileB, fileC, fileE, fileF})

	// The blocks that the first search stored are read from the blockchain cache: the new block is the one that is requested.
	if _, _, _, requested := packets.reset(); len(requested) != 1 || requested[0].Offset != height {
		t.Fatalf("file record added again: blocks requested %v, expected block %d", requested, height)
	}

	if block := get("file record added again", fileG).Block; block != height {
		t.Fatalf("file record added again: in block %d, expected %d", block, height)
	}

	// One second before the 3 days are over nothing is removed, and no search is due.
	packets.reset()
	backend.fileRecordsDue(since.Add(fileRecordGrace-time.Second), false)
	if announcements, _, _, _ := packets.reset(); announcements != 0 {
		t.Fatalf("one second before 3 days: %d Announcements sent", announcements)
	}

	backend.fileRecordsSearch(key, since.Add(fileRecordGrace-time.Second))
	expect("one second before 3 days", []*testFile{fileA, fileD, fileG}, []*testFile{fileB, fileC, fileE, fileF})

	// After 3 days the search is due, and the file records that it does not find are removed. The files B and C are deleted. File E stays for the own blockchain, and file F for the other blockchain.
	packets.reset()
	backend.fileRecordsDue(since.Add(fileRecordGrace), false)
	if announcements, _, _, _ := packets.reset(); announcements == 0 {
		t.Fatalf("after 3 days: no Announcement sent")
	}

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
		if record := get("after 3 days", file); !record.Missing.IsZero() || record.Version != 1 {
			t.Fatalf("after 3 days: file record of file %s is %+v", file.name, record)
		}
	}

	// Nothing is missing any more: no packet is sent.
	packets.reset()
	backend.fileRecordsDue(farFuture, true)
	if announcements, getBlocks, swarms, _ := packets.reset(); announcements != 0 || getBlocks != 0 || swarms != 0 || len(wh.MissingBlockchains(farFuture)) != 0 {
		t.Fatalf("nothing missing any more: %d Announcements, %d Get Block messages and %d Swarm messages sent", announcements, getBlocks, swarms)
	}
}

// TestFileRecordsDeleted checks the search for the file records of a publisher that deleted each of its file records: its blockchain has no block.
// The peer stores the blocks of the version before, which hold the file records: they are not found there, since the peer learned of the new version.
// The file records stay missing, also in a search that reaches no peer after 3 days. After 3 days a search that reaches the publisher has them removed, and the files are deleted.
func TestFileRecordsDeleted(t *testing.T) {
	testRootPeers(t)

	owner, networkOwner := testFindBackend(t)
	key := owner.peerPublicKey

	backend, network := testRecordsBackend(t)
	cache := testBlockchainCache(t, backend)

	hash1, hash2 := testRecordsFile(t, backend), testRecordsFile(t, backend)
	id1, id2 := uuid.NewV7(), uuid.NewV7()
	header := blockchain.NewBlockchainHeader(key, 0)

	for n, id := range []uuid.UUID{id1, id2} {
		record := testFileRecord(id, "Files", id.String())
		record.Hash = [][]byte{hash1, hash2}[n]
		testFileBlock(t, owner.UserBlockchain, record)

		testRecordsAdd(t, backend, record.Hash, key, id, 0, uint64(n))

		raw, status, err := owner.UserBlockchain.GetBlockRaw(uint64(n))
		if err != nil || status != blockchain.StatusOK {
			t.Fatalf("reading block %d: status %d: %v", n, status, err)
		} else if _, err := cache.Store.IngestBlock(header, raw); err != nil {
			t.Fatalf("storing block %d: %v", n, err)
		}
	}

	// A search finds the file records in the blocks stored, while the peer has not learned of another version.
	if found, err := backend.fileFindSources(key, nil, []*blockSource{backend.fileFindLocal(key)}, &fileTarget{isID: true, id: id1}); err != nil || !fileRecordIsFound(found, err, hash1, 0) {
		t.Fatalf("file record 1 in the blocks stored: %v", err)
	}

	if height, version, deleted, status := owner.UserBlockchain.DeleteFiles([]uuid.UUID{id1, id2}); status != blockchain.StatusOK || len(deleted) != 2 || version != 1 || height != 0 {
		t.Fatalf("deleting the file records: status %d, %d deleted, version %d, height %d", status, len(deleted), version, height)
	}

	now := time.Unix(time.Now().Unix(), 0).UTC()
	backend.fileRecordsMissing(key, now, 1, func(version, blockNumber uint64) bool { return true })

	files := []struct {
		hash []byte
		id   uuid.UUID
	}{{hash1, id1}, {hash2, id2}}

	// expectMissing checks that the file records are missing in the version, and that the files are stored.
	expectMissing := func(name string, version uint64) {
		t.Helper()

		for n, file := range files {
			if record, found := testRecordsGet(backend, file.hash, key, file.id); !found || !record.Missing.Equal(now) || record.Version != version || record.Block != uint64(n) || !testRecordsStored(backend, file.hash) {
				t.Fatalf("%s: file record %d: listed %t, record %+v, file stored %t", name, n+1, found, record, testRecordsStored(backend, file.hash))
			}
		}
	}

	// The peer has no connection: the publisher states nothing. The file records are in the blocks stored, which are of the version before the one that the peer learned of, and are not found.
	// No peer is reached, and nothing is removed after 3 days.
	backend.fileRecordsSearch(key, now.Add(fileRecordGrace))
	expectMissing("search without a connection", 1)

	// The publisher is in the peer list, and reports the version 1 and the height 0 in its answer to the lookup.
	peer := testFindConnect(backend, network, owner, networkOwner)

	backend.fileRecordsSearch(key, now.Add(time.Minute))

	if peer.BlockchainVersion != 1 || peer.BlockchainHeight != 0 {
		t.Fatalf("the publisher reported the version %d and the height %d", peer.BlockchainVersion, peer.BlockchainHeight)
	}
	expectMissing("search with the publisher", 1)

	backend.fileRecordsSearch(key, now.Add(fileRecordGrace))

	for n, file := range files {
		if _, found := testRecordsGet(backend, file.hash, key, file.id); found || testRecordsStored(backend, file.hash) {
			t.Fatalf("after 3 days: file record %d listed %t, file stored %t", n+1, found, testRecordsStored(backend, file.hash))
		}
	}
}

// TestFileRecordsOwnerRecord checks the search for a file record of a blockchain whose new version the peer learns of with the lookup of the search: it reports the owner with its blockchain record.
// The peer stores the blocks of the version before, which hold the file record: it is not found there. It is found there while the owner is reported with that version.
func TestFileRecordsOwnerRecord(t *testing.T) {
	testRootPeers(t)

	backend, network := testRecordsBackend(t)
	other, networkOther := testFindBackend(t)
	testFindConnect(backend, network, other, networkOther)
	cache := testBlockchainCache(t, backend)

	// The publisher has the file record in block 1 of version 0, and the peer stores its blocks. The ledger names block 9, and the file record is missing since an hour.
	publisher := testFileChainNew(t)
	key := publisher.publicKey
	hash, id := testRecordsFile(t, backend), uuid.NewV7()

	record := testFileRecord(id, "Files", "file")
	record.Hash = hash
	publisher.add()
	publisher.add(record)

	version, blocks := publisher.blocks()
	header := blockchain.NewBlockchainHeader(key, version)
	for number, raw := range blocks {
		if _, err := cache.Store.IngestBlock(header, raw); err != nil {
			t.Fatalf("storing block %d: %v", number, err)
		}
	}

	now := time.Unix(time.Now().Unix(), 0).UTC()
	since := now.Add(-time.Hour)

	testRecordsAdd(t, backend, hash, key, id, 0, 9)
	testRecordsSince(t, backend, key, id, since)

	// The peer that the lookup asks reports the owner, which is not in the peer list, with its blockchain record.
	owner := &PeerInfo{Backend: backend, PublicKey: key, isVirtual: true}
	var storing []*dht.Node

	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: node.Info, Storing: storing})
			request.Done()
		}
	}

	// The owner is reported with version 1: the file record in the block of version 0 is not found.
	storing = []*dht.Node{{ID: key, Info: &BlockchainStoring{Peer: owner, Version: 1, Count: 0, CompleteBlocks: true, Time: time.Now()}}}
	backend.fileRecordsSearch(key, now)

	if stored, listed := testRecordsGet(backend, hash, key, id); !listed || !stored.Missing.Equal(since) || stored.Version != 0 || stored.Block != 9 {
		t.Fatalf("owner reported with version 1: listed %t, file record %+v", listed, stored)
	}

	// The owner is reported with version 0: the file record is found.
	storing = []*dht.Node{{ID: key, Info: &BlockchainStoring{Peer: owner, Version: 0, Count: 2, CompleteBlocks: true, Time: time.Now()}}}
	backend.fileRecordsSearch(key, now)

	if stored, listed := testRecordsGet(backend, hash, key, id); !listed || !stored.Missing.IsZero() || stored.Version != 0 || stored.Block != 1 {
		t.Fatalf("owner reported with version 0: listed %t, file record %+v", listed, stored)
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
			if stored, found := testRecordsGet(backend, hash, record.Blockchain, record.FileID); !found || stored.Version != record.Version || stored.Block != record.Block || !stored.Missing.IsZero() {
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
// each file record is found again in its block, also the one that was replaced, and none stays missing.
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
		backend.fileRecordsMissing(key, now, version, func(recordVersion, blockNumber uint64) bool { return recordVersion < version })

		for number, hash := range hashes {
			if record, found := testRecordsGet(backend, hash, key, published[number].ID); !found || !record.Missing.Equal(now) {
				t.Fatalf("file %d renamed: file record of file %d listed %t, missing since %s", n, number, found, record.Missing)
			}
		}

		backend.fileRecordsSearch(key, now)

		for number, hash := range hashes {
			record, found := testRecordsGet(backend, hash, key, published[number].ID)
			if !found || !record.Missing.IsZero() || record.Version != version || record.Block != uint64(number+1) {
				t.Fatalf("file %d renamed: file record of file %d listed %t, %+v, expected block %d of version %d", n, number, found, record, number+1, version)
			} else if !testRecordsStored(backend, hash) {
				t.Fatalf("file %d renamed: file %d is deleted", n, number)
			}
		}
	}

	if len(backend.UserWarehouse.MissingBlockchains(time.Now().Add(time.Hour))) != 0 {
		t.Fatalf("a file record is missing after the search")
	}
}
