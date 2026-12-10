/*
File Name:  Warehouse_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/warehouse"
)

// TestDeleteFileUnused checks that a file is deleted from the warehouse once no file record names it: the ledger lists no file record that it was downloaded for,
// and the own blockchain has no file record with its hash. A file that was downloaded for another blockchain and is published in the own one stays when its own file record is deleted.
func TestDeleteFileUnused(t *testing.T) {
	backend, _ := testFindBackend(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	// File 1 was downloaded for another blockchain. File 2 has a file record in the own blockchain, file 3 has two. File 4 was downloaded and has a file record in the own blockchain. No file record names file 5.
	hash1 := testSwarmDownloaded(t, backend, other)
	hash2, hash3 := testSwarmDownloaded(t, backend), testSwarmDownloaded(t, backend)
	hash4 := testSwarmDownloaded(t, backend, other)
	hash5 := testSwarmDownloaded(t, backend)
	wh := backend.UserWarehouse

	// publish adds a file record with the hash to the own blockchain and returns its File ID.
	publish := func(hash []byte) (id uuid.UUID) {
		id = uuid.NewV7()
		file := testFileRecord(id, "Folder", id.String())
		file.Hash, file.Size = hash, 1000
		testFileBlock(t, backend.UserBlockchain, file)

		return id
	}

	testFileBlock(t, backend.UserBlockchain)
	id2, id3a, id3b, id4 := publish(hash2), publish(hash3), publish(hash3), publish(hash4)

	// expect calls DeleteFileUnused for the file and fails the test unless it returns the values. The warehouse stores the file after it if it is not deleted and the status is StatusOK.
	expect := func(name string, hash []byte, expectDeleted bool, expectStatus int) {
		t.Helper()

		deleted, status, err := backend.DeleteFileUnused(hash)
		if deleted != expectDeleted || status != expectStatus {
			t.Fatalf("%s: deleted %t, status %d: %v", name, deleted, status, err)
		}
		if _, _, statusFile, _ := wh.FileExists(hash); (statusFile == warehouse.StatusOK) != (!expectDeleted && expectStatus == warehouse.StatusOK) {
			t.Fatalf("%s: the warehouse stores the file: status %d", name, statusFile)
		}
	}

	// unpublish deletes the file record from the own blockchain.
	unpublish := func(id uuid.UUID) {
		t.Helper()

		if _, _, deleted, status := backend.UserBlockchain.DeleteFiles([]uuid.UUID{id}); status != blockchain.StatusOK || len(deleted) != 1 {
			t.Fatalf("deleting a file record: status %d, %d deleted", status, len(deleted))
		}
	}

	expect("downloaded", hash1, false, warehouse.StatusOK)
	expect("published", hash2, false, warehouse.StatusOK)
	expect("published twice", hash3, false, warehouse.StatusOK)
	expect("downloaded and published", hash4, false, warehouse.StatusOK)

	// The file records of the own blockchain are deleted, one after the other.
	unpublish(id3a)
	expect("published twice, one file record deleted", hash3, false, warehouse.StatusOK)
	unpublish(id3b)
	expect("published twice, both file records deleted", hash3, true, warehouse.StatusOK)

	unpublish(id2)
	expect("published, file record deleted", hash2, true, warehouse.StatusOK)
	expect("published, second call", hash2, false, warehouse.StatusFileNotFound)

	// The file that was downloaded as well stays, with its file record in the ledger.
	unpublish(id4)
	expect("downloaded and published, file record deleted", hash4, false, warehouse.StatusOK)

	if records, whole, listed := wh.FileRecords(hash4); !listed || !whole || len(records) != 1 || !wh.HasBlockchain(other) {
		t.Fatalf("downloaded and published, file record deleted: listed %t, whole %t, %d file records", listed, whole, len(records))
	}

	expect("no file record", hash5, true, warehouse.StatusOK)

	if deleted, status, _ := backend.DeleteFileUnused(hash1[:31]); deleted || status != warehouse.StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: deleted %t, status %d", deleted, status)
	}

	// The downloaded file is deleted by its hash: the ledger no longer lists it.
	if status, err := wh.DeleteFile(hash1); status != warehouse.StatusOK {
		t.Fatalf("deleting file 1: status %d: %v", status, err)
	}
	expect("downloaded, deleted", hash1, false, warehouse.StatusFileNotFound)

	// The own blockchain is not read: the file stays.
	hash6 := testSwarmDownloaded(t, backend)
	if err := backend.UserBlockchain.Close(); err != nil {
		t.Fatal(err)
	}
	if deleted, status, err := backend.DeleteFileUnused(hash6); deleted || status != warehouse.StatusErrorDeleteFile || err == nil {
		t.Fatalf("own blockchain that is not read: deleted %t, status %d: %v", deleted, status, err)
	}
	if _, _, status, _ := wh.FileExists(hash6); status != warehouse.StatusOK {
		t.Fatalf("own blockchain that is not read: the file is deleted")
	}

	// A backend without a warehouse.
	backend, _ = testFindBackend(t)
	if deleted, _, err := backend.DeleteFileUnused(hash6); deleted || err == nil {
		t.Fatalf("no warehouse: deleted %t: %v", deleted, err)
	}
}
