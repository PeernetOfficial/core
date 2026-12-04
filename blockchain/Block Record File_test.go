/*
File Name:  Block Record File_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package blockchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	mathrand "math/rand"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/protocol"
)

// testFileRecord returns a file record with random hashes and the tags.
func testFileRecord(tags ...BlockRecordFileTag) (file BlockRecordFile) {
	file = BlockRecordFile{Hash: make([]byte, protocol.HashSize), MerkleRootHash: make([]byte, protocol.HashSize), ID: uuid.New(), FragmentSize: 65536, Type: 1, Format: 10, Size: mathrand.Uint64(), Tags: tags}
	rand.Read(file.Hash)
	rand.Read(file.MerkleRootHash)

	return file
}

// testFileRecordsEqual checks the decoded file records against the ones that were encoded. The owner and the date are checked by the caller.
func testFileRecordsEqual(t *testing.T, decoded, expected []BlockRecordFile) {
	t.Helper()

	if len(decoded) != len(expected) {
		t.Fatalf("decoded %d file records, expected %d", len(decoded), len(expected))
	}

	for n := range expected {
		d, e := decoded[n], expected[n]

		if !bytes.Equal(d.Hash, e.Hash) || d.ID != e.ID || !bytes.Equal(d.MerkleRootHash, e.MerkleRootHash) || d.FragmentSize != e.FragmentSize || d.Type != e.Type || d.Format != e.Format || d.Size != e.Size {
			t.Errorf("file record %d: the decoded fields differ from the encoded ones", n)
		}

		if len(d.Tags) != len(e.Tags) {
			t.Fatalf("file record %d: decoded %d tags, expected %d", n, len(d.Tags), len(e.Tags))
		}

		for m := range e.Tags {
			if d.Tags[m].Type != e.Tags[m].Type || !bytes.Equal(d.Tags[m].Data, e.Tags[m].Data) {
				t.Errorf("file record %d tag %d: decoded type %d data %x, expected type %d data %x", n, m, d.Tags[m].Type, d.Tags[m].Data, e.Tags[m].Type, e.Tags[m].Data)
			}
		}
	}
}

// TestFileRecordDate checks that a file record decoded from a block carries the date of its block record and the owner of the block, and the tags that were encoded.
func TestFileRecordDate(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	files := []BlockRecordFile{
		testFileRecord(TagFromText(TagName, "a.txt"), TagFromText(TagFolder, "documents/sub folder"), TagFromDate(TagDateCreated, time.Unix(1630108800, 0))),
		testFileRecord(TagFromText(TagName, "b.txt")),
		testFileRecord(),
	}

	recordsRaw, err := encodeBlockRecordFiles(files)
	if err != nil {
		t.Fatal(err)
	}

	// Each record gets a date of its own, in the past.
	dates := make(map[uuid.UUID]time.Time)
	for n := range recordsRaw {
		recordsRaw[n].Date = time.Unix(1700000000+int64(mathrand.Intn(100000000)), 0)
		if recordsRaw[n].Type == RecordTypeFile {
			var id uuid.UUID
			copy(id[:], recordsRaw[n].Data[32:32+16])
			dates[id] = recordsRaw[n].Date
		}
	}

	raw, err := encodeBlock(&Block{RecordsRaw: recordsRaw}, privateKey)
	if err != nil {
		t.Fatal(err)
	}

	block, err := decodeBlock(raw, publicKey)
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := decodeBlockRecordFiles(block.RecordsRaw, block.OwnerPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	testFileRecordsEqual(t, decoded, files)

	for n := range decoded {
		if !decoded[n].Date.Equal(dates[decoded[n].ID]) || decoded[n].Date.Location() != time.UTC {
			t.Errorf("file record %d: date %s, expected the date of the block record %s in UTC", n, decoded[n].Date, dates[decoded[n].ID].UTC())
		}
		if !decoded[n].OwnerPublicKey.Equal(publicKey) {
			t.Errorf("file record %d: the owner is not the owner of the block", n)
		}
	}
}

// TestFileRecordsTagData checks that every file is encoded as one file record that carries the data of all its tags, including data that repeats in other files of the same block.
func TestFileRecordsTagData(t *testing.T) {
	var files []BlockRecordFile
	for n := 0; n < 2+mathrand.Intn(10); n++ {
		// A tag type with the top bit set is a type like any other.
		files = append(files, testFileRecord(TagFromText(TagName, "the same name.txt"), TagFromText(TagFolder, "documents/the same folder"), BlockRecordFileTag{Type: 0x8001, Data: []byte("the same data")}))
	}

	recordsRaw, err := encodeBlockRecordFiles(files)
	if err != nil {
		t.Fatal(err)
	} else if len(recordsRaw) != len(files) {
		t.Fatalf("%d files encoded as %d records", len(files), len(recordsRaw))
	}

	// Each record is decoded on its own.
	for n := range recordsRaw {
		if recordsRaw[n].Type != RecordTypeFile {
			t.Fatalf("record %d is of type %d", n, recordsRaw[n].Type)
		}

		decoded, err := decodeBlockRecordFiles(recordsRaw[n:n+1], nil)
		if err != nil {
			t.Fatal(err)
		}

		testFileRecordsEqual(t, decoded, files[n:n+1])
	}
}
