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
	"encoding/binary"
	mathrand "math/rand"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/protocol"
)

// testFileRecord returns a file record with a random hash and the tags.
func testFileRecord(tags ...BlockRecordFileTag) (file BlockRecordFile) {
	file = BlockRecordFile{Hash: make([]byte, protocol.HashSize), ID: uuid.New(), Type: 1, Format: 10, Size: mathrand.Uint64(), Tags: tags}
	rand.Read(file.Hash)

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

		if !bytes.Equal(d.Hash, e.Hash) || d.ID != e.ID || d.Type != e.Type || d.Format != e.Format || d.Size != e.Size {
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

// testTagRaw returns a tag as it is encoded in a file record: tag type, size of data, data.
func testTagRaw(tagType uint16, data []byte) (raw []byte) {
	raw = binary.LittleEndian.AppendUint16(raw, tagType)
	raw = binary.LittleEndian.AppendUint16(raw, uint16(len(data)))
	return append(raw, data...)
}

// testFileRecordRaw returns the file record as it is encoded, with the count of tags and the encoded tags given.
func testFileRecordRaw(file BlockRecordFile, countTags uint16, tagsRaw ...[]byte) (raw []byte) {
	raw = append(raw, file.Hash...)
	raw = append(raw, file.ID[:]...)
	raw = append(raw, file.Type)
	raw = binary.LittleEndian.AppendUint16(raw, file.Format)
	raw = binary.LittleEndian.AppendUint64(raw, file.Size)
	raw = binary.LittleEndian.AppendUint16(raw, countTags)

	for _, tagRaw := range tagsRaw {
		raw = append(raw, tagRaw...)
	}

	return raw
}

// TestFileRecordLayout checks the bytes of an encoded file record with all defined tag types and tags of a type that is not defined, and that it decodes to the same file.
func TestFileRecordLayout(t *testing.T) {
	dateCreated := time.Unix(int64(mathrand.Uint32()), 0)
	unknown := make([]byte, mathrand.Intn(300))
	rand.Read(unknown)

	file := testFileRecord(TagFromText(TagName, "Filename 1.txt"), TagFromText(TagFolder, "documents/sub folder"), TagFromText(TagDescription, "A description. #hashtag"), TagFromDate(TagDateCreated, dateCreated), BlockRecordFileTag{Type: 1000, Data: unknown}, BlockRecordFileTag{Type: 1001})

	expected := testFileRecordRaw(file, 6,
		testTagRaw(0, []byte("Filename 1.txt")),
		testTagRaw(1, []byte("documents/sub folder")),
		testTagRaw(2, []byte("A description. #hashtag")),
		testTagRaw(3, binary.LittleEndian.AppendUint64(nil, uint64(dateCreated.Unix()))),
		testTagRaw(1000, unknown),
		testTagRaw(1001, nil))

	if len(expected) != 61+6*4+14+20+23+8+len(unknown) {
		t.Fatalf("the expected record is %d bytes", len(expected))
	}

	recordsRaw, err := encodeBlockRecordFiles([]BlockRecordFile{file})
	if err != nil {
		t.Fatal(err)
	} else if len(recordsRaw) != 1 || recordsRaw[0].Type != RecordTypeFile {
		t.Fatalf("encoded as %d records", len(recordsRaw))
	} else if !bytes.Equal(recordsRaw[0].Data, expected) {
		t.Fatalf("encoded file record %x, expected %x", recordsRaw[0].Data, expected)
	}

	if size := file.SizeInBlock(); size != uint64(blockRecordHeaderSize+len(expected)) {
		t.Errorf("size in block %d, expected %d", size, blockRecordHeaderSize+len(expected))
	}

	decoded, err := decodeBlockRecordFiles(recordsRaw, nil)
	if err != nil {
		t.Fatal(err)
	}

	testFileRecordsEqual(t, decoded, []BlockRecordFile{file})

	if date, err := decoded[0].GetTag(TagDateCreated).Date(); err != nil || !date.Equal(dateCreated) {
		t.Errorf("date created %s (%v), expected %s", date, err, dateCreated)
	}
}

// TestFileRecordTagTwice checks that of a tag type that occurs more than once in a received file record the first tag counts, and that the tags after it are decoded.
func TestFileRecordTagTwice(t *testing.T) {
	file := testFileRecord()

	raw := testFileRecordRaw(file, 6,
		testTagRaw(TagName, []byte("first name.txt")),
		testTagRaw(TagFolder, []byte("first/folder")),
		testTagRaw(TagName, []byte("second name.txt")),
		testTagRaw(1000, []byte{1, 2, 3}),
		testTagRaw(TagFolder, nil),
		testTagRaw(TagDescription, []byte("description")))

	decoded, err := decodeBlockRecordFiles([]BlockRecordRaw{{Type: RecordTypeFile, Data: raw}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	file.Tags = []BlockRecordFileTag{TagFromText(TagName, "first name.txt"), TagFromText(TagFolder, "first/folder"), {Type: 1000, Data: []byte{1, 2, 3}}, TagFromText(TagDescription, "description")}
	testFileRecordsEqual(t, decoded, []BlockRecordFile{file})
}

// TestFileRecordTruncated checks that a file record that ends before the end of its last tag is rejected.
func TestFileRecordTruncated(t *testing.T) {
	file := testFileRecord()
	raw := testFileRecordRaw(file, 3, testTagRaw(TagName, []byte("name.txt")), testTagRaw(1000, nil), testTagRaw(TagDescription, []byte("description")))

	if _, err := decodeBlockRecordFiles([]BlockRecordRaw{{Type: RecordTypeFile, Data: raw}}, nil); err != nil {
		t.Fatalf("the complete record: %v", err)
	}

	// The capacity of the record is its size, so that reading beyond its end fails.
	for size := 0; size < len(raw); size++ {
		if _, err := decodeBlockRecordFiles([]BlockRecordRaw{{Type: RecordTypeFile, Data: raw[:size:size]}}, nil); err == nil {
			t.Errorf("a record of %d of %d bytes was decoded", size, len(raw))
		}
	}
}

// TestFileRecordTagsEncode checks the tags that are refused when a file record is encoded: tag data above the size the size field holds, and a tag type that occurs more than once.
func TestFileRecordTagsEncode(t *testing.T) {
	data := make([]byte, 65536)
	rand.Read(data)

	// 65535 bytes is the largest tag data.
	file := testFileRecord(TagFromText(TagName, "name.txt"), BlockRecordFileTag{Type: 1000, Data: data[:65535]})

	recordsRaw, err := encodeBlockRecordFiles([]BlockRecordFile{file})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeBlockRecordFiles(recordsRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	testFileRecordsEqual(t, decoded, []BlockRecordFile{file})

	refused := map[string][]BlockRecordFileTag{
		"tag data of 65536 bytes":        {TagFromText(TagName, "name.txt"), {Type: 1000, Data: data}},
		"name twice":                     {TagFromText(TagName, "name.txt"), TagFromText(TagFolder, "folder"), TagFromText(TagName, "name.txt")},
		"type that is not defined twice": {{Type: 1000, Data: []byte{1}}, {Type: 1000, Data: []byte{2}}},
	}

	for name, tags := range refused {
		if _, err := encodeBlockRecordFiles([]BlockRecordFile{testFileRecord(TagFromText(TagName, "valid.txt")), testFileRecord(tags...)}); err == nil {
			t.Errorf("%s: the file record was encoded", name)
		}

		// Such a file is not added to a blockchain.
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		chain := testChain(t, privateKey, 1, 10)

		if _, _, status := chain.AddFiles([]BlockRecordFile{testFileRecord(tags...)}); status != StatusCorruptBlockRecord {
			t.Errorf("%s: adding the file returned status %d", name, status)
		} else if _, status, _ := chain.GetBlockRaw(1); status != StatusBlockNotFound {
			t.Errorf("%s: a block was added to the blockchain", name)
		}
	}
}

// TestFileRecordRebuild checks that the files that remain when a file is deleted keep their tags, including a tag of a type that is not defined.
func TestFileRecordRebuild(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	chain := testChain(t, privateKey, 1, 10)

	files := []BlockRecordFile{
		testFileRecord(TagFromText(TagName, "a.txt"), TagFromText(TagFolder, "documents/sub folder")),
		testFileRecord(TagFromText(TagName, "b.txt"), TagFromText(TagFolder, "documents/sub folder"), TagFromText(TagDescription, "description"), TagFromDate(TagDateCreated, time.Unix(1630108800, 0)), BlockRecordFileTag{Type: 1000, Data: []byte{1, 2, 3}}),
		testFileRecord(TagFromText(TagName, "c.txt"), TagFromText(TagFolder, "documents/sub folder")),
	}

	if _, _, status := chain.AddFiles(files); status != StatusOK {
		t.Fatalf("adding files: status %d", status)
	}

	if _, _, deleted, status := chain.DeleteFiles([]uuid.UUID{files[0].ID}); status != StatusOK || len(deleted) != 1 {
		t.Fatalf("deleting a file: status %d, %d files deleted", status, len(deleted))
	}

	listed, status := chain.ListFiles()
	if status != StatusOK {
		t.Fatalf("listing files: status %d", status)
	}

	testFileRecordsEqual(t, listed, files[1:])
}

// TestFileRecordID checks that a file added without a File ID gets a UUID version 7 that holds the time of the call, that the caller finds it in the files it passed, and that a File ID the caller sets is kept.
func TestFileRecordID(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	chain := testChain(t, privateKey, 1, 10)

	files := []BlockRecordFile{testFileRecord(), testFileRecord(), testFileRecord()}
	files[0].ID = uuid.Nil()
	files[2].ID = uuid.Nil()
	given := files[1].ID

	before := time.Now().UnixMilli()

	if _, _, status := chain.AddFiles(files); status != StatusOK {
		t.Fatalf("adding files: status %d", status)
	}

	after := time.Now().UnixMilli()

	for _, n := range []int{0, 2} {
		id := files[n].ID

		if version := id[6] >> 4; version != 7 {
			t.Errorf("file %d: the File ID %s is a UUID version %d, expected 7", n, id, version)
		}

		if created := int64(binary.BigEndian.Uint64(id[:8]) >> 16); created < before || created > after {
			t.Errorf("file %d: the File ID %s holds the time %d, expected %d to %d", n, id, created, before, after)
		}
	}

	if files[0].ID.Compare(files[2].ID) >= 0 {
		t.Errorf("the File ID %s of the first file does not sort before the File ID %s of the third", files[0].ID, files[2].ID)
	}

	if files[1].ID != given {
		t.Errorf("the File ID %s set by the caller was changed to %s", given, files[1].ID)
	}

	listed, status := chain.ListFiles()
	if status != StatusOK {
		t.Fatalf("listing files: status %d", status)
	}

	testFileRecordsEqual(t, listed, files)
}

// TestRebuildRecords checks that the records that remain when a blockchain is rebuilt are the records as they were, with their dates and in their order.
func TestRebuildRecords(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	chain := testChain(t, privateKey, 1, 10)

	files := []BlockRecordFile{
		testFileRecord(TagFromText(TagName, "a.txt"), TagFromText(TagFolder, "documents/sub folder")),
		testFileRecord(TagFromText(TagName, "b.txt"), TagFromText(TagFolder, "documents/sub folder")),
		testFileRecord(TagFromText(TagName, "c.txt"), TagFromText(TagFolder, "documents/sub folder"), BlockRecordFileTag{Type: 1000, Data: []byte{1, 2, 3}}),
	}
	filesRaw, err := encodeBlockRecordFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	profileRaw, err := encodeBlockRecordProfile([]BlockRecordProfile{ProfileFieldFromText(ProfileName, "Name"), ProfileFieldFromText(ProfileEmail, "Email"), {Type: 1000, Data: []byte{4, 5, 6}}})
	if err != nil {
		t.Fatal(err)
	}

	// One block with file records and other records in turn. Each record has a date of its own, in the past.
	records := []BlockRecordRaw{filesRaw[0], profileRaw[0], filesRaw[1], profileRaw[1], filesRaw[2], profileRaw[2]}
	for n := range records {
		records[n].Date = time.Unix(1700000000+int64(mathrand.Intn(100000000)), 0)
	}

	if _, _, status := chain.Append(records); status != StatusOK {
		t.Fatalf("appending the block: status %d", status)
	}

	// expect checks the records of block 1 against the records given by their index in the block that was appended.
	expect := func(name string, version uint64, indexes ...int) {
		t.Helper()

		if _, _, chainVersion := chain.Header(); chainVersion != version {
			t.Fatalf("%s: blockchain version %d, expected %d", name, chainVersion, version)
		}

		block, err := decodeBlock(testChainBlock(t, chain, 1), chain.publicKey)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		} else if len(block.RecordsRaw) != len(indexes) {
			t.Fatalf("%s: the block has %d records, expected %d", name, len(block.RecordsRaw), len(indexes))
		}

		for n, index := range indexes {
			if record := block.RecordsRaw[n]; record.Type != records[index].Type || !bytes.Equal(record.Data, records[index].Data) {
				t.Errorf("%s: record %d of the block is not record %d of the block that was appended", name, n, index)
			} else if !record.Date.Equal(records[index].Date) {
				t.Errorf("%s: record %d of the block has the date %s, expected %s", name, n, record.Date.UTC(), records[index].Date.UTC())
			}
		}
	}

	expect("as appended", 0, 0, 1, 2, 3, 4, 5)

	if _, _, deleted, status := chain.DeleteFiles([]uuid.UUID{files[1].ID}); status != StatusOK || len(deleted) != 1 {
		t.Fatalf("deleting a file: status %d, %d files deleted", status, len(deleted))
	}
	expect("a file deleted", 1, 0, 1, 3, 4, 5)

	if _, _, status := chain.ProfileDelete([]uint16{ProfileName}); status != StatusOK {
		t.Fatalf("deleting a profile field: status %d", status)
	}
	expect("a profile field deleted", 2, 0, 3, 4, 5)

	// A file record that is replaced is encoded again from the file and keeps its date and its place.
	_, _, status := chain.IterateDeleteRecord(func(file *BlockRecordFile) (deleteAction int) {
		if file.ID == files[2].ID {
			file.Tags = []BlockRecordFileTag{TagFromText(TagName, "renamed.txt")}
			return 2
		}
		return 0
	}, nil)
	if status != StatusOK {
		t.Fatalf("replacing a file record: status %d", status)
	}

	files[2].Tags = []BlockRecordFileTag{TagFromText(TagName, "renamed.txt")}
	if filesRaw, err = encodeBlockRecordFiles(files[2:]); err != nil {
		t.Fatal(err)
	}
	records[4].Data = filesRaw[0].Data
	expect("a file record replaced", 3, 0, 3, 4, 5)
}
