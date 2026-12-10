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

// TestReplaceFiles checks that ReplaceFiles replaces a file record where it is: it stays in its block, at its place among the records of the block, with its date,
// and each other record stays as it is. The blockchain gets one new version. A file whose File ID the blockchain does not have is added in a new block.
func TestReplaceFiles(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	chain := testChain(t, privateKey, 1, 10)

	// Block 1 holds file 0, block 2 the files 1 and 2 with a profile record between them, block 3 file 3. Each record has a date of its own, in the past.
	files := []BlockRecordFile{
		testFileRecord(TagFromText(TagName, "a.txt")),
		testFileRecord(TagFromText(TagName, "b.txt"), TagFromText(TagFolder, "documents")),
		testFileRecord(TagFromText(TagName, "c.txt")),
		testFileRecord(TagFromText(TagName, "d.txt")),
	}
	for n := range files {
		files[n].ID = uuid.NewV7()
	}

	filesRaw, err := encodeBlockRecordFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	profileRaw, err := encodeBlockRecordProfile([]BlockRecordProfile{ProfileFieldFromText(ProfileName, "Name")})
	if err != nil {
		t.Fatal(err)
	}

	blocks := [][]BlockRecordRaw{{filesRaw[0]}, {filesRaw[1], profileRaw[0], filesRaw[2]}, {filesRaw[3]}}
	for _, records := range blocks {
		for n := range records {
			records[n].Date = time.Unix(1700000000+int64(mathrand.Intn(100000000)), 0)
		}
		if _, _, status := chain.Append(records); status != StatusOK {
			t.Fatalf("appending a block: status %d", status)
		}
	}

	// records returns the records of the block.
	records := func(number uint64) []BlockRecordRaw {
		t.Helper()

		block, err := decodeBlock(testChainBlock(t, chain, number), chain.publicKey)
		if err != nil {
			t.Fatal(err)
		}

		return block.RecordsRaw
	}

	// expect checks the header of the blockchain, and the records of the blocks 1 to 3 against the ones that were appended: those that changed are given by block and index, with the file record expected.
	type change struct {
		block, index int
		file         BlockRecordFile
	}

	expect := func(name string, height, version uint64, changes ...change) {
		t.Helper()

		if _, chainHeight, chainVersion := chain.Header(); chainHeight != height || chainVersion != version {
			t.Fatalf("%s: height %d and version %d, expected %d and %d", name, chainHeight, chainVersion, height, version)
		}

		for blockN, appended := range blocks {
			stored := records(uint64(blockN + 1))
			if len(stored) != len(appended) {
				t.Fatalf("%s: block %d has %d records, expected %d", name, blockN+1, len(stored), len(appended))
			}

		recordLoop:
			for n := range appended {
				if !stored[n].Date.Equal(appended[n].Date) {
					t.Errorf("%s: record %d of block %d has the date %s, expected %s", name, n, blockN+1, stored[n].Date.UTC(), appended[n].Date.UTC())
				}

				for _, changed := range changes {
					if changed.block == blockN+1 && changed.index == n {
						decoded, err := decodeBlockRecordFiles(stored[n:n+1], chain.publicKey)
						if err != nil {
							t.Fatalf("%s: record %d of block %d: %v", name, n, blockN+1, err)
						}
						testFileRecordsEqual(t, decoded, []BlockRecordFile{changed.file})
						continue recordLoop
					}
				}

				if stored[n].Type != appended[n].Type || !bytes.Equal(stored[n].Data, appended[n].Data) {
					t.Errorf("%s: record %d of block %d is not the record that was appended", name, n, blockN+1)
				}
			}
		}
	}

	expect("as appended", 4, 0)

	// File 1 gets another name, no folder and another hash. It is the first record of block 2.
	renamed := testFileRecord(TagFromText(TagName, "renamed.txt"))
	renamed.ID = files[1].ID

	if height, version, status := chain.ReplaceFiles([]BlockRecordFile{renamed}); status != StatusOK || height != 4 || version != 1 {
		t.Fatalf("replacing a file record: status %d, height %d, version %d", status, height, version)
	}
	expect("file record replaced", 4, 1, change{2, 0, renamed})

	// The File IDs are in the order in which the files were added.
	list, status := chain.ListFiles()
	if status != StatusOK || len(list) != 4 {
		t.Fatalf("file record replaced: %d files listed, status %d", len(list), status)
	}
	for n := range files {
		if list[n].ID != files[n].ID {
			t.Fatalf("file record replaced: file %d listed with the File ID %s, expected %s", n, list[n].ID, files[n].ID)
		}
	}

	// The files 2 and 3 are replaced, in the blocks 2 and 3, together with a file that the blockchain does not have and a file without a File ID: those two are added in block 4.
	renamed2, renamed3 := testFileRecord(TagFromText(TagName, "c2.txt")), testFileRecord(TagFromText(TagName, "d2.txt"))
	renamed2.ID, renamed3.ID = files[2].ID, files[3].ID
	added, addedNil := testFileRecord(TagFromText(TagName, "new.txt")), testFileRecord(TagFromText(TagName, "new2.txt"))
	added.ID, addedNil.ID = uuid.NewV7(), uuid.Nil()

	replace := []BlockRecordFile{added, renamed3, addedNil, renamed2}
	if height, version, status := chain.ReplaceFiles(replace); status != StatusOK || height != 5 || version != 2 {
		t.Fatalf("replacing and adding file records: status %d, height %d, version %d", status, height, version)
	}
	expect("file records replaced and added", 5, 2, change{2, 0, renamed}, change{2, 2, renamed2}, change{3, 0, renamed3})

	if replace[2].ID == uuid.Nil() || replace[2].ID[6]>>4 != 7 || replace[0].ID != added.ID || replace[1].ID != files[3].ID || replace[3].ID != files[2].ID {
		t.Fatalf("file records replaced and added: the File IDs of the files are %s, %s, %s, %s", replace[0].ID, replace[1].ID, replace[2].ID, replace[3].ID)
	}
	addedNil.ID = replace[2].ID

	decoded, err := decodeBlockRecordFiles(records(4), chain.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	testFileRecordsEqual(t, decoded, []BlockRecordFile{added, addedNil})

	// No file: the blockchain stays as it is.
	if height, version, status := chain.ReplaceFiles(nil); status != StatusOK || height != 5 || version != 2 {
		t.Fatalf("replacing no file record: status %d, height %d, version %d", status, height, version)
	}
	expect("no file record replaced", 5, 2, change{2, 0, renamed}, change{2, 2, renamed2}, change{3, 0, renamed3})

	// A file without a File ID replaces no file record, also not one that is stored without a File ID: it is added with a File ID of its own, and the version stays.
	stored := testFileRecord(TagFromText(TagName, "no id.txt"))
	stored.ID = uuid.Nil()
	storedRaw, err := encodeBlockRecordFiles([]BlockRecordFile{stored})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, status := chain.Append(storedRaw); status != StatusOK {
		t.Fatalf("appending a file record without a File ID: status %d", status)
	}

	noID := testFileRecord(TagFromText(TagName, "no id 2.txt"))
	noID.ID = uuid.Nil()
	replace = []BlockRecordFile{noID}

	if height, version, status := chain.ReplaceFiles(replace); status != StatusOK || height != 7 || version != 2 || replace[0].ID == uuid.Nil() {
		t.Fatalf("replacing a file without a File ID: status %d, height %d, version %d, File ID %s", status, height, version, replace[0].ID)
	}
	if block := records(5); len(block) != 1 || !bytes.Equal(block[0].Data, storedRaw[0].Data) {
		t.Fatalf("replacing a file without a File ID: the file record that is stored without a File ID changed")
	}
	expect("file without a File ID", 7, 2, change{2, 0, renamed}, change{2, 2, renamed2}, change{3, 0, renamed3})

	// The blockchain is read from its file again.
	chain = testChainReopen(t, "opened again", chain)
	expect("opened again", 7, 2, change{2, 0, renamed}, change{2, 2, renamed2}, change{3, 0, renamed3})
}
