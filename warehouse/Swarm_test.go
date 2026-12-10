/*
File Name:  Swarm_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package warehouse

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"
)

// testSwarmKey returns the Peer ID of a blockchain, which is random.
func testSwarmKey() (key []byte) {
	key = make([]byte, 32)
	rand.Read(key)

	return key
}

// testSwarmFile returns the content of the file with the blockchains of the files. found is false if the warehouse has no such file.
func testSwarmFile(t *testing.T, directory string) (content string, found bool) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(directory, "swarm.json"))
	if err != nil && os.IsNotExist(err) {
		return "", false
	} else if err != nil {
		t.Fatal(err)
	}

	return string(data), true
}

// testSwarmCreate stores a file of random data of the size whole and returns its hash.
func testSwarmCreate(t *testing.T, wh *Warehouse, size int) (hash []byte) {
	t.Helper()

	data, hash := testData(size)
	if _, status, err := wh.CreateFile(bytes.NewReader(data)); status != StatusOK {
		t.Fatalf("creating a file: status %d: %v", status, err)
	}

	return hash
}

// testSwarmFragment stores the hash tree and the first fragment of a file of three fragments of random data. It returns the data and the hash of the file.
func testSwarmFragment(t *testing.T, wh *Warehouse) (data, hash []byte) {
	t.Helper()

	data, hash = testData(3 * testFragmentSize)
	testWriteTree(t, wh, hash, data)
	if _, status, err := wh.WriteFragment(hash, 3*testFragmentSize, 0, data[:testFragmentSize]); status != StatusOK {
		t.Fatalf("writing a fragment: status %d: %v", status, err)
	}

	return data, hash
}

// testSwarmRecord returns the file record that the tests store for a blockchain: its File ID, its version and its block number are taken from the Peer ID.
func testSwarmRecord(key []byte) (record FileRecord) {
	record.Blockchain = key
	copy(record.FileID[:], key)

	if len(key) >= 2 {
		record.Version, record.Block = uint64(key[0]), 1000+uint64(key[1])
	}

	return record
}

// testSwarmRec returns a file record.
func testSwarmRec(key []byte, fileID uuid.UUID, version, block uint64) FileRecord {
	return FileRecord{Blockchain: key, FileID: fileID, Version: version, Block: block}
}

// testSwarmAdd stores that the file was downloaded for the file record of the blockchain, see testSwarmRecord. It fails the test unless the file record is added.
func testSwarmAdd(t *testing.T, wh *Warehouse, hash, key []byte) {
	t.Helper()

	if added, status, err := wh.AddRecord(hash, testSwarmRecord(key)); !added || status != StatusOK {
		t.Fatalf("adding a file record: added %t, status %d: %v", added, status, err)
	}
}

// testSwarmLink is a file with the blockchains that it was downloaded for, in the order in which they were added: it has the file record of each one that testSwarmRecord returns.
type testSwarmLink struct {
	hash []byte
	keys [][]byte
}

// testSwarmJSON returns the file as the file with the ledger lists it.
func testSwarmJSON(hash []byte, whole bool, records []FileRecord) (file swarmJSONFile) {
	file = swarmJSONFile{Hash: hex.EncodeToString(hash), Whole: whole}
	for _, record := range records {
		file.Records = append(file.Records, swarmJSONRecord{Blockchain: hex.EncodeToString(record.Blockchain), File: record.FileID.String(), Version: record.Version, Block: record.Block, Missing: swarmTime(record.Missing)})
	}

	return file
}

// testSwarmRecordsEqual returns whether two lists of file records are the same, in the same order.
func testSwarmRecordsEqual(a, b []FileRecord) bool {
	return slices.EqualFunc(a, b, func(a, b FileRecord) bool {
		return bytes.Equal(a.Blockchain, b.Blockchain) && a.FileID == b.FileID && a.Version == b.Version && a.Block == b.Block && a.Missing.Equal(b.Missing) &&
			a.Missing.Location() == time.UTC && a.Missing.Nanosecond() == 0
	})
}

// testSwarmExpect checks the ledger of the warehouse against the files, which are all files that it lists, and that the file with the ledger on disk lists the same:
// the files in the order of their hash, each with its file records in the order in which they were added, in lower case hex. Each file is listed as stored whole if the directory of the warehouse holds it whole.
// No other file is left of writing it.
func testSwarmExpect(t *testing.T, name string, wh *Warehouse, links ...testSwarmLink) {
	t.Helper()

	var files []testSwarmEntry
	for _, link := range links {
		entry := testSwarmEntry{hash: link.hash}
		for _, key := range link.keys {
			entry.records = append(entry.records, testSwarmRecord(key))
		}

		pathDirectory, fileName := buildPath(wh.Directory, hex.EncodeToString(link.hash))
		_, err := os.Stat(filepath.Join(pathDirectory, fileName))
		entry.whole = err == nil

		files = append(files, entry)
	}

	testSwarmExpectFiles(t, name, wh, files...)
}

// testSwarmEntry is a file as the ledger is expected to list it.
type testSwarmEntry struct {
	hash    []byte
	whole   bool
	records []FileRecord
}

// testSwarmExpectFiles checks the ledger of the warehouse against the files, which are all files that it lists, in memory and in the file on disk.
func testSwarmExpectFiles(t *testing.T, name string, wh *Warehouse, files ...testSwarmEntry) {
	t.Helper()

	counts := make(map[string]map[string]struct{}) // The files of each blockchain.
	var expected swarmJSON

	for _, file := range files {
		records, whole, listed := wh.FileRecords(file.hash)
		if !listed || whole != file.whole || !testSwarmRecordsEqual(records, file.records) {
			t.Fatalf("%s: file %x listed %t, whole %t, with the file records %v, expected whole %t with %v", name, file.hash, listed, whole, records, file.whole, file.records)
		}

		var keys [][]byte
		for _, record := range file.records {
			if counts[string(record.Blockchain)] == nil {
				counts[string(record.Blockchain)] = make(map[string]struct{})
			}
			counts[string(record.Blockchain)][string(file.hash)] = struct{}{}

			if !slices.ContainsFunc(keys, func(key []byte) bool { return bytes.Equal(key, record.Blockchain) }) {
				keys = append(keys, record.Blockchain)
			}
		}
		if blockchains := wh.FileBlockchains(file.hash); !slices.EqualFunc(blockchains, keys, bytes.Equal) {
			t.Fatalf("%s: file %x with the blockchains %x, expected %x", name, file.hash, blockchains, keys)
		}

		expected.Files = append(expected.Files, testSwarmJSON(file.hash, file.whole, file.records))
	}

	// The count of file records of each blockchain.
	records := make(map[string]uint64)
	for _, file := range files {
		for _, record := range file.records {
			records[string(record.Blockchain)]++
		}
	}
	for key, expectedCount := range records {
		if count := wh.CountRecords([]byte(key)); count != expectedCount {
			t.Fatalf("%s: %d file records counted for blockchain %x, expected %d", name, count, key, expectedCount)
		}
	}

	wh.swarmMutex.Lock()
	if len(wh.swarmRecords) != len(records) {
		t.Errorf("%s: file records counted for %d blockchains, expected %d", name, len(wh.swarmRecords), len(records))
	}
	wh.swarmMutex.Unlock()

	blockchains := wh.Blockchains()
	if len(blockchains) != len(counts) {
		t.Fatalf("%s: %d blockchains, expected %d", name, len(blockchains), len(counts))
	}
	for _, key := range blockchains {
		if len(counts[string(key)]) == 0 || !wh.HasBlockchain(key) {
			t.Fatalf("%s: blockchain %x that no file was downloaded for, or it is not found", name, key)
		}
	}

	wh.swarmMutex.Lock()
	countFiles := len(wh.swarmFiles)
	for key, hashes := range wh.swarmBlockchains {
		if len(hashes) != len(counts[string(key[:])]) {
			t.Errorf("%s: %d files listed for blockchain %x, expected %d", name, len(hashes), key, len(counts[string(key[:])]))
		}
		for hash := range hashes {
			if _, ok := counts[string(key[:])][string(hash[:])]; !ok {
				t.Errorf("%s: file %x listed for blockchain %x", name, hash, key)
			}
		}
	}
	wh.swarmMutex.Unlock()

	if countFiles != len(files) {
		t.Fatalf("%s: the ledger lists %d files, expected %d", name, countFiles, len(files))
	}

	// The file on disk.
	slices.SortFunc(expected.Files, func(a, b swarmJSONFile) int {
		return strings.Compare(a.Hash, b.Hash)
	})

	content, found := testSwarmFile(t, wh.Directory)
	if !found {
		t.Fatalf("%s: no file with the ledger", name)
	}

	var stored swarmJSON
	if err := json.Unmarshal([]byte(content), &stored); err != nil {
		t.Fatalf("%s: the file with the ledger is not decoded: %v", name, err)
	}
	if stored.Files == nil || !slices.EqualFunc(stored.Files, expected.Files, func(a, b swarmJSONFile) bool {
		return a.Hash == b.Hash && a.Whole == b.Whole && slices.Equal(a.Records, b.Records)
	}) {
		t.Fatalf("%s: the file with the ledger lists %v, expected %v", name, stored.Files, expected.Files)
	}

	if _, err := os.Stat(filepath.Join(wh.Directory, "swarm.json.new")); !os.IsNotExist(err) {
		t.Fatalf("%s: the new file is left next to the file with the ledger: %v", name, err)
	}
}

// TestAddBlockchain checks the blockchains that a file was downloaded for. A blockchain is stored for a file that the warehouse stores whole or a fragment of, each blockchain once for a file,
// and a file may have several. They are written to the file "swarm.json" in the directory of the warehouse, and a warehouse that is opened again has them.
func TestAddBlockchain(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()

	if _, found := testSwarmFile(t, wh.Directory); found || len(wh.Blockchains()) != 0 {
		t.Fatalf("new warehouse: a file with the blockchains of the files, or a blockchain")
	}

	// A file that the warehouse stores nothing of, and one of which it stores the hash tree alone.
	_, hashNone := testData(1000)
	dataTree, hashTree := testData(3 * testFragmentSize)
	testWriteTree(t, wh, hashTree, dataTree)

	for name, hash := range map[string][]byte{"file that is not stored": hashNone, "file with the hash tree alone": hashTree} {
		if added, status, _ := wh.AddRecord(hash, testSwarmRecord(keyA)); added || status != StatusFileNotFound {
			t.Fatalf("%s: added %t, status %d", name, added, status)
		}
	}

	hash1 := testSwarmCreate(t, wh, 1000)

	if added, status, _ := wh.AddRecord(hash1[:31], testSwarmRecord(keyA)); added || status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: added %t, status %d", added, status)
	}
	for _, key := range [][]byte{keyA[:31], append(slices.Clone(keyA), 0), nil} {
		if added, status, _ := wh.AddRecord(hash1, testSwarmRecord(key)); added || status != StatusInvalidBlockchain {
			t.Fatalf("Peer ID of %d bytes: added %t, status %d", len(key), added, status)
		}
	}

	if _, found := testSwarmFile(t, wh.Directory); found || len(wh.Blockchains()) != 0 || wh.HasBlockchain(keyA) || wh.FileBlockchains(hash1) != nil {
		t.Fatalf("a blockchain is stored, or the file with them is written, after calls that add none")
	}

	// The first blockchain of a file. The file on disk is the text below.
	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmExpect(t, "first blockchain", wh, testSwarmLink{hash1, [][]byte{keyA}})

	recordA := testSwarmRecord(keyA)
	text := "{\n  \"files\": [\n    {\n      \"hash\": \"" + hex.EncodeToString(hash1) + "\",\n      \"whole\": true,\n      \"records\": [\n        {\n          \"blockchain\": \"" + hex.EncodeToString(keyA) +
		"\",\n          \"file\": \"" + recordA.FileID.String() + "\",\n          \"version\": " + fmt.Sprint(recordA.Version) + ",\n          \"block\": " + fmt.Sprint(recordA.Block) + "\n        }\n      ]\n    }\n  ]\n}\n"
	if content, _ := testSwarmFile(t, wh.Directory); content != text {
		t.Fatalf("first blockchain: the file with the blockchains of the files is\n%s\nexpected\n%s", content, text)
	}

	// The same blockchain again is not added. A second one follows the first.
	if added, status, err := wh.AddRecord(hash1, testSwarmRecord(keyA)); added || status != StatusOK {
		t.Fatalf("same blockchain again: added %t, status %d: %v", added, status, err)
	}
	testSwarmExpect(t, "same blockchain again", wh, testSwarmLink{hash1, [][]byte{keyA}})

	testSwarmAdd(t, wh, hash1, keyB)
	testSwarmExpect(t, "second blockchain", wh, testSwarmLink{hash1, [][]byte{keyA, keyB}})

	// A file of which a fragment is stored, a file without data, and further files: the files are listed in the order of their hash.
	_, hash2 := testSwarmFragment(t, wh)
	hash3 := testSwarmCreate(t, wh, 0)
	links := []testSwarmLink{{hash1, [][]byte{keyA, keyB}}, {hash2, [][]byte{keyB}}, {hash3, [][]byte{keyA}}}

	testSwarmAdd(t, wh, hash2, keyB)
	testSwarmAdd(t, wh, hash3, keyA)

	for n := 0; n < 5; n++ {
		hash, key := testSwarmCreate(t, wh, 100+n), testSwarmKey()
		testSwarmAdd(t, wh, hash, key)
		links = append(links, testSwarmLink{hash, [][]byte{key}})
	}
	testSwarmExpect(t, "eight files", wh, links...)

	if wh.HasBlockchain(testSwarmKey()) || wh.HasBlockchain(keyA[:31]) || wh.FileBlockchains(hashNone) != nil || wh.FileBlockchains(hash1[:31]) != nil {
		t.Fatalf("a blockchain or a file is found that none was stored for")
	}

	// The warehouse is opened again: it has the blockchains, and the file on disk is the same.
	before, _ := testSwarmFile(t, wh.Directory)

	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "opened again", wh, links...)

	if content, _ := testSwarmFile(t, wh.Directory); content != before {
		t.Fatalf("opened again: the file with the blockchains of the files changed")
	}
}

// TestSwarmDeleted checks that the blockchains of a file are removed when the file is deleted: with DeleteFile, with DeleteFragments if the file is not stored whole, and with DeleteWarehouse.
// A blockchain is one of the warehouse until the last file that was downloaded for it is deleted.
func TestSwarmDeleted(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB, keyC, keyD := testSwarmKey(), testSwarmKey(), testSwarmKey(), testSwarmKey()

	// File 1 is stored whole, file 2 in a fragment, file 3 whole, and file 4 whole with a fragment next to it.
	hash1 := testSwarmCreate(t, wh, 1000)
	_, hash2 := testSwarmFragment(t, wh)
	hash3 := testSwarmCreate(t, wh, 2000)
	data4, hash4 := testSwarmFragment(t, wh)

	link1, link2, link3, link4 := testSwarmLink{hash1, [][]byte{keyA, keyB}}, testSwarmLink{hash2, [][]byte{keyA}}, testSwarmLink{hash3, [][]byte{keyC}}, testSwarmLink{hash4, [][]byte{keyD}}
	for _, link := range []testSwarmLink{link1, link2, link3, link4} {
		for _, key := range link.keys {
			testSwarmAdd(t, wh, link.hash, key)
		}
	}

	if _, status, err := wh.CreateFile(bytes.NewReader(data4)); status != StatusOK {
		t.Fatalf("creating file 4: status %d: %v", status, err)
	}
	testSwarmExpect(t, "four files", wh, link1, link2, link3, link4)

	// A file that is not stored, and the fragments of a file that has none: nothing is removed.
	if status, _ := wh.DeleteFile(testSwarmKey()); status != StatusFileNotFound {
		t.Fatalf("deleting a file that is not stored: status %d", status)
	}
	if status, _ := wh.DeleteFragments(hash1); status != StatusFileNotFound {
		t.Fatalf("deleting the fragments of a file stored whole: status %d", status)
	}
	testSwarmExpect(t, "nothing deleted", wh, link1, link2, link3, link4)

	// The fragments of file 4 are deleted: the file is stored whole and keeps its blockchain.
	if status, err := wh.DeleteFragments(hash4); status != StatusOK {
		t.Fatalf("deleting the fragments of file 4: status %d: %v", status, err)
	}
	testSwarmExpect(t, "fragments of a file stored whole deleted", wh, link1, link2, link3, link4)

	// The fragments of file 2 are deleted: nothing is stored of it. Blockchain A stays for file 1.
	if status, err := wh.DeleteFragments(hash2); status != StatusOK {
		t.Fatalf("deleting the fragments of file 2: status %d: %v", status, err)
	}
	testSwarmExpect(t, "fragments deleted", wh, link1, link3, link4)
	if !wh.HasBlockchain(keyA) {
		t.Fatalf("fragments deleted: blockchain A is removed while file 1 is stored")
	}

	// Files 1 and 4 are deleted.
	for _, hash := range [][]byte{hash1, hash4} {
		if status, err := wh.DeleteFile(hash); status != StatusOK {
			t.Fatalf("deleting a file: status %d: %v", status, err)
		}
	}
	testSwarmExpect(t, "files deleted", wh, link3)
	if wh.HasBlockchain(keyA) || wh.HasBlockchain(keyB) || wh.HasBlockchain(keyD) || !wh.HasBlockchain(keyC) {
		t.Fatalf("files deleted: a blockchain of a deleted file is left, or blockchain C is removed")
	}

	// The warehouse is opened again, a file is added, and the warehouse is deleted.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "opened again", wh, link3)

	_, hash5 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash5, keyA)
	testSwarmExpect(t, "file added", wh, link3, testSwarmLink{hash5, [][]byte{keyA}})

	if err := wh.DeleteWarehouse(); err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "warehouse deleted", wh)

	if content, _ := testSwarmFile(t, wh.Directory); content != "{\n  \"files\": []\n}\n" {
		t.Fatalf("warehouse deleted: the file with the blockchains of the files is\n%s", content)
	}

	// A warehouse without a blockchain is deleted: the file is not written.
	wh = testWarehouse(t)
	testSwarmCreate(t, wh, 1000)
	if err := wh.DeleteWarehouse(); err != nil {
		t.Fatal(err)
	}
	if _, found := testSwarmFile(t, wh.Directory); found {
		t.Fatalf("a warehouse without a blockchain was deleted: the file with the blockchains of the files is written")
	}
}

// TestSwarmInit checks the blockchains of the files after the warehouse is opened: a file that the warehouse stores no data of any more is removed, and the file on disk is written without it.
// A file on disk that lists only files that are stored is left as it is.
func TestSwarmInit(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB, keyC := testSwarmKey(), testSwarmKey(), testSwarmKey()

	hash1 := testSwarmCreate(t, wh, 1000)
	_, hash2 := testSwarmFragment(t, wh)
	hash3 := testSwarmCreate(t, wh, 2000)
	_, hash4 := testSwarmFragment(t, wh)

	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmAdd(t, wh, hash2, keyB)
	testSwarmAdd(t, wh, hash3, keyA)
	testSwarmAdd(t, wh, hash3, keyC)
	testSwarmAdd(t, wh, hash4, keyC)

	// The file is written in another form, with the same content: it is left as it is.
	var compact bytes.Buffer
	content, _ := testSwarmFile(t, wh.Directory)
	if err := json.Compact(&compact, []byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wh.Directory, "swarm.json"), compact.Bytes(), 0666); err != nil {
		t.Fatal(err)
	}

	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "all files stored", wh, testSwarmLink{hash1, [][]byte{keyA}}, testSwarmLink{hash2, [][]byte{keyB}}, testSwarmLink{hash3, [][]byte{keyA, keyC}}, testSwarmLink{hash4, [][]byte{keyC}})
	if content, _ := testSwarmFile(t, wh.Directory); content != compact.String() {
		t.Fatalf("all files stored: the file with the blockchains of the files was written")
	}

	// File 1 and the fragments of file 2 are removed from the directory of the warehouse.
	path1, _, _, _ := wh.FileExists(hash1)
	_, pathRanges2, _ := wh.fragmentsPath(hex.EncodeToString(hash2))
	for _, path := range []string{path1, pathRanges2} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	if wh, err = Init(wh.Directory); err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "two files removed", wh, testSwarmLink{hash3, [][]byte{keyA, keyC}}, testSwarmLink{hash4, [][]byte{keyC}})
	if wh.HasBlockchain(keyB) || !wh.HasBlockchain(keyA) {
		t.Fatalf("two files removed: blockchain B is left, or blockchain A is removed")
	}
}

// TestSwarmRead checks how the file with the blockchains of the files is read. A file that is not decoded, or that states a hash or a Peer ID that is none, is lost: the ledger lists no file,
// and the file is kept under another name. A file that is listed twice has the blockchains of both entries.
func TestSwarmRead(t *testing.T) {
	directory := t.TempDir()
	wh, err := Init(directory)
	if err != nil {
		t.Fatal(err)
	}

	hash1, hash2 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	hash1A, hash2A, keyAA, keyBA := hex.EncodeToString(hash1), hex.EncodeToString(hash2), hex.EncodeToString(keyA), hex.EncodeToString(keyB)

	// entry returns a file that is stored whole, with the file record of each blockchain as testSwarmRecord returns it.
	entry := func(hash string, keys ...string) string {
		var records []string
		for _, key := range keys {
			var record FileRecord
			if raw, err := hex.DecodeString(key); err == nil && len(raw) >= 16 {
				record = testSwarmRecord(raw)
			}
			records = append(records, fmt.Sprintf(`{"blockchain": "%s", "file": "%s", "version": %d, "block": %d}`, key, record.FileID.String(), record.Version, record.Block))
		}

		return `{"hash": "` + hash + `", "whole": true, "records": [` + strings.Join(records, ", ") + `]}`
	}
	fileID := testSwarmRecord(keyA).FileID.String()

	for _, test := range []struct {
		name    string
		content string
		valid   bool
		links   []testSwarmLink
	}{
		{"file without content", "", false, nil},
		{"text that is not JSON", "{\"files\": [", false, nil},
		{"a list in place of an object", "[]", false, nil},
		{"files that are no list", `{"files": 5}`, false, nil},
		{"hash of 31 bytes", `{"files": [` + entry(hash1A[:62], keyAA) + `]}`, false, nil},
		{"hash of 33 bytes", `{"files": [` + entry(hash1A+"00", keyAA) + `]}`, false, nil},
		{"hash of 65 characters", `{"files": [` + entry(hash1A+"0", keyAA) + `]}`, false, nil},
		{"hash that is not hex", `{"files": [` + entry("zz"+hash1A[2:], keyAA) + `]}`, false, nil},
		{"Peer ID of 31 bytes", `{"files": [` + entry(hash1A, keyAA[:62]) + `]}`, false, nil},
		{"Peer ID of 33 bytes", `{"files": [` + entry(hash1A, keyAA+"00") + `]}`, false, nil},
		{"Peer ID of 65 characters", `{"files": [` + entry(hash1A, keyAA+"0") + `]}`, false, nil},
		{"Peer ID that is not hex", `{"files": [` + entry(hash1A, "zz"+keyAA[2:]) + `]}`, false, nil},
		{"second Peer ID that is none", `{"files": [` + entry(hash1A, keyAA, "") + `]}`, false, nil},
		{"second file with a hash that is none", `{"files": [` + entry(hash1A, keyAA) + `, ` + entry("", keyBA) + `]}`, false, nil},
		{"File ID of 35 characters", `{"files": [{"hash": "` + hash1A + `", "whole": true, "records": [{"blockchain": "` + keyAA + `", "file": "` + fileID[:35] + `", "version": 1, "block": 2}]}]}`, false, nil},
		{"File ID that is not hex", `{"files": [{"hash": "` + hash1A + `", "whole": true, "records": [{"blockchain": "` + keyAA + `", "file": "zz` + fileID[2:] + `", "version": 1, "block": 2}]}]}`, false, nil},
		{"record without a File ID", `{"files": [{"hash": "` + hash1A + `", "whole": true, "records": [{"blockchain": "` + keyAA + `", "version": 1, "block": 2}]}]}`, false, nil},
		{"version that is no number", `{"files": [{"hash": "` + hash1A + `", "whole": true, "records": [{"blockchain": "` + keyAA + `", "file": "` + fileID + `", "version": "1", "block": 2}]}]}`, false, nil},

		{"object without files", `{}`, true, nil},
		{"no files", `{"files": []}`, true, nil},
		{"files null", `{"files": null}`, true, nil},
		{"file without a file record", `{"files": [{"hash": "` + hash1A + `", "whole": true, "records": []}]}`, true, nil},
		{"one file", `{"files": [` + entry(hash1A, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
		{"upper case", `{"files": [` + entry(strings.ToUpper(hash1A), strings.ToUpper(keyAA)) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
		{"two files", `{"files": [` + entry(hash2A, keyBA, keyAA) + `, ` + entry(hash1A, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}, {hash2, [][]byte{keyB, keyA}}}},
		{"blockchain twice", `{"files": [` + entry(hash1A, keyAA, keyBA, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA, keyB}}}},
		{"file twice", `{"files": [` + entry(hash1A, keyAA) + `, ` + entry(hash2A, keyBA) + `, ` + entry(hash1A, keyBA, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA, keyB}}, {hash2, [][]byte{keyB}}}},
		{"further fields", `{"version": 1, "files": [{"hash": "` + hash1A + `", "name": "a", "whole": true, "records": [{"blockchain": "` + keyAA + `", "file": "` + strings.ToUpper(fileID) + `", "version": 1, "block": 2, "name": "b"}]}]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
	} {
		if err := os.WriteFile(filepath.Join(directory, "swarm.json"), []byte(test.content), 0666); err != nil {
			t.Fatal(err)
		}

		wh, err := Init(directory)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		} else if wh.LedgerLost() == test.valid {
			t.Errorf("%s: ledger lost %t", test.name, wh.LedgerLost())
		}

		// A file that is not decoded is kept under another name, in place of the one kept before, and the warehouse has no file with the ledger.
		// A file that is decoded is as it was: no file was removed. The blockchains are compared with those of the file.
		content, found := testSwarmFile(t, directory)
		damaged, _ := os.ReadFile(filepath.Join(directory, "swarm.json.damaged"))

		if !test.valid && (found || string(damaged) != test.content) {
			t.Errorf("%s: file with the ledger found %t, the file kept is\n%s", test.name, found, damaged)
		} else if test.valid && content != test.content {
			t.Errorf("%s: the file with the blockchains of the files changed", test.name)
		}

		for _, link := range test.links {
			if blockchains := wh.FileBlockchains(link.hash); !slices.EqualFunc(blockchains, link.keys, bytes.Equal) {
				t.Errorf("%s: file %x with the blockchains %x, expected %x", test.name, link.hash, blockchains, link.keys)
			}
		}

		wh.swarmMutex.Lock()
		if len(wh.swarmFiles) != len(test.links) {
			t.Errorf("%s: blockchains stored for %d files, expected %d", test.name, len(wh.swarmFiles), len(test.links))
		}
		wh.swarmMutex.Unlock()
	}

	// A file that was listed twice is written once with the next change.
	hash3 := testSwarmCreate(t, wh, 3000)
	content := `{"files": [` + entry(hash1A, keyAA) + `, ` + entry(hash1A, keyBA) + `]}`
	if err := os.WriteFile(filepath.Join(directory, "swarm.json"), []byte(content), 0666); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(directory); err != nil {
		t.Fatal(err)
	}
	testSwarmAdd(t, wh, hash3, keyA)
	testSwarmExpect(t, "file listed twice", wh, testSwarmLink{hash1, [][]byte{keyA, keyB}}, testSwarmLink{hash3, [][]byte{keyA}})
}

// TestSwarmFlush checks that each change is flushed to disk before it takes the place of the file with the blockchains of the files, and that a change whose flush fails is not stored.
func TestSwarmFlush(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	hash1, hash2 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000)

	// Each flush is counted. It is the flush of the new file, and the file has the content of before the change at that time.
	flushes, before, errFlush := 0, "", error(nil)

	swarmFileSync = func(file *os.File) error {
		flushes++

		if content, _ := testSwarmFile(t, wh.Directory); filepath.Base(file.Name()) != "swarm.json.new" || content != before {
			t.Errorf("flush of the file %s, or the file with the blockchains of the files changed before the flush", file.Name())
		}
		if errFlush != nil {
			return errFlush
		}

		return file.Sync()
	}
	t.Cleanup(func() { swarmFileSync = (*os.File).Sync })

	// change runs a change and fails the test unless it is flushed once.
	change := func(name string, run func()) {
		t.Helper()

		flushes = 0
		before, _ = testSwarmFile(t, wh.Directory)
		run()

		if flushes != 1 {
			t.Fatalf("%s: %d flushes, expected 1", name, flushes)
		}
	}

	change("first blockchain", func() { testSwarmAdd(t, wh, hash1, keyA) })
	change("second blockchain", func() { testSwarmAdd(t, wh, hash1, keyB) })
	change("second file", func() { testSwarmAdd(t, wh, hash2, keyA) })
	change("file deleted", func() { wh.DeleteFile(hash1) })

	// A flush that fails: the blockchain is not stored, and the file is the one of before.
	errFlush = errors.New("test: the flush failed")
	change("flush fails", func() {
		if added, status, err := wh.AddRecord(hash2, testSwarmRecord(keyB)); added || status != StatusErrorWriteFile || err != errFlush {
			t.Fatalf("flush fails: added %t, status %d: %v", added, status, err)
		}
	})
	errFlush = nil
	testSwarmExpect(t, "flush failed", wh, testSwarmLink{hash2, [][]byte{keyA}})

	change("warehouse deleted", func() { wh.DeleteWarehouse() })
	testSwarmExpect(t, "warehouse deleted", wh)

	// A blockchain that is stored already, and a file that has none: nothing is written.
	hash3 := testSwarmCreate(t, wh, 3000)
	change("third file", func() { testSwarmAdd(t, wh, hash3, keyA) })

	flushes = 0
	before, _ = testSwarmFile(t, wh.Directory)
	wh.AddRecord(hash3, testSwarmRecord(keyA))
	wh.DeleteFile(testSwarmCreate(t, wh, 4000))
	wh.DeleteFragments(hash3)

	if content, _ := testSwarmFile(t, wh.Directory); flushes != 0 || content != before {
		t.Fatalf("no change: %d flushes, or the file with the blockchains of the files changed", flushes)
	}
}

// TestSwarmWriteError checks a change that is not written to the file with the blockchains of the files. A blockchain that is not written is not stored: the file keeps the blockchains that it had.
// A file is deleted also if its blockchains are not written as removed: the error is returned, and they are removed when the warehouse is opened again.
func TestSwarmWriteError(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	hash1, hash2 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000)
	_, hash3 := testSwarmFragment(t, wh)

	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmAdd(t, wh, hash3, keyB)

	// A directory with the name of the new file: the new file is not created.
	blocked := filepath.Join(wh.Directory, "swarm.json.new")
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}

	expect := func(name string) {
		t.Helper()

		if blockchains := wh.FileBlockchains(hash1); !slices.EqualFunc(blockchains, [][]byte{keyA}, bytes.Equal) {
			t.Fatalf("%s: file 1 with the blockchains %x", name, blockchains)
		}
		if wh.FileBlockchains(hash2) != nil || !wh.HasBlockchain(keyA) || !wh.HasBlockchain(keyB) || len(wh.Blockchains()) != 2 {
			t.Fatalf("%s: file 2 has a blockchain, or the blockchains are not A and B", name)
		}

		wh.swarmMutex.Lock()
		defer wh.swarmMutex.Unlock()

		if len(wh.swarmBlockchains[[32]byte(keyA)]) != 1 || len(wh.swarmBlockchains[[32]byte(keyB)]) != 1 || len(wh.swarmFiles) != 2 {
			t.Fatalf("%s: %d files listed for blockchain A and %d for B, %d files", name, len(wh.swarmBlockchains[[32]byte(keyA)]), len(wh.swarmBlockchains[[32]byte(keyB)]), len(wh.swarmFiles))
		}
	}

	// A second blockchain of a file, the first blockchain of a file, and a blockchain that other files have.
	for name, add := range map[string][2][]byte{"second blockchain of a file": {hash1, keyB}, "first blockchain of a file": {hash2, testSwarmKey()}, "blockchain of another file": {hash2, keyA}} {
		if added, status, err := wh.AddRecord(add[0], testSwarmRecord(add[1])); added || status != StatusErrorWriteFile || err == nil {
			t.Fatalf("%s: added %t, status %d: %v", name, added, status, err)
		}
		expect(name)
	}

	// The files are deleted, and their blockchains are not written as removed.
	if status, err := wh.DeleteFile(hash1); status != StatusErrorWriteFile || err == nil {
		t.Fatalf("deleting a file: status %d: %v", status, err)
	}
	if status, err := wh.DeleteFragments(hash3); status != StatusErrorWriteFile || err == nil {
		t.Fatalf("deleting fragments: status %d: %v", status, err)
	}
	if _, _, status, _ := wh.FileExists(hash1); status != StatusFileNotFound {
		t.Fatalf("deleting a file: the file is stored")
	}
	if _, _, found := wh.StoredRanges(hash3); found {
		t.Fatalf("deleting fragments: data of the file is stored")
	}
	if len(wh.Blockchains()) != 0 {
		t.Fatalf("files deleted: %d blockchains", len(wh.Blockchains()))
	}

	if err := wh.DeleteWarehouse(); err != nil {
		t.Fatalf("deleting a warehouse without a blockchain: %v", err)
	}

	// The file on disk lists both files. The warehouse is opened again, and the new file is written: the files are removed.
	var stored swarmJSON
	content, _ := testSwarmFile(t, wh.Directory)
	if err := json.Unmarshal([]byte(content), &stored); err != nil || len(stored.Files) != 2 {
		t.Fatalf("the file with the blockchains of the files lists %d files: %v", len(stored.Files), err)
	}

	if wh, err := Init(wh.Directory); err == nil || wh != nil {
		t.Fatalf("the warehouse is initialized although the file with the blockchains of the files is not written")
	}

	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpect(t, "opened again", wh)

	// A warehouse with blockchains is deleted, and the file is not written: the error is returned.
	hash4 := testSwarmCreate(t, wh, 4000)
	testSwarmAdd(t, wh, hash4, keyA)
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}
	if err := wh.DeleteWarehouse(); err == nil {
		t.Fatalf("deleting a warehouse: no error although the file with the blockchains of the files is not written")
	}

	// A directory has the name of the file: the new file is written and does not take its place. It is removed, and the blockchain is not stored.
	wh = testWarehouse(t)
	hash5 := testSwarmCreate(t, wh, 5000)
	if err := os.MkdirAll(filepath.Join(wh.Directory, "swarm.json", "directory"), 0777); err != nil {
		t.Fatal(err)
	}

	if added, status, err := wh.AddRecord(hash5, testSwarmRecord(keyA)); added || status != StatusErrorWriteFile || err == nil {
		t.Fatalf("new file that does not take the place of the file: added %t, status %d: %v", added, status, err)
	}
	if _, err := os.Stat(filepath.Join(wh.Directory, "swarm.json.new")); !os.IsNotExist(err) || wh.FileBlockchains(hash5) != nil {
		t.Fatalf("new file that does not take the place of the file: it is left, or the blockchain is stored: %v", err)
	}
}

// TestSwarmRecords checks the file records of a file: a file record is named by its blockchain and its File ID, and a file has each one once. A file record that the file has is set to the version and the block
// that it is added with. A file may have several file records of one blockchain, which is then listed once for it.
func TestSwarmRecords(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	hash1, hash2 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000)
	id1, id2 := uuid.NewV7(), uuid.NewV7()

	add := func(name string, hash []byte, record FileRecord, expectAdded, expectWritten bool) {
		t.Helper()

		before, _ := testSwarmFile(t, wh.Directory)
		added, status, err := wh.AddRecord(hash, record)
		after, _ := testSwarmFile(t, wh.Directory)

		if added != expectAdded || status != StatusOK || (before != after) != expectWritten {
			t.Fatalf("%s: added %t, status %d, the file with the ledger changed %t: %v", name, added, status, before != after, err)
		}
	}

	add("first file record", hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17}, true, true)
	testSwarmExpectFiles(t, "first file record", wh, testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 3, 17)}})

	add("same file record", hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17}, false, false)

	// The file record with another version, and with another block: the record of the file is set to them.
	add("other version", hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 4, Block: 17}, false, true)
	testSwarmExpectFiles(t, "other version", wh, testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 4, 17)}})

	add("other block", hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 4, Block: 2}, false, true)
	testSwarmExpectFiles(t, "other block", wh, testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 4, 2)}})

	// A second file record of the blockchain, and the File ID of the first one in another blockchain: each is a file record of its own.
	add("second file record of the blockchain", hash1, FileRecord{Blockchain: keyA, FileID: id2, Version: 4, Block: 9}, true, true)
	add("same File ID in another blockchain", hash1, FileRecord{Blockchain: keyB, FileID: id1, Version: 1, Block: 0}, true, true)
	add("file record of another file", hash2, FileRecord{Blockchain: keyA, FileID: id1, Version: 4, Block: 2}, true, true)

	entry1 := testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 4, 2), testSwarmRec(keyA, id2, 4, 9), testSwarmRec(keyB, id1, 1, 0)}}
	entry2 := testSwarmEntry{hash2, true, []FileRecord{testSwarmRec(keyA, id1, 4, 2)}}
	testSwarmExpectFiles(t, "three file records", wh, entry1, entry2)

	// The Peer ID that a file record is added with, and the one that is returned, are copies.
	key := slices.Clone(keyB)
	add("file record of a second file", hash2, FileRecord{Blockchain: key, FileID: id2, Version: 7, Block: 8}, true, true)
	key[0] ^= 0xFF

	records, _, _ := wh.FileRecords(hash2)
	records[1].Blockchain[1] ^= 0xFF
	records[0].Version = 100

	entry2.records = append(entry2.records, testSwarmRec(keyB, id2, 7, 8))
	testSwarmExpectFiles(t, "copies", wh, entry1, entry2)

	// The warehouse is opened again.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "opened again", wh, entry1, entry2)

	// A change that is not written is not stored: the file keeps the file records that it had.
	blocked := filepath.Join(wh.Directory, "swarm.json.new")
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}

	for name, record := range map[string]FileRecord{"other version": testSwarmRec(keyA, id2, 5, 9), "other block": testSwarmRec(keyB, id1, 1, 1), "further file record": testSwarmRec(keyB, id2, 1, 1)} {
		if added, status, err := wh.AddRecord(hash1, record); added || status != StatusErrorWriteFile || err == nil {
			t.Fatalf("%s that is not written: added %t, status %d: %v", name, added, status, err)
		}
	}

	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "changes that are not written", wh, entry1, entry2)

	// File 1 is deleted: blockchain A stays for file 2.
	if status, err := wh.DeleteFile(hash1); status != StatusOK {
		t.Fatalf("deleting file 1: status %d: %v", status, err)
	}
	testSwarmExpectFiles(t, "file 1 deleted", wh, entry2)

	if _, _, listed := wh.FileRecords(hash1); listed {
		t.Fatalf("file 1 deleted: the ledger lists it")
	}
}

// TestSwarmWhole checks whether the ledger lists a file as stored whole: a file that fragments are stored of is not, and it is from the fragment on that completes it, and once it is created whole.
// The value is written to the file with the ledger with that change, and it is set from the warehouse when the warehouse is opened.
func TestSwarmWhole(t *testing.T) {
	wh := testWarehouse(t)
	keyA := testSwarmKey()
	recordA := testSwarmRecord(keyA)
	size := uint64(3 * testFragmentSize)

	flushes := 0
	swarmFileSync = func(file *os.File) error {
		flushes++
		return file.Sync()
	}
	t.Cleanup(func() { swarmFileSync = (*os.File).Sync })

	fragment := func(name string, hash, data []byte, number int, expectComplete bool, expectFlushes int) {
		t.Helper()

		flushes = 0
		complete, status, err := wh.WriteFragment(hash, size, uint64(number*testFragmentSize), data[number*testFragmentSize:(number+1)*testFragmentSize])
		if complete != expectComplete || status != StatusOK || flushes != expectFlushes {
			t.Fatalf("%s: complete %t, status %d, %d flushes of the file with the ledger: %v", name, complete, status, flushes, err)
		}
	}

	// File 1 has its first fragment stored, and is listed with it.
	data1, hash1 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmExpectFiles(t, "first fragment", wh, testSwarmEntry{hash1, false, []FileRecord{recordA}})

	fragment("second fragment", hash1, data1, 1, false, 0)
	testSwarmExpectFiles(t, "second fragment", wh, testSwarmEntry{hash1, false, []FileRecord{recordA}})

	fragment("fragment that completes the file", hash1, data1, 2, true, 1)
	testSwarmExpectFiles(t, "fragment that completes the file", wh, testSwarmEntry{hash1, true, []FileRecord{recordA}})

	// File 2 is not listed: the fragment that completes it writes nothing.
	data2, hash2 := testSwarmFragment(t, wh)
	fragment("second fragment of a file that is not listed", hash2, data2, 1, false, 0)
	fragment("fragment that completes a file that is not listed", hash2, data2, 2, true, 0)
	testSwarmExpectFiles(t, "file that is not listed", wh, testSwarmEntry{hash1, true, []FileRecord{recordA}})

	// File 3 is listed with a fragment and is then created whole. Creating it again, and creating a file that is not listed, writes nothing.
	data3, hash3 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash3, keyA)

	flushes = 0
	for n, expectFlushes := range []int{1, 1} {
		if _, status, err := wh.CreateFile(bytes.NewReader(data3)); status != StatusOK || flushes != expectFlushes {
			t.Fatalf("creating file 3, call %d: status %d, %d flushes of the file with the ledger: %v", n, status, flushes, err)
		}
	}
	testSwarmCreate(t, wh, 500)
	if flushes != 1 {
		t.Fatalf("creating a file that is not listed: %d flushes of the file with the ledger", flushes)
	}

	entry1, entry3 := testSwarmEntry{hash1, true, []FileRecord{recordA}}, testSwarmEntry{hash3, true, []FileRecord{recordA}}
	testSwarmExpectFiles(t, "file created whole", wh, entry1, entry3)

	// File 4 is listed with a fragment. The file with the ledger is written with the value of each file reversed: the warehouse that is opened sets them from what it stores, and writes the file.
	_, hash4 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash4, keyA)
	entry4 := testSwarmEntry{hash4, false, []FileRecord{recordA}}
	testSwarmExpectFiles(t, "file 4", wh, entry1, entry3, entry4)

	reversed := swarmJSON{Files: []swarmJSONFile{testSwarmJSON(hash1, false, entry1.records), testSwarmJSON(hash3, true, entry3.records), testSwarmJSON(hash4, true, entry4.records)}}
	content, err := json.Marshal(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wh.Directory, "swarm.json"), content, 0666); err != nil {
		t.Fatal(err)
	}

	flushes = 0
	if wh, err = Init(wh.Directory); err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "opened with the values reversed", wh, entry1, entry3, entry4)
	if flushes != 1 {
		t.Fatalf("opened with the values reversed: %d flushes of the file with the ledger", flushes)
	}

	// A file record that is added sets the value from the warehouse as well.
	wh.swarmMutex.Lock()
	wh.swarmFiles[[32]byte(hash1)].whole, wh.swarmFiles[[32]byte(hash4)].whole = false, true
	wh.swarmMutex.Unlock()

	for _, hash := range [][]byte{hash1, hash4} {
		flushes = 0
		if added, status, err := wh.AddRecord(hash, recordA); added || status != StatusOK || flushes != 1 {
			t.Fatalf("file record of a file with the value reversed: added %t, status %d, %d flushes: %v", added, status, flushes, err)
		}
	}
	testSwarmExpectFiles(t, "file record added", wh, entry1, entry3, entry4)

	// The fragment that completes file 5, while the file with the ledger is not written: the file is stored whole, the error is returned, and the ledger lists the file as stored whole.
	data5, hash5 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash5, keyA)
	fragment("second fragment of file 5", hash5, data5, 1, false, 0)

	blocked := filepath.Join(wh.Directory, "swarm.json.new")
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}

	if complete, status, err := wh.WriteFragment(hash5, size, 2*testFragmentSize, data5[2*testFragmentSize:]); complete || status != StatusErrorWriteFile || err == nil {
		t.Fatalf("fragment that completes file 5: complete %t, status %d: %v", complete, status, err)
	}
	if _, fileSize, status, _ := wh.FileExists(hash5); status != StatusOK || fileSize != size {
		t.Fatalf("fragment that completes file 5: the file is not stored whole")
	}
	if _, whole, listed := wh.FileRecords(hash5); !whole || !listed {
		t.Fatalf("fragment that completes file 5: listed %t, whole %t", listed, whole)
	}

	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(wh.Directory); err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "opened after the file was not written", wh, entry1, entry3, entry4, testSwarmEntry{hash5, true, []FileRecord{recordA}})
}

// TestDeleteFileUnlisted checks that DeleteFileUnlisted deletes what the warehouse stores of a file that the ledger does not list, and leaves a file that the ledger lists.
func TestDeleteFileUnlisted(t *testing.T) {
	wh := testWarehouse(t)
	keyA := testSwarmKey()

	// Files that the ledger lists: file 1 is stored whole, file 2 in a fragment.
	hash1 := testSwarmCreate(t, wh, 1000)
	_, hash2 := testSwarmFragment(t, wh)
	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmAdd(t, wh, hash2, keyA)

	// Files that it does not list: file 3 is stored whole with its hash tree, file 4 in a fragment, of file 5 the hash tree alone, and file 6 whole with a fragment next to it.
	data3, hash3 := testData(3 * testFragmentSize)
	if _, status, err := wh.CreateFile(bytes.NewReader(data3)); status != StatusOK {
		t.Fatalf("creating file 3: status %d: %v", status, err)
	}
	_, hash4 := testSwarmFragment(t, wh)
	data5, hash5 := testData(3 * testFragmentSize)
	testWriteTree(t, wh, hash5, data5)
	data6, hash6 := testSwarmFragment(t, wh)
	if _, status, err := wh.CreateFile(bytes.NewReader(data6)); status != StatusOK {
		t.Fatalf("creating file 6: status %d: %v", status, err)
	}

	before, _ := testSwarmFile(t, wh.Directory)

	if deleted, status, _ := wh.DeleteFileUnlisted(hash1[:31]); deleted || status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: deleted %t, status %d", deleted, status)
	}
	if deleted, status, _ := wh.DeleteFileUnlisted(testSwarmKey()); deleted || status != StatusFileNotFound {
		t.Fatalf("file that is not stored: deleted %t, status %d", deleted, status)
	}

	for name, hash := range map[string][]byte{"file stored whole that is listed": hash1, "file with a fragment that is listed": hash2} {
		if deleted, status, err := wh.DeleteFileUnlisted(hash); deleted || status != StatusOK || err != nil {
			t.Fatalf("%s: deleted %t, status %d: %v", name, deleted, status, err)
		}
	}
	if _, _, status, _ := wh.FileExists(hash1); status != StatusOK {
		t.Fatalf("file stored whole that is listed: it is deleted")
	}
	if _, ranges, _ := wh.StoredRanges(hash2); len(ranges) != 1 {
		t.Fatalf("file with a fragment that is listed: %d byte ranges stored", len(ranges))
	}

	for name, hash := range map[string][]byte{"file stored whole": hash3, "file with a fragment": hash4, "hash tree alone": hash5, "file stored whole with a fragment": hash6} {
		if deleted, status, err := wh.DeleteFileUnlisted(hash); !deleted || status != StatusOK || err != nil {
			t.Fatalf("%s: deleted %t, status %d: %v", name, deleted, status, err)
		}

		if _, _, found := wh.StoredRanges(hash); found {
			t.Fatalf("%s: data of the file is stored", name)
		}
		if _, treeSize, _ := wh.HashTreeStored(hash); treeSize != 0 {
			t.Fatalf("%s: %d bytes of the hash tree are stored", name, treeSize)
		}

		_, pathRanges, _ := wh.fragmentsPath(hex.EncodeToString(hash))
		if _, err := os.Stat(pathRanges); !os.IsNotExist(err) {
			t.Fatalf("%s: the file with the byte ranges is left: %v", name, err)
		}

		if deleted, status, _ := wh.DeleteFileUnlisted(hash); deleted || status != StatusFileNotFound {
			t.Fatalf("%s, second call: deleted %t, status %d", name, deleted, status)
		}
	}

	// The ledger is as it was, and the file with it was not written.
	testSwarmExpect(t, "files deleted", wh, testSwarmLink{hash1, [][]byte{keyA}}, testSwarmLink{hash2, [][]byte{keyA}})
	if content, _ := testSwarmFile(t, wh.Directory); content != before {
		t.Fatalf("files deleted: the file with the ledger changed")
	}

	// A file that is no longer listed is deleted.
	if status, err := wh.DeleteFragments(hash2); status != StatusOK {
		t.Fatalf("deleting the fragments of file 2: status %d: %v", status, err)
	}
	wh.swarmMutex.Lock()
	wh.swarmUnset([32]byte(hash1))
	wh.swarmMutex.Unlock()

	if deleted, status, err := wh.DeleteFileUnlisted(hash1); !deleted || status != StatusOK {
		t.Fatalf("file that is no longer listed: deleted %t, status %d: %v", deleted, status, err)
	}
	if _, _, status, _ := wh.FileExists(hash1); status != StatusFileNotFound {
		t.Fatalf("file that is no longer listed: it is stored")
	}
}

// TestCountWhole checks the count of file records of a blockchain whose file the warehouse stores whole: each file record of the blockchain that the function counts, of the files that are stored whole.
func TestCountWhole(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	id1, id2, id3, id4 := uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7()

	// File 1 and file 3 are stored whole, file 2 in a fragment.
	hash1 := testSwarmCreate(t, wh, 1000)
	data2, hash2 := testSwarmFragment(t, wh)
	hash3 := testSwarmCreate(t, wh, 3000)

	for _, add := range []struct {
		hash   []byte
		record FileRecord
	}{
		{hash1, testSwarmRec(keyA, id1, 3, 17)}, {hash1, testSwarmRec(keyA, id2, 3, 18)}, {hash1, testSwarmRec(keyB, id1, 1, 0)},
		{hash2, testSwarmRec(keyA, id3, 3, 19)}, {hash3, testSwarmRec(keyA, id4, 4, 17)},
	} {
		if added, status, err := wh.AddRecord(add.hash, add.record); !added || status != StatusOK {
			t.Fatalf("adding a file record: added %t, status %d: %v", added, status, err)
		}
	}

	expect := func(name string, key []byte, expected uint64, counts func(record FileRecord) bool) {
		t.Helper()

		count := wh.CountWhole(key, func(record FileRecord) bool {
			if !bytes.Equal(record.Blockchain, key) {
				t.Errorf("%s: called with a file record of blockchain %x", name, record.Blockchain)
			}
			return counts(record)
		})
		if count != expected {
			t.Fatalf("%s: %d file records counted, expected %d", name, count, expected)
		}
	}

	all := func(record FileRecord) bool { return true }

	expect("blockchain A", keyA, 3, all)
	expect("blockchain A, version 3", keyA, 2, func(record FileRecord) bool { return record.Version == 3 })
	expect("blockchain A, block 17", keyA, 2, func(record FileRecord) bool { return record.Block == 17 })
	expect("blockchain A, File ID 2", keyA, 1, func(record FileRecord) bool { return record.FileID == id2 })
	expect("blockchain A, none", keyA, 0, func(record FileRecord) bool { return false })
	expect("blockchain B", keyB, 1, all)
	expect("blockchain that no file was downloaded for", testSwarmKey(), 0, all)

	if count := wh.CountWhole(keyA[:31], all); count != 0 || wh.CountRecords(keyA[:31]) != 0 || wh.CountRecords(testSwarmKey()) != 0 {
		t.Fatalf("Peer ID of 31 bytes: %d file records counted", count)
	}
	if countA, countB := wh.CountRecords(keyA), wh.CountRecords(keyB); countA != 4 || countB != 1 {
		t.Fatalf("%d file records of blockchain A and %d of blockchain B, expected 4 and 1", countA, countB)
	}

	// The fragments that complete file 2 are stored: its file record counts.
	for number := 1; number < 3; number++ {
		if _, status, err := wh.WriteFragment(hash2, 3*testFragmentSize, uint64(number*testFragmentSize), data2[number*testFragmentSize:(number+1)*testFragmentSize]); status != StatusOK {
			t.Fatalf("writing fragment %d: status %d: %v", number, status, err)
		}
	}
	expect("blockchain A, file 2 stored whole", keyA, 4, all)

	// File 1 is deleted.
	if status, err := wh.DeleteFile(hash1); status != StatusOK {
		t.Fatalf("deleting file 1: status %d: %v", status, err)
	}
	expect("blockchain A, file 1 deleted", keyA, 2, all)
	expect("blockchain B, file 1 deleted", keyB, 0, all)
}

// testSwarmUpdate calls UpdateRecords for the blockchain and fails the test if it returns an error. It returns the hashes of the files that left the ledger, sorted.
func testSwarmUpdate(t *testing.T, wh *Warehouse, key []byte, update func(hash []byte, record FileRecord) (FileRecord, bool)) (unlisted [][]byte) {
	t.Helper()

	unlisted, err := wh.UpdateRecords(key, update)
	if err != nil {
		t.Fatalf("updating the file records: %v", err)
	}
	slices.SortFunc(unlisted, bytes.Compare)

	return unlisted
}

// TestSwarmMissing checks the time since which a file record is missing. It is stored in seconds and written in UTC,
// a record without it is written without it, and a file record that is added again has none.
func TestSwarmMissing(t *testing.T) {
	wh := testWarehouse(t)
	keyA := testSwarmKey()
	hash1 := testSwarmCreate(t, wh, 1000)
	id1 := uuid.NewV7()

	missing := time.Date(2026, 12, 10, 18, 0, 5, 999, time.FixedZone("", 2*60*60))
	missingStored := time.Date(2026, 12, 10, 16, 0, 5, 0, time.UTC)

	if _, status, err := wh.AddRecord(hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17, Missing: missing}); status != StatusOK {
		t.Fatalf("adding a file record: status %d: %v", status, err)
	}
	testSwarmExpectFiles(t, "file record added with a time", wh, testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 3, 17)}})

	// The time is set: the record is written with it, in seconds and in UTC.
	if unlisted := testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		record.Missing = missing
		return record, true
	}); len(unlisted) != 0 {
		t.Fatalf("time set: %d files left the ledger", len(unlisted))
	}

	entry := testSwarmEntry{hash1, true, []FileRecord{{Blockchain: keyA, FileID: id1, Version: 3, Block: 17, Missing: missingStored}}}
	testSwarmExpectFiles(t, "time set", wh, entry)

	text := "{\n  \"files\": [\n    {\n      \"hash\": \"" + hex.EncodeToString(hash1) + "\",\n      \"whole\": true,\n      \"records\": [\n        {\n          \"blockchain\": \"" + hex.EncodeToString(keyA) +
		"\",\n          \"file\": \"" + id1.String() + "\",\n          \"version\": 3,\n          \"block\": 17,\n          \"missing\": \"2026-12-10T16:00:05Z\"\n        }\n      ]\n    }\n  ]\n}\n"
	if content, _ := testSwarmFile(t, wh.Directory); content != text {
		t.Fatalf("time set: the file with the ledger is\n%s\nexpected\n%s", content, text)
	}

	// The warehouse is opened again: the file is left as it is.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "opened again", wh, entry)
	if content, _ := testSwarmFile(t, wh.Directory); content != text {
		t.Fatalf("opened again: the file with the ledger changed")
	}

	// The blockchain has a file record that is missing since the time, and none that is missing since a time before it.
	if blockchains := wh.MissingBlockchains(missingStored); len(blockchains) != 1 || !bytes.Equal(blockchains[0], keyA) {
		t.Fatalf("time set: %d blockchains with a file record that is missing", len(blockchains))
	}
	if blockchains := wh.MissingBlockchains(missingStored.Add(time.Hour)); len(blockchains) != 1 || !bytes.Equal(blockchains[0], keyA) {
		t.Fatalf("time set: %d blockchains with a file record that is missing since an hour", len(blockchains))
	}
	if blockchains := wh.MissingBlockchains(missingStored.Add(-time.Second)); len(blockchains) != 0 {
		t.Fatalf("time set: %d blockchains with a file record that is missing since a second before", len(blockchains))
	}

	// The same time again changes nothing: the file is not written. The file record that is added again, with the same version and block, has no time.
	flushes := 0
	swarmFileSync = func(file *os.File) error {
		flushes++
		return file.Sync()
	}
	t.Cleanup(func() { swarmFileSync = (*os.File).Sync })

	before, _ := testSwarmFile(t, wh.Directory)
	testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		record.Missing = missing
		return record, true
	})
	if content, _ := testSwarmFile(t, wh.Directory); content != before || flushes != 0 {
		t.Fatalf("same time: the file with the ledger changed, %d flushes", flushes)
	}

	if added, status, err := wh.AddRecord(hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17, Missing: missing}); added || status != StatusOK {
		t.Fatalf("file record added again: added %t, status %d: %v", added, status, err)
	}
	testSwarmExpectFiles(t, "file record added again", wh, testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 3, 17)}})

	if content, _ := testSwarmFile(t, wh.Directory); strings.Contains(content, "missing") {
		t.Fatalf("file record added again: the file with the ledger states a time:\n%s", content)
	}
	if blockchains := wh.MissingBlockchains(missingStored.Add(time.Hour)); len(blockchains) != 0 {
		t.Fatalf("file record added again: %d blockchains with a file record that is missing", len(blockchains))
	}

	// A time that is none: the ledger is lost.
	content := strings.Replace(before, `"missing": "2026`, `"missing": "x2026`, 1)
	if content == before {
		t.Fatalf("the file with the ledger states no time")
	}
	if err := os.WriteFile(filepath.Join(wh.Directory, "swarm.json"), []byte(content), 0666); err != nil {
		t.Fatal(err)
	}
	if wh, err := Init(wh.Directory); err != nil || !wh.LedgerLost() || len(wh.Blockchains()) != 0 {
		t.Fatalf("time that is none: the ledger is not lost: %v", err)
	}
}

// TestUpdateRecords checks UpdateRecords: the function is called with each file record of the blockchain, and the version, the block and the time that it returns are stored, with one write of the file with the ledger.
// A record that it does not keep is removed, and a file without a record leaves the ledger and stays in the warehouse. If the file is not written, nothing changes.
func TestUpdateRecords(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	id1, id2, id3, id4 := uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7()
	now := time.Unix(time.Now().Unix(), 0).UTC()

	// File 1 has two file records of blockchain A and one of blockchain B. File 2 has one of A, file 3 one of A, and file 4 one of B.
	hash1, hash2, hash3, hash4 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000), testSwarmCreate(t, wh, 3000), testSwarmCreate(t, wh, 4000)
	_, hashFragment := testSwarmFragment(t, wh)

	entry1 := testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 3, 17), testSwarmRec(keyB, id1, 1, 0), testSwarmRec(keyA, id2, 3, 18)}}
	entry2 := testSwarmEntry{hash2, true, []FileRecord{testSwarmRec(keyA, id3, 3, 19)}}
	entry3 := testSwarmEntry{hash3, true, []FileRecord{testSwarmRec(keyA, id4, 3, 20)}}
	entry4 := testSwarmEntry{hash4, true, []FileRecord{testSwarmRec(keyB, id4, 1, 5)}}
	entry5 := testSwarmEntry{hashFragment, false, []FileRecord{testSwarmRec(keyA, id1, 3, 17)}}

	for _, entry := range []testSwarmEntry{entry1, entry2, entry3, entry4, entry5} {
		for _, record := range entry.records {
			if added, status, err := wh.AddRecord(entry.hash, record); !added || status != StatusOK {
				t.Fatalf("adding a file record: added %t, status %d: %v", added, status, err)
			}
		}
	}

	flushes := 0
	swarmFileSync = func(file *os.File) error {
		flushes++
		return file.Sync()
	}
	t.Cleanup(func() { swarmFileSync = (*os.File).Sync })

	// The function is called with each file record of blockchain A once, with the hash of its file. Records that it returns as they are, are not written.
	called := make(map[string]int)
	unlisted := testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		if !bytes.Equal(record.Blockchain, keyA) {
			t.Errorf("called with a file record of blockchain %x", record.Blockchain)
		}
		called[string(hash)+record.FileID.String()]++

		// What the function changes of the values that it was called with is not stored.
		hash[0] ^= 0xFF
		record.Blockchain[0] ^= 0xFF

		return record, true
	})

	if len(called) != 5 || called[string(hash1)+id1.String()] != 1 || called[string(hash1)+id2.String()] != 1 || called[string(hash2)+id3.String()] != 1 || called[string(hash3)+id4.String()] != 1 || called[string(hashFragment)+id1.String()] != 1 {
		t.Fatalf("the function was called with %v", called)
	}
	if len(unlisted) != 0 || flushes != 0 {
		t.Fatalf("no change: %d files left the ledger, %d flushes of the file with the ledger", len(unlisted), flushes)
	}
	testSwarmExpectFiles(t, "no change", wh, entry1, entry2, entry3, entry4, entry5)

	// Each value of a record is changed, one per record. The blockchain and the File ID that the function returns are not stored.
	unlisted = testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		switch {
		case bytes.Equal(hash, hash1) && record.FileID == id1:
			record.Version = 4
		case bytes.Equal(hash, hash1) && record.FileID == id2:
			record.Block = 2
		case bytes.Equal(hash, hash2):
			record.Missing = now
		case bytes.Equal(hash, hash3):
			record.Missing = now.Add(time.Hour)
		default:
			record.Blockchain, record.FileID = keyB, id4
		}

		hash[0] ^= 0xFF

		return record, true
	})

	entry1.records[0].Version, entry1.records[2].Block, entry2.records[0].Missing, entry3.records[0].Missing = 4, 2, now, now.Add(time.Hour)

	if len(unlisted) != 0 || flushes != 1 {
		t.Fatalf("values changed: %d files left the ledger, %d flushes of the file with the ledger", len(unlisted), flushes)
	}
	testSwarmExpectFiles(t, "values changed", wh, entry1, entry2, entry3, entry4, entry5)

	blockchains := wh.MissingBlockchains(now)
	if len(blockchains) != 1 || !bytes.Equal(blockchains[0], keyA) {
		t.Fatalf("values changed: %d blockchains with a file record that is missing", len(blockchains))
	}
	if blockchains := wh.MissingBlockchains(now.Add(-time.Second)); len(blockchains) != 0 {
		t.Fatalf("values changed: %d blockchains with a file record that is missing since a second before", len(blockchains))
	}

	// A change that is not written is not stored, and no file leaves the ledger.
	blocked := filepath.Join(wh.Directory, "swarm.json.new")
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}
	if unlisted, err := wh.UpdateRecords(keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		record.Version = 9
		return record, !bytes.Equal(hash, hash2) && record.FileID != id1
	}); err == nil || unlisted != nil {
		t.Fatalf("change that is not written: %d files left the ledger: %v", len(unlisted), err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "change that is not written", wh, entry1, entry2, entry3, entry4, entry5)

	// One of the two file records of blockchain A of file 1 is removed, and the file records of file 2 and of the file with a fragment: those two leave the ledger, and the warehouse stores them as before.
	flushes = 0
	unlisted = testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		return record, !(bytes.Equal(hash, hash1) && record.FileID == id1 || bytes.Equal(hash, hash2) || bytes.Equal(hash, hashFragment))
	})

	expected := [][]byte{hash2, hashFragment}
	slices.SortFunc(expected, bytes.Compare)
	if !slices.EqualFunc(unlisted, expected, bytes.Equal) || flushes != 1 {
		t.Fatalf("file records removed: the files %x left the ledger, expected %x, %d flushes of the file with the ledger", unlisted, expected, flushes)
	}

	entry1.records = []FileRecord{entry1.records[1], entry1.records[2]}
	testSwarmExpectFiles(t, "file records removed", wh, entry1, entry3, entry4)

	if _, _, status, _ := wh.FileExists(hash2); status != StatusOK {
		t.Fatalf("file records removed: file 2 is deleted")
	}
	if _, ranges, _ := wh.StoredRanges(hashFragment); len(ranges) != 1 {
		t.Fatalf("file records removed: the fragment is deleted")
	}

	// The last file records of blockchain A are removed: the blockchain has no file, and file 1 stays for blockchain B.
	unlisted = testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		return record, false
	})
	if len(unlisted) != 1 || !bytes.Equal(unlisted[0], hash3) {
		t.Fatalf("last file records removed: the files %x left the ledger", unlisted)
	}

	entry1.records = []FileRecord{entry1.records[0]}
	testSwarmExpectFiles(t, "last file records removed", wh, entry1, entry4)

	if wh.HasBlockchain(keyA) || wh.CountRecords(keyA) != 0 || len(wh.MissingBlockchains(now.Add(2*time.Hour))) != 0 {
		t.Fatalf("last file records removed: blockchain A has a file")
	}

	// A blockchain without a file record, and a Peer ID that is none.
	if unlisted := testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		t.Errorf("the function is called for a blockchain without a file record")
		return record, true
	}); len(unlisted) != 0 {
		t.Fatalf("blockchain without a file record: %d files left the ledger", len(unlisted))
	}
	if _, err := wh.UpdateRecords(keyA[:31], func(hash []byte, record FileRecord) (FileRecord, bool) { return record, true }); err == nil {
		t.Fatalf("Peer ID of 31 bytes: no error")
	}

	// The warehouse is opened again.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testSwarmExpectFiles(t, "opened again", wh, entry1, entry4)

	// File records that are missing in two blockchains, in one of them since an hour before.
	testSwarmUpdate(t, wh, keyB, func(hash []byte, record FileRecord) (FileRecord, bool) {
		record.Missing = now.Add(-time.Hour)
		return record, true
	})
	testSwarmAdd(t, wh, hash3, keyA)
	testSwarmUpdate(t, wh, keyA, func(hash []byte, record FileRecord) (FileRecord, bool) {
		record.Missing = now
		return record, true
	})

	blockchains = wh.MissingBlockchains(now)
	slices.SortFunc(blockchains, bytes.Compare)
	expected = [][]byte{keyA, keyB}
	slices.SortFunc(expected, bytes.Compare)
	if !slices.EqualFunc(blockchains, expected, bytes.Equal) {
		t.Fatalf("the blockchains %x with a file record that is missing, expected %x", blockchains, expected)
	}

	if blockchains = wh.MissingBlockchains(now.Add(-time.Minute)); len(blockchains) != 1 || !bytes.Equal(blockchains[0], keyB) {
		t.Fatalf("the blockchains %x with a file record that is missing since a minute, expected %x", blockchains, keyB)
	}
	if blockchains = wh.MissingBlockchains(now.Add(-2 * time.Hour)); len(blockchains) != 0 {
		t.Fatalf("the blockchains %x with a file record that is missing since two hours, expected none", blockchains)
	}
}

// TestLedgerLost checks a warehouse whose file with the ledger is missing or not decoded: the ledger is lost and lists no file. A file that is not decoded is kept under another name.
func TestLedgerLost(t *testing.T) {
	directory := t.TempDir()

	// A new warehouse has no file with the ledger.
	wh, err := Init(directory)
	if err != nil || !wh.LedgerLost() {
		t.Fatalf("new warehouse: the ledger is not lost: %v", err)
	}

	hash := testSwarmCreate(t, wh, 1000)
	keyA := testSwarmKey()
	testSwarmAdd(t, wh, hash, keyA)

	// The file is written with the file record: the warehouse that is opened again reads it.
	if wh, err = Init(directory); err != nil || wh.LedgerLost() {
		t.Fatalf("file with the ledger written: the ledger is lost: %v", err)
	}
	testSwarmExpect(t, "file with the ledger written", wh, testSwarmLink{hash, [][]byte{keyA}})

	// The file is not decoded: the ledger lists no file, and a file record that is added is written.
	path := filepath.Join(directory, "swarm.json")
	if err := os.WriteFile(path, []byte("{\"files\": ["), 0666); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(directory); err != nil || !wh.LedgerLost() {
		t.Fatalf("file that is not decoded: the ledger is not lost: %v", err)
	}
	if wh.HasBlockchain(keyA) || len(wh.Blockchains()) != 0 || wh.CountRecords(keyA) != 0 {
		t.Fatalf("file that is not decoded: the ledger lists a file")
	}

	pathDamaged := filepath.Join(directory, "swarm.json.damaged")
	if damaged, _ := os.ReadFile(pathDamaged); string(damaged) != "{\"files\": [" {
		t.Fatalf("file that is not decoded: the file kept is\n%s", damaged)
	} else if _, found := testSwarmFile(t, directory); found {
		t.Fatalf("file that is not decoded: the warehouse has a file with the ledger")
	}

	keyB := testSwarmKey()
	testSwarmAdd(t, wh, hash, keyB)
	testSwarmExpect(t, "file record added to a lost ledger", wh, testSwarmLink{hash, [][]byte{keyB}})
	if !wh.LedgerLost() {
		t.Fatalf("file record added to a lost ledger: the ledger is not lost")
	}
	if damaged, _ := os.ReadFile(pathDamaged); string(damaged) != "{\"files\": [" {
		t.Fatalf("file record added to a lost ledger: the file kept is\n%s", damaged)
	}

	// A file that is not decoded and that is not kept: the warehouse is not initialized, and the file is as it was.
	if err := os.Remove(pathDamaged); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pathDamaged, "directory"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"files\": 5}"), 0666); err != nil {
		t.Fatal(err)
	}
	if wh, err := Init(directory); err == nil || wh != nil {
		t.Fatalf("file that is not kept: the warehouse is initialized")
	}
	if content, _ := testSwarmFile(t, directory); content != "{\"files\": 5}" {
		t.Fatalf("file that is not kept: the file with the ledger is\n%s", content)
	}
	if err := os.RemoveAll(pathDamaged); err != nil {
		t.Fatal(err)
	}

	// The file is missing.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(directory); err != nil || !wh.LedgerLost() || len(wh.Blockchains()) != 0 {
		t.Fatalf("file that is missing: the ledger is not lost: %v", err)
	}

	// A file that is not read for another reason: the warehouse is not initialized.
	if err := os.Mkdir(path, 0777); err != nil {
		t.Fatal(err)
	}
	if wh, err := Init(directory); err == nil || wh != nil {
		t.Fatalf("file with the ledger that is a directory: the warehouse is initialized")
	}
}

// TestRebuildLedger checks that a ledger that was lost is set anew from the file records that the caller knows: each one whose file the warehouse stores data of is added, with the version and the block given,
// and the file is written once.
func TestRebuildLedger(t *testing.T) {
	wh := testWarehouse(t)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	id1, id2, id3, id4, id5 := uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7()
	now := time.Now()

	flushes := 0
	swarmFileSync = func(file *os.File) error {
		flushes++
		return file.Sync()
	}
	t.Cleanup(func() { swarmFileSync = (*os.File).Sync })

	// A warehouse without a file: the file records are not asked for, and the file with the ledger is written.
	added, err := wh.RebuildLedger(func(add func(hash []byte, record FileRecord)) {
		t.Errorf("warehouse without a file: the file records are asked for")
	})
	if err != nil || added != 0 || wh.LedgerLost() || flushes != 1 {
		t.Fatalf("warehouse without a file: %d file records added, ledger lost %t, %d flushes: %v", added, wh.LedgerLost(), flushes, err)
	}
	if content, _ := testSwarmFile(t, wh.Directory); content != "{\n  \"files\": []\n}\n" {
		t.Fatalf("warehouse without a file: the file with the ledger is\n%s", content)
	}

	// File 1 is stored whole and file 2 with a fragment. Of file 3 the hash tree alone is stored, and file 4 is stored whole: no file record is known for it. File 5 is not stored.
	hash1 := testSwarmCreate(t, wh, 1000)
	_, hash2 := testSwarmFragment(t, wh)
	data3, hash3 := testData(3 * testFragmentSize)
	testWriteTree(t, wh, hash3, data3)
	hash4 := testSwarmCreate(t, wh, 2000)
	_, hash5 := testData(3000)

	if err := os.Remove(filepath.Join(wh.Directory, "swarm.json")); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(wh.Directory); err != nil || !wh.LedgerLost() {
		t.Fatalf("file with the ledger removed: the ledger is not lost: %v", err)
	}

	flushes, called := 0, 0
	added, err = wh.RebuildLedger(func(add func(hash []byte, record FileRecord)) {
		called++

		add(hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17, Missing: now})
		add(hash5, FileRecord{Blockchain: keyA, FileID: id5, Version: 3, Block: 17})
		add(hash2, FileRecord{Blockchain: keyA, FileID: id3, Version: 3, Block: 18, Missing: now})
		add(hash1, FileRecord{Blockchain: keyB, FileID: id2, Version: 1, Block: 0})
		add(hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17})
		add(hash3, FileRecord{Blockchain: keyA, FileID: id4, Version: 3, Block: 19})
		add(hash1, FileRecord{Blockchain: keyA, FileID: id2, Version: 3, Block: 20})

		// A hash and a Peer ID that are none.
		add(hash1[:31], FileRecord{Blockchain: keyA, FileID: id4, Version: 3, Block: 21})
		add(hash1, FileRecord{Blockchain: keyA[:31], FileID: id4, Version: 3, Block: 21})
	})
	if err != nil || added != 4 || called != 1 || wh.LedgerLost() || flushes != 1 {
		t.Fatalf("%d file records added, asked for %d times, ledger lost %t, %d flushes: %v", added, called, wh.LedgerLost(), flushes, err)
	}

	entry1 := testSwarmEntry{hash1, true, []FileRecord{testSwarmRec(keyA, id1, 3, 17), testSwarmRec(keyB, id2, 1, 0), testSwarmRec(keyA, id2, 3, 20)}}
	entry2 := testSwarmEntry{hash2, false, []FileRecord{testSwarmRec(keyA, id3, 3, 18)}}
	testSwarmExpectFiles(t, "ledger set anew", wh, entry1, entry2)

	if _, _, status, _ := wh.FileExists(hash4); status != StatusOK {
		t.Fatalf("ledger set anew: file 4 is deleted")
	}

	// The warehouse is opened again: the ledger is read.
	if wh, err = Init(wh.Directory); err != nil || wh.LedgerLost() {
		t.Fatalf("opened again: the ledger is lost: %v", err)
	}
	testSwarmExpectFiles(t, "opened again", wh, entry1, entry2)

	// The file records of a ledger that is not lost stay, and a file record that is known is added. Without a change the file is written as well.
	flushes = 0
	if added, err = wh.RebuildLedger(func(add func(hash []byte, record FileRecord)) {
		add(hash4, FileRecord{Blockchain: keyB, FileID: id5, Version: 1, Block: 4})
		add(hash2, FileRecord{Blockchain: keyA, FileID: id3, Version: 3, Block: 18})
	}); err != nil || added != 1 || flushes != 1 {
		t.Fatalf("ledger that is not lost: %d file records added, %d flushes: %v", added, flushes, err)
	}

	entry4 := testSwarmEntry{hash4, true, []FileRecord{testSwarmRec(keyB, id5, 1, 4)}}
	testSwarmExpectFiles(t, "ledger that is not lost", wh, entry1, entry2, entry4)

	// A ledger that is not written stays lost. The file records are listed in memory.
	if err := os.Remove(filepath.Join(wh.Directory, "swarm.json")); err != nil {
		t.Fatal(err)
	}
	if wh, err = Init(wh.Directory); err != nil || !wh.LedgerLost() {
		t.Fatalf("file with the ledger removed again: the ledger is not lost: %v", err)
	}

	blocked := filepath.Join(wh.Directory, "swarm.json.new")
	if err := os.Mkdir(blocked, 0777); err != nil {
		t.Fatal(err)
	}
	if added, err = wh.RebuildLedger(func(add func(hash []byte, record FileRecord)) {
		add(hash1, FileRecord{Blockchain: keyA, FileID: id1, Version: 3, Block: 17})
	}); err == nil || added != 1 || !wh.LedgerLost() {
		t.Fatalf("ledger that is not written: %d file records added, ledger lost %t: %v", added, wh.LedgerLost(), err)
	}
	if records, whole, listed := wh.FileRecords(hash1); !listed || !whole || len(records) != 1 {
		t.Fatalf("ledger that is not written: file 1 listed %t, whole %t, %d file records", listed, whole, len(records))
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
}
