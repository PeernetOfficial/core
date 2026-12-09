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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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

// testSwarmAdd stores that the file was downloaded for the blockchain. It fails the test unless the blockchain is added.
func testSwarmAdd(t *testing.T, wh *Warehouse, hash, key []byte) {
	t.Helper()

	if added, status, err := wh.AddBlockchain(hash, key); !added || status != StatusOK {
		t.Fatalf("adding a blockchain: added %t, status %d: %v", added, status, err)
	}
}

// testSwarmLink is a file with the blockchains that it was downloaded for, in the order in which they were added.
type testSwarmLink struct {
	hash []byte
	keys [][]byte
}

// testSwarmExpect checks the blockchains that the warehouse stores for the files, which are all files that it stores blockchains for, and that the file with them on disk lists the same:
// the files in the order of their hash, each with its blockchains in the order in which they were added, in lower case hex. No other file is left of writing it.
func testSwarmExpect(t *testing.T, name string, wh *Warehouse, links ...testSwarmLink) {
	t.Helper()

	counts := make(map[string]int)
	var expected swarmJSON

	for _, link := range links {
		if blockchains := wh.FileBlockchains(link.hash); !slices.EqualFunc(blockchains, link.keys, bytes.Equal) {
			t.Fatalf("%s: file %x with the blockchains %x, expected %x", name, link.hash, blockchains, link.keys)
		}

		file := swarmJSONFile{Hash: hex.EncodeToString(link.hash)}
		for _, key := range link.keys {
			counts[string(key)]++
			file.Blockchains = append(file.Blockchains, hex.EncodeToString(key))
		}
		expected.Files = append(expected.Files, file)
	}

	blockchains := wh.Blockchains()
	if len(blockchains) != len(counts) {
		t.Fatalf("%s: %d blockchains, expected %d", name, len(blockchains), len(counts))
	}
	for _, key := range blockchains {
		if counts[string(key)] == 0 || !wh.HasBlockchain(key) {
			t.Fatalf("%s: blockchain %x that no file was downloaded for, or it is not found", name, key)
		}
	}

	wh.swarmMutex.Lock()
	countFiles := len(wh.swarmFiles)
	for key, count := range wh.swarmCounts {
		if count != counts[string(key[:])] {
			t.Errorf("%s: %d files counted for blockchain %x, expected %d", name, count, key, counts[string(key[:])])
		}
	}
	wh.swarmMutex.Unlock()

	if countFiles != len(links) {
		t.Fatalf("%s: blockchains stored for %d files, expected %d", name, countFiles, len(links))
	}

	// The file on disk.
	slices.SortFunc(expected.Files, func(a, b swarmJSONFile) int {
		return strings.Compare(a.Hash, b.Hash)
	})

	content, found := testSwarmFile(t, wh.Directory)
	if !found {
		t.Fatalf("%s: no file with the blockchains of the files", name)
	}

	var stored swarmJSON
	if err := json.Unmarshal([]byte(content), &stored); err != nil {
		t.Fatalf("%s: the file with the blockchains of the files is not decoded: %v", name, err)
	}
	if stored.Files == nil || !slices.EqualFunc(stored.Files, expected.Files, func(a, b swarmJSONFile) bool {
		return a.Hash == b.Hash && slices.Equal(a.Blockchains, b.Blockchains)
	}) {
		t.Fatalf("%s: the file with the blockchains of the files lists %v, expected %v", name, stored.Files, expected.Files)
	}

	if _, err := os.Stat(filepath.Join(wh.Directory, "swarm.json.new")); !os.IsNotExist(err) {
		t.Fatalf("%s: the new file is left next to the file with the blockchains of the files: %v", name, err)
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
		if added, status, _ := wh.AddBlockchain(hash, keyA); added || status != StatusFileNotFound {
			t.Fatalf("%s: added %t, status %d", name, added, status)
		}
	}

	hash1 := testSwarmCreate(t, wh, 1000)

	if added, status, _ := wh.AddBlockchain(hash1[:31], keyA); added || status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: added %t, status %d", added, status)
	}
	for _, key := range [][]byte{keyA[:31], append(slices.Clone(keyA), 0), nil} {
		if added, status, _ := wh.AddBlockchain(hash1, key); added || status != StatusInvalidBlockchain {
			t.Fatalf("Peer ID of %d bytes: added %t, status %d", len(key), added, status)
		}
	}

	if _, found := testSwarmFile(t, wh.Directory); found || len(wh.Blockchains()) != 0 || wh.HasBlockchain(keyA) || wh.FileBlockchains(hash1) != nil {
		t.Fatalf("a blockchain is stored, or the file with them is written, after calls that add none")
	}

	// The first blockchain of a file. The file on disk is the text below.
	testSwarmAdd(t, wh, hash1, keyA)
	testSwarmExpect(t, "first blockchain", wh, testSwarmLink{hash1, [][]byte{keyA}})

	text := "{\n  \"files\": [\n    {\n      \"hash\": \"" + hex.EncodeToString(hash1) + "\",\n      \"blockchains\": [\n        \"" + hex.EncodeToString(keyA) + "\"\n      ]\n    }\n  ]\n}\n"
	if content, _ := testSwarmFile(t, wh.Directory); content != text {
		t.Fatalf("first blockchain: the file with the blockchains of the files is\n%s\nexpected\n%s", content, text)
	}

	// The same blockchain again is not added. A second one follows the first.
	if added, status, err := wh.AddBlockchain(hash1, keyA); added || status != StatusOK {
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

// TestSwarmRead checks how the file with the blockchains of the files is read. A file that is not decoded, or that states a hash or a Peer ID that is none, is an error: the warehouse is not initialized,
// and the file is left as it is. A file that is listed twice has the blockchains of both entries.
func TestSwarmRead(t *testing.T) {
	directory := t.TempDir()
	wh, err := Init(directory)
	if err != nil {
		t.Fatal(err)
	}

	hash1, hash2 := testSwarmCreate(t, wh, 1000), testSwarmCreate(t, wh, 2000)
	keyA, keyB := testSwarmKey(), testSwarmKey()
	hash1A, hash2A, keyAA, keyBA := hex.EncodeToString(hash1), hex.EncodeToString(hash2), hex.EncodeToString(keyA), hex.EncodeToString(keyB)

	entry := func(hash string, keys ...string) string {
		return `{"hash": "` + hash + `", "blockchains": ["` + strings.Join(keys, `", "`) + `"]}`
	}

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

		{"object without files", `{}`, true, nil},
		{"no files", `{"files": []}`, true, nil},
		{"files null", `{"files": null}`, true, nil},
		{"file without a blockchain", `{"files": [{"hash": "` + hash1A + `", "blockchains": []}]}`, true, nil},
		{"one file", `{"files": [` + entry(hash1A, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
		{"upper case", `{"files": [` + entry(strings.ToUpper(hash1A), strings.ToUpper(keyAA)) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
		{"two files", `{"files": [` + entry(hash2A, keyBA, keyAA) + `, ` + entry(hash1A, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}, {hash2, [][]byte{keyB, keyA}}}},
		{"blockchain twice", `{"files": [` + entry(hash1A, keyAA, keyBA, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA, keyB}}}},
		{"file twice", `{"files": [` + entry(hash1A, keyAA) + `, ` + entry(hash2A, keyBA) + `, ` + entry(hash1A, keyBA, keyAA) + `]}`, true, []testSwarmLink{{hash1, [][]byte{keyA, keyB}}, {hash2, [][]byte{keyB}}}},
		{"further fields", `{"version": 1, "files": [{"hash": "` + hash1A + `", "name": "a", "blockchains": ["` + keyAA + `"]}]}`, true, []testSwarmLink{{hash1, [][]byte{keyA}}}},
	} {
		if err := os.WriteFile(filepath.Join(directory, "swarm.json"), []byte(test.content), 0666); err != nil {
			t.Fatal(err)
		}

		wh, err := Init(directory)
		if !test.valid {
			if err == nil || wh != nil {
				t.Errorf("%s: the warehouse is initialized", test.name)
			}
			if content, _ := testSwarmFile(t, directory); content != test.content {
				t.Errorf("%s: the file with the blockchains of the files changed", test.name)
			}
			continue
		} else if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}

		// The file on disk is as it was: no file was removed. The blockchains are compared with those of the file.
		if content, _ := testSwarmFile(t, directory); content != test.content {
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
		if added, status, err := wh.AddBlockchain(hash2, keyB); added || status != StatusErrorWriteFile || err != errFlush {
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
	wh.AddBlockchain(hash3, keyA)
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

		if wh.swarmCounts[[32]byte(keyA)] != 1 || wh.swarmCounts[[32]byte(keyB)] != 1 || len(wh.swarmFiles) != 2 {
			t.Fatalf("%s: %d files counted for blockchain A and %d for B, %d files", name, wh.swarmCounts[[32]byte(keyA)], wh.swarmCounts[[32]byte(keyB)], len(wh.swarmFiles))
		}
	}

	// A second blockchain of a file, the first blockchain of a file, and a blockchain that other files have.
	for name, add := range map[string][2][]byte{"second blockchain of a file": {hash1, keyB}, "first blockchain of a file": {hash2, testSwarmKey()}, "blockchain of another file": {hash2, keyA}} {
		if added, status, err := wh.AddBlockchain(add[0], add[1]); added || status != StatusErrorWriteFile || err == nil {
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

	if added, status, err := wh.AddBlockchain(hash5, keyA); added || status != StatusErrorWriteFile || err == nil {
		t.Fatalf("new file that does not take the place of the file: added %t, status %d: %v", added, status, err)
	}
	if _, err := os.Stat(filepath.Join(wh.Directory, "swarm.json.new")); !os.IsNotExist(err) || wh.FileBlockchains(hash5) != nil {
		t.Fatalf("new file that does not take the place of the file: it is left, or the blockchain is stored: %v", err)
	}
}
