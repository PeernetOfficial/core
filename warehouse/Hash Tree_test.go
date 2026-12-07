/*
File Name:  Hash Tree_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package warehouse

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeernetOfficial/core/hashtree"
)

// testTreeBuffer is the encoded hash tree in memory as it is computed.
type testTreeBuffer struct {
	data []byte
}

func (buffer *testTreeBuffer) WriteAt(p []byte, offset int64) (n int, err error) {
	if size := int(offset) + len(p); size > len(buffer.data) {
		buffer.data = append(buffer.data, make([]byte, size-len(buffer.data))...)
	}

	return copy(buffer.data[offset:], p), nil
}

// testTree returns the encoded hash tree of the data.
func testTree(t *testing.T, data []byte) (tree []byte) {
	t.Helper()

	buffer := &testTreeBuffer{}
	if _, err := hashtree.Create(buffer, bytes.NewReader(data), uint64(len(data))); err != nil {
		t.Fatal(err)
	}

	return buffer.data
}

// testFilesOnDisk returns the count of files in the directory and below it.
func testFilesOnDisk(t *testing.T, directory string) (count int) {
	t.Helper()

	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			count++
		}
		return err
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	return count
}

// testHashTree checks the hash tree that the warehouse stores of the file with the data: none for a file of at most one fragment, otherwise the encoded hash tree of the data, read whole and in parts.
func testHashTree(t *testing.T, wh *Warehouse, hash, data []byte) {
	t.Helper()

	size := len(data)
	tree := testTree(t, data)

	fileSize, treeSize, found := wh.HashTreeStored(hash)
	if size <= hashtree.FragmentSize {
		if found || fileSize != uint64(size) || treeSize != 0 {
			t.Fatalf("file of %d bytes: hash tree found %t, file size %d, size %d", size, found, fileSize, treeSize)
		}
		if status, _, _ := wh.ReadHashTree(hash, 0, 64, &bytes.Buffer{}); status != StatusFileNotFound {
			t.Fatalf("file of %d bytes: reading the hash tree returns status %d", size, status)
		}
		return
	}

	if !found || fileSize != uint64(size) || treeSize != uint64(len(tree)) {
		t.Fatalf("file of %d bytes: hash tree found %t, file size %d, size %d, expected %d", size, found, fileSize, treeSize, len(tree))
	}

	for _, part := range [][2]int{{0, len(tree)}, {0, 64}, {64, len(tree) - 64}, {len(tree) - 64, 64}, {len(tree) / 128 * 64, 1}, {7, 100}, {len(tree) - 1, 1}, {0, 0}} {
		offset, limit := part[0], min(part[1], len(tree)-part[0])

		var buffer bytes.Buffer
		if status, bytesRead, err := wh.ReadHashTree(hash, uint64(offset), uint64(limit), &buffer); status != StatusOK || bytesRead != int64(limit) {
			t.Fatalf("file of %d bytes, hash tree from %d, %d bytes: status %d, %d bytes read: %v", size, offset, limit, status, bytesRead, err)
		} else if !bytes.Equal(buffer.Bytes(), tree[offset:offset+limit]) {
			t.Fatalf("file of %d bytes, hash tree from %d, %d bytes: the bytes read are not the hash tree of the file", size, offset, limit)
		}
	}
}

// TestHashTreeCreateFile checks the hash tree of a file that is stored in the warehouse. A file above the size of a fragment is stored with its encoded hash tree, which is read whole and in parts.
// A file of at most one fragment has none. The hash tree is deleted with the file, and no temporary file is left.
func TestHashTreeCreateFile(t *testing.T) {
	wh := testWarehouse(t)

	var hashes [][]byte

	for _, size := range []int{0, 1000, hashtree.FragmentSize, hashtree.FragmentSize + 1, 3 * hashtree.FragmentSize, 5<<20 + 123} {
		data, hashExpected := testData(size)

		hash, status, err := wh.CreateFile(bytes.NewReader(data))
		if status != StatusOK || !bytes.Equal(hash, hashExpected) {
			t.Fatalf("file of %d bytes: status %d, hash %x: %v", size, status, hash, err)
		}
		testHashTree(t, wh, hash, data)

		// The file stored a second time.
		if _, status, err = wh.CreateFile(bytes.NewReader(data)); status != StatusOK {
			t.Fatalf("file of %d bytes stored again: status %d: %v", size, status, err)
		}
		testHashTree(t, wh, hash, data)

		hashes = append(hashes, hash)
	}

	// A file that is stored from a path.
	data, hashExpected := testData(2*hashtree.FragmentSize + 5)
	pathSource := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(pathSource, data, 0666); err != nil {
		t.Fatal(err)
	}

	hash, status, err := wh.CreateFileFromPath(pathSource)
	if status != StatusOK || !bytes.Equal(hash, hashExpected) {
		t.Fatalf("file from a path: status %d, hash %x: %v", status, hash, err)
	}
	testHashTree(t, wh, hash, data)
	hashes = append(hashes, hash)

	if count := testFilesOnDisk(t, wh.Temp); count != 0 {
		t.Errorf("%d temporary files after the files are stored", count)
	}

	// A hash that is not one, and a file that is not stored.
	if _, _, found := wh.HashTreeStored(hash[:31]); found {
		t.Errorf("hash tree found for a hash of 31 bytes")
	}
	if status, _, _ := wh.ReadHashTree(hash[:31], 0, 64, &bytes.Buffer{}); status != StatusInvalidHash {
		t.Errorf("reading the hash tree for a hash of 31 bytes returns status %d", status)
	}
	if _, _, found := wh.HashTreeStored(make([]byte, 32)); found {
		t.Errorf("hash tree found for a file that is not stored")
	}

	// A hash tree of another size than the one of the file is not the hash tree of the file.
	if err := os.Truncate(wh.hashTreePath(hexHash(hash)), 63); err != nil {
		t.Fatal(err)
	}
	if _, _, found := wh.HashTreeStored(hash); found {
		t.Errorf("hash tree found after it was cut")
	}

	// The hash tree is deleted with the file.
	for _, hash := range hashes {
		if status, err := wh.DeleteFile(hash); status != StatusOK {
			t.Fatalf("deleting the file: status %d: %v", status, err)
		}
		if _, _, found := wh.HashTreeStored(hash); found {
			t.Errorf("hash tree found after the file was deleted")
		}
		if status, _, _ := wh.ReadHashTree(hash, 0, 64, &bytes.Buffer{}); status != StatusFileNotFound {
			t.Errorf("reading the hash tree after the file was deleted returns status %d", status)
		}
	}

	if count := testFilesOnDisk(t, wh.Directory); count != 0 {
		t.Errorf("%d files in the warehouse after all files were deleted", count)
	}
}

// hexHash returns the hash as the warehouse names its files.
func hexHash(hash []byte) string {
	hashA, _ := ValidateHash(hash)
	return hashA
}

// TestHashTreeCreate checks that the hash tree of a file is stored only if its root is the hash of the file, and if the data has the size of the file.
func TestHashTreeCreate(t *testing.T) {
	wh := testWarehouse(t)

	data, hash := testData(3 * hashtree.FragmentSize)
	_, hashOther := testData(100)

	pathData := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(pathData, data, 0666); err != nil {
		t.Fatal(err)
	}

	if status, err := wh.createHashTree(hashOther, pathData, uint64(len(data))); status != StatusErrorCreateHashTree {
		t.Errorf("hash tree of data that does not match the hash: status %d: %v", status, err)
	}
	if status, err := wh.createHashTree(hash, pathData, uint64(len(data))+1); status != StatusErrorCreateHashTree {
		t.Errorf("hash tree of data that ends before the size of the file: status %d: %v", status, err)
	}
	if status, err := wh.createHashTree(hash, pathData+".none", uint64(len(data))); status != StatusErrorOpenFile {
		t.Errorf("hash tree of data that does not exist: status %d: %v", status, err)
	}

	if count := testFilesOnDisk(t, wh.Directory); count != 0 {
		t.Fatalf("%d files in the warehouse after no hash tree was stored", count)
	}

	if status, err := wh.createHashTree(hash, pathData, uint64(len(data))); status != StatusOK {
		t.Fatalf("hash tree of the data of the file: status %d: %v", status, err)
	}

	var buffer bytes.Buffer
	if status, _, err := wh.ReadHashTree(hash, 0, 128, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), testTree(t, data)) {
		t.Errorf("the hash tree stored is not the one of the data: status %d: %v", status, err)
	}
	if count := testFilesOnDisk(t, wh.Temp); count != 0 {
		t.Errorf("%d temporary files after the hash tree is stored", count)
	}
}
