/*
File Name:  Fragments_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package warehouse

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/hashtree"
	"lukechampine.com/blake3"
)

// testSeed is the seed of every random choice of the tests. It is random in each run and logged by every test that uses it. Set it here to repeat a run.
var testSeed = time.Now().UnixNano()

// testRandom returns the random generator of a test and logs the seed. Each test uses a stream of its own.
func testRandom(t *testing.T, stream int64) *mathrand.Rand {
	t.Logf("seed %d", testSeed)
	return mathrand.New(mathrand.NewSource(testSeed + stream))
}

// testWarehouse returns a warehouse in a new directory.
func testWarehouse(t *testing.T) (wh *Warehouse) {
	wh, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return wh
}

// testData returns random data of the size and its hash.
func testData(size int) (data, hash []byte) {
	data = make([]byte, size)
	rand.Read(data)
	sum := blake3.Sum256(data)

	return data, sum[:]
}

// testRanges returns byte ranges from pairs of an offset and a size.
func testRanges(numbers ...uint64) (ranges []Range) {
	for n := 0; n < len(numbers); n += 2 {
		ranges = append(ranges, Range{Offset: numbers[n], Size: numbers[n+1]})
	}
	return ranges
}

// TestRangesAdd checks the byte ranges stored after a fragment is added: in ascending order, and ranges that overlap or touch are one.
func TestRangesAdd(t *testing.T) {
	for _, test := range []struct {
		name     string
		ranges   []Range
		part     Range
		expected []Range
	}{
		{"first part", nil, Range{100, 50}, testRanges(100, 50)},
		{"after", testRanges(100, 50), Range{200, 10}, testRanges(100, 50, 200, 10)},
		{"before", testRanges(100, 50), Range{0, 10}, testRanges(0, 10, 100, 50)},
		{"between", testRanges(0, 10, 100, 50), Range{20, 5}, testRanges(0, 10, 20, 5, 100, 50)},
		{"touches the end", testRanges(100, 50), Range{150, 10}, testRanges(100, 60)},
		{"touches the start", testRanges(100, 50), Range{90, 10}, testRanges(90, 60)},
		{"one byte before the start", testRanges(100, 50), Range{90, 9}, testRanges(90, 9, 100, 50)},
		{"one byte after the end", testRanges(100, 50), Range{151, 9}, testRanges(100, 50, 151, 9)},
		{"overlaps the end", testRanges(100, 50), Range{140, 30}, testRanges(100, 70)},
		{"overlaps the start", testRanges(100, 50), Range{80, 30}, testRanges(80, 70)},
		{"inside", testRanges(100, 50), Range{110, 10}, testRanges(100, 50)},
		{"same", testRanges(100, 50), Range{100, 50}, testRanges(100, 50)},
		{"around", testRanges(100, 50), Range{50, 500}, testRanges(50, 500)},
		{"fills a gap", testRanges(0, 10, 20, 10), Range{10, 10}, testRanges(0, 30)},
		{"across three", testRanges(0, 10, 20, 10, 40, 10, 100, 1), Range{5, 40}, testRanges(0, 50, 100, 1)},
	} {
		// The byte ranges are given in a slice with room for more: the part is not added to it.
		ranges := append(make([]Range, 0, len(test.ranges)+4), test.ranges...)

		if merged := rangesAdd(ranges, test.part); !slices.Equal(merged, test.expected) {
			t.Errorf("%s: %v, expected %v", test.name, merged, test.expected)
		}
		if !slices.Equal(ranges, test.ranges) {
			t.Errorf("%s: the byte ranges given were changed to %v", test.name, ranges)
		}
	}
}

// testFragmentSize is the size of a fragment.
const testFragmentSize = hashtree.FragmentSize

// testFragmentFiles returns the names of the files in the sub-folder of the fragments.
func testFragmentFiles(t *testing.T, wh *Warehouse) (names []string) {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(wh.Directory, "_Fragments"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names
}

// testExpectTree checks what the warehouse stores of the hash tree of a file.
func testExpectTree(t *testing.T, name string, wh *Warehouse, hash []byte, fileSize, treeSize uint64, complete bool) {
	t.Helper()

	if fileSizeStored, treeSizeStored, completeStored := wh.HashTreeStored(hash); fileSizeStored != fileSize || treeSizeStored != treeSize || completeStored != complete {
		t.Fatalf("%s: hash tree stored of %d bytes, complete %t, file size %d, expected %d, %t, %d", name, treeSizeStored, completeStored, fileSizeStored, treeSize, complete, fileSize)
	}
}

// testWriteTree stores the whole hash tree of the data, as it is received from another peer.
func testWriteTree(t *testing.T, wh *Warehouse, hash, data []byte) {
	t.Helper()

	if complete, status, err := wh.WriteHashTree(hash, uint64(len(data)), 0, testTree(t, data)); status != StatusOK || !complete {
		t.Fatalf("writing the hash tree: status %d, complete %t: %v", status, complete, err)
	}
}

// TestWriteHashTree checks a hash tree that is received from another peer in pieces. Each piece is nodes that follow the nodes stored, and each node is checked: with a node that is not valid
// the nodes before it are stored and the tree continues at that node. The nodes stored are kept when the warehouse is opened again. Once the last node is stored the hash tree is complete, and it is read.
func TestWriteHashTree(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(5<<20 + 123)
	size := uint64(len(data))
	tree := testTree(t, data)

	if len(tree) != 20*64 {
		t.Fatalf("hash tree of %d bytes, expected 20 nodes", len(tree))
	}

	// write stores the nodes from the first one up to the one before the last one, and checks the status and the bytes of the hash tree that are stored after it.
	write := func(name string, first, last int, expected int, expectStored int) {
		t.Helper()

		complete, status, err := wh.WriteHashTree(hash, size, uint64(first*64), tree[first*64:last*64])
		if status != expected || complete != (expected == StatusOK && expectStored == 20) {
			t.Fatalf("%s: status %d, complete %t: %v", name, status, complete, err)
		}
		testExpectTree(t, name, wh, hash, size, uint64(expectStored*64), expectStored == 20)
	}

	testExpectTree(t, "nothing stored", wh, hash, 0, 0, false)

	// A file of one fragment has no hash tree.
	if _, status, _ := wh.WriteHashTree(hash, testFragmentSize, 0, tree[:64]); status != StatusErrorPartRange {
		t.Fatalf("node of a file of one fragment: status %d", status)
	}
	testExpectTree(t, "node of a file of one fragment", wh, hash, 0, 0, false)

	// The root node with a bit flipped: nothing is stored of the file.
	tree[5] ^= 1
	if _, status, _ := wh.WriteHashTree(hash, size, 0, tree[:128]); status != StatusErrorHashMismatch {
		t.Fatalf("root node with a bit flipped: status %d", status)
	}
	tree[5] ^= 1
	testExpectTree(t, "root node with a bit flipped", wh, hash, 0, 0, false)
	if names := testFragmentFiles(t, wh); len(names) != 0 {
		t.Fatalf("files %v after a root node that is not valid", names)
	}
	if _, _, found := wh.StoredRanges(hash); found {
		t.Fatalf("file found after a root node that is not valid")
	}

	write("first 2 nodes", 0, 2, StatusOK, 2)

	// The size of the file is stored with the first node. The file has no byte range, and the hash tree is not read before it is complete.
	if fileSize, ranges, found := wh.StoredRanges(hash); !found || fileSize != size || len(ranges) != 0 {
		t.Fatalf("after the first nodes: found %t, file size %d, byte ranges %v", found, fileSize, ranges)
	}
	if status, _, _ := wh.ReadHashTree(hash, 0, 64, &bytes.Buffer{}); status != StatusFileNotFound {
		t.Fatalf("reading a hash tree that is not complete: status %d", status)
	}

	// Data that is not nodes that follow the nodes stored.
	write("nodes that are stored", 0, 2, StatusErrorPartRange, 2)
	write("node that is stored", 1, 3, StatusErrorPartRange, 2)
	write("node after a gap", 3, 4, StatusErrorPartRange, 2)
	write("no node", 2, 2, StatusErrorPartRange, 2)

	// The size of the file is the one that the nodes stored were written with. With another size the status is the one of the size, whatever the data is.
	for _, test := range []struct {
		name          string
		fileSize      uint64
		offset, count int
		expected      int
	}{
		{"a part of a node", size, 128, 63, StatusErrorPartRange},
		{"a node and a part of one", size, 128, 65, StatusErrorPartRange},
		{"another size of the file", size + testFragmentSize, 128, 64, StatusErrorFileSize},
		{"another size of the file with the same count of fragments", size - 1, 128, 64, StatusErrorFileSize},
		{"another size of the file, a part of a node", size - 1, 128, 63, StatusErrorFileSize},
		{"another size of the file, a node that is stored", size - 1, 0, 64, StatusErrorFileSize},
		{"a file of one fragment", testFragmentSize, 0, 64, StatusErrorFileSize},
	} {
		if _, status, _ := wh.WriteHashTree(hash, test.fileSize, uint64(test.offset), tree[test.offset:test.offset+test.count]); status != test.expected {
			t.Fatalf("%s: status %d, expected %d", test.name, status, test.expected)
		}
		testExpectTree(t, test.name, wh, hash, size, 128, false)
	}

	if _, status, _ := wh.WriteHashTree(hash, size, 128, append(bytes.Clone(tree[128:]), make([]byte, 64)...)); status != StatusErrorPartRange {
		t.Fatalf("a node more than the hash tree has: status %d", status)
	}
	if _, status, _ := wh.WriteHashTree(hash[:31], size, 128, tree[128:192]); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	// Nodes 2 to 7 with a bit flipped in node 5: the nodes 2 to 4 are stored, and the tree continues at node 5.
	tree[5*64+40] ^= 0x10
	write("nodes with one that is not valid", 2, 8, StatusErrorHashMismatch, 5)
	write("node that is not valid", 5, 6, StatusErrorHashMismatch, 5)
	tree[5*64+40] ^= 0x10
	write("nodes after the one that was not valid", 6, 8, StatusErrorPartRange, 5)

	// The warehouse is opened again: the nodes stored are kept.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	testExpectTree(t, "warehouse opened again", wh, hash, size, 5*64, false)

	// A part of a node at the end of the nodes stored does not count, and the next node replaces it.
	pathTree := filepath.Join(wh.Directory, "_Fragments", hex.EncodeToString(hash)+".tree")
	file, err := os.OpenFile(pathTree, os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		t.Fatal(err)
	}
	file.Write(make([]byte, 10))
	file.Close()

	testExpectTree(t, "part of a node at the end", wh, hash, size, 5*64, false)
	write("nodes 5 to 11", 5, 12, StatusOK, 12)

	if stored, _ := os.ReadFile(pathTree); !bytes.Equal(stored, tree[:12*64]) {
		t.Fatalf("the nodes stored are not the first 12 nodes of the hash tree")
	}

	// A bit is flipped in the root node that is stored. The next node is checked against the nodes above it: the nodes stored are deleted, and the hash tree starts again.
	stored, _ := os.ReadFile(pathTree)
	stored[5] ^= 1
	os.WriteFile(pathTree, stored, 0666)

	write("node after nodes stored that are not valid", 12, 13, StatusErrorHashTree, 0)
	if names := testFragmentFiles(t, wh); !slices.Equal(names, []string{hex.EncodeToString(hash) + ".ranges"}) {
		t.Fatalf("files %v after the nodes stored were deleted", names)
	}

	// The whole tree in pieces of random counts of nodes.
	random := testRandom(t, 1)
	for first := 0; first < 20; {
		last := min(20, first+1+random.Intn(6))
		write("piece", first, last, StatusOK, last)
		first = last
	}

	var buffer bytes.Buffer
	if status, _, err := wh.ReadHashTree(hash, 0, uint64(len(tree)), &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), tree) {
		t.Fatalf("the hash tree stored is not the one of the file: status %d: %v", status, err)
	}
	if names := testFragmentFiles(t, wh); !slices.Equal(names, []string{hex.EncodeToString(hash) + ".ranges"}) {
		t.Fatalf("files %v after the hash tree is complete", names)
	}

	// A hash tree that is stored whole needs no node. The size of the file is the one stored.
	if complete, status, _ := wh.WriteHashTree(hash, size, 0, tree[:64]); status != StatusOK || !complete {
		t.Fatalf("node of a hash tree that is complete: status %d, complete %t", status, complete)
	}
	if complete, status, _ := wh.WriteHashTree(hash, size+1, 0, tree[:64]); status != StatusErrorFileSize || complete {
		t.Fatalf("node of a hash tree that is complete, another size of the file: status %d, complete %t", status, complete)
	}
	if complete, status, _ := wh.WriteHashTree(hash, size, uint64(len(tree))+64, tree[:64]); status != StatusErrorPartRange || complete {
		t.Fatalf("node after the end of a hash tree that is complete: status %d, complete %t", status, complete)
	}
	testExpectTree(t, "complete", wh, hash, size, uint64(len(tree)), true)
}

// TestWriteFragment checks the fragments of a file that are written in any order. A fragment is stored once the warehouse stores the hash tree of the file whole and the fragment is valid against it.
// The byte ranges stored are the fragments, and the data of a fragment that is stored is read. Once the fragments cover the file, the file is stored whole.
func TestWriteFragment(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(5*testFragmentSize - 100)
	size := uint64(len(data))
	tree := testTree(t, data)

	fragment := func(number int) []byte {
		return data[number*testFragmentSize : min((number+1)*testFragmentSize, len(data))]
	}

	// write stores the fragment with the number and checks the status and the byte ranges stored after it, given as numbers of fragments: the first one and the count.
	write := func(name string, number int, expected int, complete bool, fragments ...uint64) {
		t.Helper()

		completeNow, status, err := wh.WriteFragment(hash, size, uint64(number*testFragmentSize), fragment(number))
		if status != expected || completeNow != complete {
			t.Fatalf("%s: status %d, complete %t: %v", name, status, completeNow, err)
		}

		var ranges []Range
		for n := 0; n < len(fragments); n += 2 {
			ranges = append(ranges, Range{Offset: fragments[n] * testFragmentSize, Size: min(fragments[n+1]*testFragmentSize, size-fragments[n]*testFragmentSize)})
		}
		if _, stored, _ := wh.StoredRanges(hash); !slices.Equal(stored, ranges) {
			t.Fatalf("%s: byte ranges %v, expected %v", name, stored, ranges)
		}
	}

	// read checks that the bytes are read, or that reading them fails with the status.
	read := func(offset, limit uint64, expected int) {
		t.Helper()

		var buffer bytes.Buffer
		status, bytesRead, _ := wh.ReadStored(hash, offset, limit, &buffer)
		if status != expected {
			t.Fatalf("reading %d bytes at %d: status %d, expected %d", limit, offset, status, expected)
		}
		if status == StatusOK && (uint64(bytesRead) != limit || !bytes.Equal(buffer.Bytes(), data[offset:offset+limit])) {
			t.Fatalf("reading %d bytes at %d: %d bytes read, or they differ from the file", limit, offset, bytesRead)
		}
		if status != StatusOK && buffer.Len() != 0 {
			t.Fatalf("reading %d bytes at %d: %d bytes written with the status %d", limit, offset, buffer.Len(), status)
		}
	}

	read(0, 10, StatusFileNotFound)

	// Without the hash tree, and with a hash tree that is not complete, no fragment is stored.
	write("fragment without the hash tree", 3, StatusErrorHashTree, false)
	if _, _, found := wh.StoredRanges(hash); found || len(testFragmentFiles(t, wh)) != 0 {
		t.Fatalf("file found after a fragment without the hash tree")
	}

	if _, status, _ := wh.WriteHashTree(hash, size, 0, tree[:128]); status != StatusOK {
		t.Fatalf("first nodes of the hash tree: status %d", status)
	}
	write("fragment with a part of the hash tree", 3, StatusErrorHashTree, false)

	if complete, status, _ := wh.WriteHashTree(hash, size, 128, tree[128:]); status != StatusOK || !complete {
		t.Fatalf("last nodes of the hash tree: status %d, complete %t", status, complete)
	}

	write("fragment 3", 3, StatusOK, false, 3, 1)
	write("fragment 1", 1, StatusOK, false, 1, 1, 3, 1)
	write("fragment 3 again", 3, StatusOK, false, 1, 1, 3, 1)

	read(testFragmentSize, testFragmentSize, StatusOK)
	read(3*testFragmentSize+5, 1000, StatusOK)
	read(4*testFragmentSize-1, 1, StatusOK)
	read(0, 1, StatusErrorPartRange)
	read(2*testFragmentSize-1, 2, StatusErrorPartRange)
	read(2*testFragmentSize, 1, StatusErrorPartRange)
	read(4*testFragmentSize, 1, StatusErrorPartRange)
	read(testFragmentSize, 0, StatusOK)

	// Data that is not valid as the fragment at the offset is not stored.
	for _, test := range []struct {
		name     string
		fileSize uint64
		offset   uint64
		data     []byte
		expected int
	}{
		{"fragment 2 with a bit flipped", size, 2 * testFragmentSize, func() []byte { other := bytes.Clone(fragment(2)); other[70000] ^= 4; return other }(), StatusErrorHashMismatch},
		{"fragment 1 at the offset of fragment 2", size, 2 * testFragmentSize, fragment(1), StatusErrorHashMismatch},
		{"fragment 4 with a bit flipped", size, 4 * testFragmentSize, func() []byte { other := bytes.Clone(fragment(4)); other[0] ^= 1; return other }(), StatusErrorHashMismatch},
		{"fragment 2 without its last byte", size, 2 * testFragmentSize, fragment(2)[:testFragmentSize-1], StatusErrorPartRange},
		{"fragment 2 with a byte more", size, 2 * testFragmentSize, data[2*testFragmentSize : 3*testFragmentSize+1], StatusErrorPartRange},
		{"fragment 4 with 100 bytes more", size, 4 * testFragmentSize, append(bytes.Clone(fragment(4)), make([]byte, 100)...), StatusErrorPartRange},
		{"data within a fragment", size, 2*testFragmentSize + 1000, data[2*testFragmentSize+1000 : 3*testFragmentSize], StatusErrorPartRange},
		{"data across two fragments", size, 2*testFragmentSize + 1000, data[2*testFragmentSize+1000 : 3*testFragmentSize+1000], StatusErrorPartRange},
		{"no data", size, 2 * testFragmentSize, nil, StatusErrorPartRange},
		{"offset at the end of the file", size, size, nil, StatusErrorPartRange},
		{"offset of a fragment after the file", size, 5 * testFragmentSize, fragment(2), StatusErrorPartRange},
		{"fragment 2 of a file of another size", size + 1, 2 * testFragmentSize, fragment(2), StatusErrorFileSize},
		{"fragment 4 of a file of another size", size + 100, 4 * testFragmentSize, append(bytes.Clone(fragment(4)), make([]byte, 100)...), StatusErrorFileSize},
		{"fragment 4 of a file of one byte less", size - 1, 4 * testFragmentSize, fragment(4)[:testFragmentSize-101], StatusErrorFileSize},
		{"no data of a file of another size", size + 1, 2 * testFragmentSize, nil, StatusErrorFileSize},
	} {
		if complete, status, _ := wh.WriteFragment(hash, test.fileSize, test.offset, test.data); status != test.expected || complete {
			t.Fatalf("%s: status %d, complete %t, expected status %d", test.name, status, complete, test.expected)
		}
		if _, stored, _ := wh.StoredRanges(hash); !slices.Equal(stored, testRanges(testFragmentSize, testFragmentSize, 3*testFragmentSize, testFragmentSize)) {
			t.Fatalf("%s: byte ranges %v", test.name, stored)
		}
	}

	if _, status, _ := wh.WriteFragment(hash[:31], size, 2*testFragmentSize, fragment(2)); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	// The hash tree at its place is cut behind its root node, then deleted: no fragment is stored. The hash tree is written again, and the fragments stored are kept.
	pathTree := wh.hashTreePath(hex.EncodeToString(hash))
	if err := os.Truncate(pathTree, 64); err != nil {
		t.Fatal(err)
	}
	write("fragment with a hash tree that is cut", 2, StatusErrorHashTree, false, 1, 1, 3, 1)

	if err := os.Remove(pathTree); err != nil {
		t.Fatal(err)
	}
	write("fragment after the hash tree was deleted", 2, StatusErrorHashTree, false, 1, 1, 3, 1)
	testExpectTree(t, "hash tree deleted", wh, hash, size, 0, false)

	testWriteTree(t, wh, hash, data)
	if _, stored, _ := wh.StoredRanges(hash); !slices.Equal(stored, testRanges(testFragmentSize, testFragmentSize, 3*testFragmentSize, testFragmentSize)) {
		t.Fatalf("byte ranges %v after the hash tree was written again", stored)
	}

	// The warehouse is opened again: the fragments are kept.
	wh, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}

	write("fragment 2, which touches the fragments 1 and 3", 2, StatusOK, false, 1, 3)
	read(testFragmentSize+7, 3*testFragmentSize-7, StatusOK)
	write("last fragment", 4, StatusOK, false, 1, 4)
	read(4*testFragmentSize, testFragmentSize-100, StatusOK)
	read(4*testFragmentSize, testFragmentSize-99, StatusErrorPartRange)

	if _, _, status, _ := wh.FileExists(hash); status != StatusFileNotFound {
		t.Fatalf("file stored whole before its last fragment: status %d", status)
	}

	// The fragment that completes the file: the file is stored whole with its hash tree, and its fragments are gone.
	write("fragment 0", 0, StatusOK, true, 0, 5)

	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != size {
		t.Fatalf("file not stored whole after its last fragment: status %d, size %d", status, fileSize)
	}
	testExpectTree(t, "file stored whole", wh, hash, size, uint64(len(tree)), true)
	if names := testFragmentFiles(t, wh); len(names) != 0 {
		t.Fatalf("files %v of fragments after the file is stored whole", names)
	}

	var buffer bytes.Buffer
	if status, _, _ := wh.ReadFile(hash, 0, 0, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data) {
		t.Fatalf("the file stored whole differs from the data of the fragments: status %d", status)
	}
	read(100, 3*testFragmentSize, StatusOK)

	// A file that is stored whole needs no fragment.
	write("fragment of a file that is stored whole", 2, StatusOK, true, 0, 5)

	// The size of a file that is stored whole is the size of that file.
	if complete, status, _ := wh.WriteFragment(hash, size+1, 2*testFragmentSize, fragment(2)); status != StatusErrorFileSize || complete {
		t.Fatalf("fragment of a file that is stored whole, another size of the file: status %d, complete %t", status, complete)
	}
	if complete, status, _ := wh.WriteHashTree(hash, size+1, 0, tree[:64]); status != StatusErrorFileSize || complete {
		t.Fatalf("node of a file that is stored whole, another size of the file: status %d, complete %t", status, complete)
	}
	if complete, status, _ := wh.WriteHashTree(hash, size, 0, tree[:64]); status != StatusOK || !complete {
		t.Fatalf("node of a file that is stored whole: status %d, complete %t", status, complete)
	}
}

// TestWriteFragmentOne checks files of one fragment: the fragment is checked against the file hash, without a hash tree, and the file is stored whole with it.
func TestWriteFragmentOne(t *testing.T) {
	wh := testWarehouse(t)

	for _, size := range []int{1, 1000, testFragmentSize - 1, testFragmentSize} {
		data, hash := testData(size)
		_, hashOther := testData(size)

		other := bytes.Clone(data)
		other[size/2] ^= 0x20

		for _, test := range []struct {
			name     string
			hash     []byte
			data     []byte
			expected int
		}{
			{"with a bit flipped", hash, other, StatusErrorHashMismatch},
			{"under the hash of another file", hashOther, data, StatusErrorHashMismatch},
			{"without its last byte", hash, data[:size-1], StatusErrorPartRange},
			{"with a byte more", hash, append(bytes.Clone(data), 0), StatusErrorPartRange},
		} {
			if complete, status, _ := wh.WriteFragment(test.hash, uint64(size), 0, test.data); status != test.expected || complete {
				t.Fatalf("file of %d bytes %s: status %d, complete %t", size, test.name, status, complete)
			}
			if _, _, found := wh.StoredRanges(test.hash); found || len(testFragmentFiles(t, wh)) != 0 {
				t.Fatalf("file of %d bytes %s: data of the file found", size, test.name)
			}
		}

		if complete, status, err := wh.WriteFragment(hash, uint64(size), 0, data); status != StatusOK || !complete {
			t.Fatalf("file of %d bytes: status %d, complete %t: %v", size, status, complete, err)
		}
		if fileSize, ranges, found := wh.StoredRanges(hash); !found || fileSize != uint64(size) || !slices.Equal(ranges, testRanges(0, uint64(size))) {
			t.Fatalf("file of %d bytes: file size %d with the byte ranges %v", size, fileSize, ranges)
		}
		if _, _, status, _ := wh.FileExists(hash); status != StatusOK || len(testFragmentFiles(t, wh)) != 0 {
			t.Fatalf("file of %d bytes is not stored whole: status %d", size, status)
		}
		testExpectTree(t, "file of one fragment", wh, hash, uint64(size), 0, false)
	}

	// A file without data has no fragment.
	_, hashEmpty := testData(0)
	if _, status, _ := wh.WriteFragment(hashEmpty, 0, 0, nil); status != StatusErrorPartRange {
		t.Fatalf("fragment of a file without data: status %d", status)
	}
}

// TestCompleteFragments checks a file whose fragments cover it and that was not moved to the files stored whole: CompleteFragments moves it, and until then its data is read from the fragments.
func TestCompleteFragments(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(2*testFragmentSize + 5000)
	size := uint64(len(data))
	_, unknown := testData(10)

	if complete, status, _ := wh.CompleteFragments(unknown); status != StatusFileNotFound || complete {
		t.Fatalf("file without fragments: status %d, complete %t", status, complete)
	}
	if _, status, _ := wh.CompleteFragments(hash[:31]); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	testWriteTree(t, wh, hash, data)
	if complete, status, _ := wh.CompleteFragments(hash); status != StatusOK || complete {
		t.Fatalf("file with its hash tree and no fragment: status %d, complete %t", status, complete)
	}

	for _, offset := range []uint64{0, testFragmentSize} {
		if _, status, _ := wh.WriteFragment(hash, size, offset, data[offset:offset+testFragmentSize]); status != StatusOK {
			t.Fatalf("fragment at %d: status %d", offset, status)
		}
	}
	if complete, status, _ := wh.CompleteFragments(hash); status != StatusOK || complete {
		t.Fatalf("fragments that do not cover the file: status %d, complete %t", status, complete)
	}

	// The byte ranges state the whole file, as after a fragment that completed the file and a move that failed.
	pathData := filepath.Join(wh.Directory, "_Fragments", hex.EncodeToString(hash))
	file, err := os.OpenFile(pathData, os.O_WRONLY, 0666)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteAt(data[2*testFragmentSize:], 2*testFragmentSize)
	file.Close()
	if err = writeRanges(pathData+".ranges", size, testRanges(0, size)); err != nil {
		t.Fatal(err)
	}

	var buffer bytes.Buffer
	if status, _, _ := wh.ReadStored(hash, 2*testFragmentSize-10, 5010, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data[2*testFragmentSize-10:]) {
		t.Fatalf("reading from fragments that cover the file: status %d", status)
	}
	if _, _, status, _ := wh.FileExists(hash); status != StatusFileNotFound {
		t.Fatalf("file stored whole before CompleteFragments: status %d", status)
	}

	if complete, status, err := wh.CompleteFragments(hash); status != StatusOK || !complete {
		t.Fatalf("fragments that cover the file: status %d, complete %t: %v", status, complete, err)
	}
	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != size {
		t.Fatalf("file not stored whole after CompleteFragments: status %d", status)
	}
	if names := testFragmentFiles(t, wh); len(names) != 0 {
		t.Fatalf("files %v of fragments after CompleteFragments", names)
	}
	if complete, status, _ := wh.CompleteFragments(hash); status != StatusOK || !complete {
		t.Fatalf("file that is stored whole: status %d, complete %t", status, complete)
	}

	buffer.Reset()
	if status, _, _ := wh.ReadStored(hash, 0, size, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data) {
		t.Fatalf("reading the file stored whole: status %d", status)
	}
}

// TestDeleteFragments checks that the fragments of a file are deleted with its hash tree, of that file only. The hash tree of a file that is stored whole stays.
// A file that is deleted is deleted with its hash tree and its fragments, and DeleteWarehouse deletes all files, fragments and hash trees.
func TestDeleteFragments(t *testing.T) {
	wh := testWarehouse(t)
	data1, hash1 := testData(3 * testFragmentSize)
	data2, hash2 := testData(3 * testFragmentSize)
	data3, hash3 := testData(3 * testFragmentSize)
	data4, hash4 := testData(3 * testFragmentSize)

	// File 1 with its hash tree and a fragment, file 2 with the first node of its hash tree, file 3 stored whole, file 4 with its hash tree and a fragment.
	testWriteTree(t, wh, hash1, data1)
	wh.WriteFragment(hash1, 3*testFragmentSize, testFragmentSize, data1[testFragmentSize:2*testFragmentSize])
	if _, status, _ := wh.WriteHashTree(hash2, 3*testFragmentSize, 0, testTree(t, data2)[:64]); status != StatusOK {
		t.Fatalf("first node of a hash tree: status %d", status)
	}
	if _, status, _ := wh.CreateFile(bytes.NewReader(data3)); status != StatusOK {
		t.Fatalf("creating a file: status %d", status)
	}
	testWriteTree(t, wh, hash4, data4)
	wh.WriteFragment(hash4, 3*testFragmentSize, 0, data4[:testFragmentSize])

	if count := testFilesOnDisk(t, wh.Directory); count != 3+2+2+3 {
		t.Fatalf("%d files in the warehouse", count)
	}

	if status, _ := wh.DeleteFragments(hash3); status != StatusFileNotFound {
		t.Fatalf("deleting the fragments of a file stored whole: status %d", status)
	}
	testExpectTree(t, "file stored whole", wh, hash3, 3*testFragmentSize, 128, true)
	if status, _ := wh.DeleteFragments(hash1[:31]); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	for _, hash := range [][]byte{hash1, hash2} {
		if status, err := wh.DeleteFragments(hash); status != StatusOK {
			t.Fatalf("deleting fragments: status %d: %v", status, err)
		}
		if _, _, found := wh.StoredRanges(hash); found {
			t.Fatalf("data of the file found after its fragments were deleted")
		}
		testExpectTree(t, "fragments deleted", wh, hash, 0, 0, false)
		if status, _ := wh.DeleteFragments(hash); status != StatusFileNotFound {
			t.Fatalf("deleting fragments a second time: status %d", status)
		}
	}

	if _, ranges, found := wh.StoredRanges(hash4); !found || !slices.Equal(ranges, testRanges(0, testFragmentSize)) {
		t.Fatalf("fragments of the other file: %v", ranges)
	}
	testExpectTree(t, "other file", wh, hash4, 3*testFragmentSize, 128, true)
	if count := testFilesOnDisk(t, wh.Directory); count != 2+3 {
		t.Fatalf("%d files in the warehouse after the fragments of two files were deleted", count)
	}

	// Before the fragments of file 4 are deleted, it is not written with another size. After the fragments were deleted, a file may be written with another size.
	if _, status, _ := wh.WriteHashTree(hash4, 3*testFragmentSize-1, 0, testTree(t, data4)[:64]); status != StatusErrorFileSize {
		t.Fatalf("hash tree of a file with fragments, another size of the file: status %d", status)
	}
	if _, status, _ := wh.WriteHashTree(hash1, 3*testFragmentSize-1, 0, testTree(t, data1[:3*testFragmentSize-1])[:64]); status != StatusErrorHashMismatch {
		t.Fatalf("hash tree of another file after the fragments were deleted: status %d", status)
	}

	// File 4 is stored whole next to its fragment. The fragments are deleted: the file and its hash tree stay.
	if _, status, _ := wh.CreateFile(bytes.NewReader(data4)); status != StatusOK {
		t.Fatalf("creating a file: status %d", status)
	}
	if status, err := wh.DeleteFragments(hash4); status != StatusOK {
		t.Fatalf("deleting the fragments of a file that is stored whole as well: status %d: %v", status, err)
	}
	testExpectTree(t, "file stored whole after its fragments were deleted", wh, hash4, 3*testFragmentSize, 128, true)

	// File 1 is stored whole next to a fragment of it. The file is deleted: nothing of it is left.
	testWriteTree(t, wh, hash1, data1)
	wh.WriteFragment(hash1, 3*testFragmentSize, 0, data1[:testFragmentSize])
	if _, status, _ := wh.CreateFile(bytes.NewReader(data1)); status != StatusOK {
		t.Fatalf("creating a file: status %d", status)
	}
	if status, err := wh.DeleteFile(hash1); status != StatusOK {
		t.Fatalf("deleting a file: status %d: %v", status, err)
	}
	if _, _, found := wh.StoredRanges(hash1); found {
		t.Fatalf("data of the file found after it was deleted")
	}
	if count := testFilesOnDisk(t, wh.Directory); count != 2+2 {
		t.Fatalf("%d files in the warehouse after a file was deleted, expected the 2 files stored whole and their hash trees", count)
	}

	// Fragments of two files, a file that is not one of fragments, and the files stored whole: the warehouse is deleted.
	testWriteTree(t, wh, hash1, data1)
	wh.WriteFragment(hash1, 3*testFragmentSize, 0, data1[:testFragmentSize])
	testWriteTree(t, wh, hash2, data2)
	os.WriteFile(filepath.Join(wh.Directory, "_Fragments", "other"), make([]byte, 10), 0666)

	if err := wh.DeleteWarehouse(); err != nil {
		t.Fatal(err)
	}
	for _, hash := range [][]byte{hash1, hash2, hash3, hash4} {
		if _, _, found := wh.StoredRanges(hash); found {
			t.Fatalf("data of file %x found after the warehouse was deleted", hash)
		}
	}
	if count := testFilesOnDisk(t, wh.Directory); count != 0 {
		t.Fatalf("%d files after the warehouse was deleted", count)
	}

	// A file of byte ranges that is not a size and byte ranges of 16 bytes each: no data of the file is found, and neither a fragment nor a node is written.
	small, hashSmall := testData(1000)
	pathRanges := filepath.Join(wh.Directory, "_Fragments", hex.EncodeToString(hashSmall)+".ranges")
	os.MkdirAll(filepath.Dir(pathRanges), 0777)

	large, hashLarge := testData(3 * testFragmentSize)
	pathRangesLarge := filepath.Join(wh.Directory, "_Fragments", hex.EncodeToString(hashLarge)+".ranges")

	for _, size := range []int{0, 7, 8 + 15, 8 + 17} {
		if err := os.WriteFile(pathRanges, make([]byte, size), 0666); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pathRangesLarge, make([]byte, size), 0666); err != nil {
			t.Fatal(err)
		}
		if _, status, _ := wh.WriteHashTree(hashLarge, uint64(len(large)), 0, testTree(t, large)[:64]); status != StatusErrorReadFile {
			t.Errorf("file of byte ranges of %d bytes: node written with the status %d, expected %d", size, status, StatusErrorReadFile)
		}
		if info, err := os.Stat(pathRangesLarge); err != nil || info.Size() != int64(size) {
			t.Errorf("file of byte ranges of %d bytes: the file changed with the node: %v", size, err)
		}
		if _, _, found := wh.StoredRanges(hashSmall); found {
			t.Errorf("file of byte ranges of %d bytes: data of the file found", size)
		}
		if _, status, _ := wh.WriteFragment(hashSmall, 1000, 0, small); status != StatusErrorReadFile {
			t.Errorf("file of byte ranges of %d bytes: fragment written with the status %d, expected %d", size, status, StatusErrorReadFile)
		}
		var buffer bytes.Buffer
		if status, _, _ := wh.ReadStored(hashSmall, 0, 10, &buffer); status != StatusFileNotFound {
			t.Errorf("file of byte ranges of %d bytes: data read with the status %d, expected %d", size, status, StatusFileNotFound)
		}
	}

	// A file without data is stored whole and has no byte range.
	empty, status, _ := wh.CreateFile(bytes.NewReader(nil))
	if status != StatusOK {
		t.Fatalf("creating a file without data: status %d", status)
	}
	if fileSize, ranges, found := wh.StoredRanges(empty); !found || fileSize != 0 || len(ranges) != 0 {
		t.Fatalf("file without data: found %t, file size %d, byte ranges %v", found, fileSize, ranges)
	}
}

// testHoldWriter is a writer that waits in each Write for the release. It reports each Write on written first.
type testHoldWriter struct {
	buffer  bytes.Buffer
	written chan struct{}
	release chan struct{}
}

func (writer *testHoldWriter) Write(data []byte) (n int, err error) {
	writer.written <- struct{}{}
	<-writer.release

	return writer.buffer.Write(data)
}

// TestReadStoredComplete checks a file that is completed while its fragments are read: the fragment that completes the file moves it to the files stored whole
// while the reader waits to output data, and the reader then reads the rest from the file stored whole.
func TestReadStoredComplete(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(4*testFragmentSize + 777)
	size := uint64(len(data))

	testWriteTree(t, wh, hash, data)
	for _, offset := range []uint64{0, testFragmentSize, 2 * testFragmentSize, 4 * testFragmentSize} {
		if _, status, err := wh.WriteFragment(hash, size, offset, data[offset:min(offset+testFragmentSize, size)]); status != StatusOK {
			t.Fatalf("fragment at %d: status %d: %v", offset, status, err)
		}
	}

	// The reader reads the first three fragments but their last 100 bytes. Each piece it outputs is at most a fragment.
	const limit = 3*testFragmentSize - 100
	writer := &testHoldWriter{written: make(chan struct{}), release: make(chan struct{})}

	type result struct {
		status    int
		bytesRead int64
		err       error
	}
	done := make(chan result, 1)
	go func() {
		status, bytesRead, err := wh.ReadStored(hash, 0, limit, writer)
		done <- result{status, bytesRead, err}
	}()

	wait := func(name string, signal <-chan struct{}) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the reader did not output data", name)
		}
	}

	// The reader waits with the first piece. The fragment that is missing completes the file.
	wait("first piece", writer.written)

	if complete, status, err := wh.WriteFragment(hash, size, 3*testFragmentSize, data[3*testFragmentSize:4*testFragmentSize]); status != StatusOK || !complete {
		t.Fatalf("fragment that completes the file while it is read: status %d, complete %t: %v", status, complete, err)
	}
	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != size {
		t.Fatalf("file not stored whole after its last fragment: status %d", status)
	}
	if names := testFragmentFiles(t, wh); len(names) != 0 {
		t.Fatalf("files %v of fragments after the last fragment", names)
	}

	// The reader outputs the first piece, and the rest of the data from the file stored whole.
	writer.release <- struct{}{}
	for pieces := 1; ; pieces++ {
		select {
		case <-writer.written:
			writer.release <- struct{}{}
			continue
		case read := <-done:
			if read.status != StatusOK || read.bytesRead != limit || !bytes.Equal(writer.buffer.Bytes(), data[:limit]) {
				t.Fatalf("reading a file that is completed: status %d, %d bytes read, %d bytes output: %v", read.status, read.bytesRead, writer.buffer.Len(), read.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("the reader did not return after %d pieces", pieces)
		}
		break
	}
}

// TestReadStoredPieces checks that the data of fragments is output in pieces of at most a fragment, and that the pieces are the data read.
func TestReadStoredPieces(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(4*testFragmentSize + 777)
	size := uint64(len(data))

	testWriteTree(t, wh, hash, data)
	for _, offset := range []uint64{testFragmentSize, 2 * testFragmentSize, 3 * testFragmentSize} {
		if _, status, err := wh.WriteFragment(hash, size, offset, data[offset:offset+testFragmentSize]); status != StatusOK {
			t.Fatalf("fragment at %d: status %d: %v", offset, status, err)
		}
	}

	for _, read := range [][2]uint64{{testFragmentSize, 3 * testFragmentSize}, {testFragmentSize + 5, 3*testFragmentSize - 5}, {2*testFragmentSize - 1, testFragmentSize + 2}, {3 * testFragmentSize, 1}, {testFragmentSize + 100, testFragmentSize}} {
		offset, limit := read[0], read[1]

		writer := &testPieceWriter{}
		status, bytesRead, err := wh.ReadStored(hash, offset, limit, writer)
		if status != StatusOK || uint64(bytesRead) != limit || !bytes.Equal(writer.buffer.Bytes(), data[offset:offset+limit]) {
			t.Fatalf("reading %d bytes at %d: status %d, %d bytes read: %v", limit, offset, status, bytesRead, err)
		}
		if expected := int((limit + testFragmentSize - 1) / testFragmentSize); writer.pieces != expected || writer.largest > testFragmentSize {
			t.Fatalf("reading %d bytes at %d: %d pieces, the largest of %d bytes, expected %d pieces", limit, offset, writer.pieces, writer.largest, expected)
		}
	}

	// A writer that fails ends the reading.
	failing := &testPieceWriter{fail: 2}
	if status, bytesRead, err := wh.ReadStored(hash, testFragmentSize, 3*testFragmentSize, failing); status != StatusErrorReadFile || bytesRead != testFragmentSize || err == nil {
		t.Fatalf("writer that fails at its second piece: status %d, %d bytes read: %v", status, bytesRead, err)
	}

	// A file with the data of the fragments that ends before the bytes listed: the bytes before its end are output.
	if err := os.Truncate(filepath.Join(wh.Directory, "_Fragments", hex.EncodeToString(hash)), 2*testFragmentSize+10); err != nil {
		t.Fatal(err)
	}
	short := &testPieceWriter{}
	if status, bytesRead, err := wh.ReadStored(hash, testFragmentSize, 3*testFragmentSize, short); status != StatusErrorReadFile || bytesRead != testFragmentSize || err == nil {
		t.Fatalf("file of the fragments that ends early: status %d, %d bytes read: %v", status, bytesRead, err)
	}
}

// testPieceWriter counts the pieces written to it. With fail it fails at the piece of that number, counted from 1.
type testPieceWriter struct {
	buffer  bytes.Buffer
	pieces  int
	largest int
	fail    int
}

func (writer *testPieceWriter) Write(data []byte) (n int, err error) {
	writer.pieces++
	writer.largest = max(writer.largest, len(data))

	if writer.pieces == writer.fail {
		return 0, errors.New("writer fails")
	}

	return writer.buffer.Write(data)
}

// TestReadFragmentsLock checks that the file with the data of the fragments is read while the lock of the fragments is held: a fragment that completes the file moves it under that lock.
func TestReadFragmentsLock(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(2*testFragmentSize + 10)

	testWriteTree(t, wh, hash, data)
	if _, status, err := wh.WriteFragment(hash, uint64(len(data)), 0, data[:testFragmentSize]); status != StatusOK {
		t.Fatalf("fragment: status %d: %v", status, err)
	}

	piece := make([]byte, 1000)
	done := make(chan int, 1)

	wh.fragmentsMutex.Lock()
	go func() {
		status, _ := wh.readFragments(hex.EncodeToString(hash), 500, piece)
		done <- status
	}()

	select {
	case <-done:
		wh.fragmentsMutex.Unlock()
		t.Fatalf("file of the fragments read while the lock of the fragments is held")
	case <-time.After(100 * time.Millisecond):
	}
	wh.fragmentsMutex.Unlock()

	select {
	case status := <-done:
		if status != StatusOK || !bytes.Equal(piece, data[500:1500]) {
			t.Fatalf("reading the file of the fragments: status %d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("file of the fragments not read after the lock is released")
	}

	if status, _ := wh.readFragments(hex.EncodeToString(data[:32]), 0, piece); status != StatusFileNotFound {
		t.Fatalf("file without fragments: status %d", status)
	}
}

// TestReadFragmentsOpen checks the status of reading the data of fragments whose file is not opened: StatusFileNotFound if there is no such file, and StatusErrorOpenFile with the error for any other error.
func TestReadFragmentsOpen(t *testing.T) {
	wh := testWarehouse(t)
	piece := make([]byte, 1)

	if status, err := wh.readFragments(strings.Repeat("a", 64), 0, piece); status != StatusFileNotFound || !os.IsNotExist(err) {
		t.Fatalf("file that does not exist: status %d: %v", status, err)
	}

	// A file name with a zero byte is not valid: the open returns an error other than not found.
	if status, err := wh.readFragments(strings.Repeat("a", 63)+"\x00", 0, piece); status != StatusErrorOpenFile || err == nil || os.IsNotExist(err) {
		t.Fatalf("file name that is not valid: status %d: %v", status, err)
	}
}
