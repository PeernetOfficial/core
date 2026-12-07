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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"lukechampine.com/blake3"
)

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

// TestRangesAdd checks the byte ranges stored after a part is added: in ascending order, and ranges that overlap or touch are one.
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

// TestWritePart checks the parts of a file: the byte ranges stored after each part, the data that is read, and that the file is stored whole once its parts cover it.
func TestWritePart(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(300000)
	size := uint64(len(data))

	if _, _, found := wh.StoredRanges(hash); found {
		t.Fatalf("data of the file found before a part is written")
	}

	// write stores the bytes of the file from the offset on and checks the byte ranges stored after it.
	write := func(offset, count uint64, expected ...uint64) {
		t.Helper()

		complete, status, err := wh.WritePart(hash, size, offset, data[offset:offset+count])
		if status != StatusOK || complete {
			t.Fatalf("part at %d: status %d, complete %t: %v", offset, status, complete, err)
		}

		fileSize, ranges, found := wh.StoredRanges(hash)
		if !found || fileSize != size || !slices.Equal(ranges, testRanges(expected...)) {
			t.Fatalf("part at %d: file size %d with the byte ranges %v, expected %d with %v", offset, fileSize, ranges, size, testRanges(expected...))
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

	write(1000, 4000, 1000, 4000)
	write(200000, 1000, 1000, 4000, 200000, 1000)
	write(3000, 500, 1000, 4000, 200000, 1000)            // inside a part
	write(4500, 1500, 1000, 5000, 200000, 1000)           // overlaps the end of a part
	write(199999, 1, 1000, 5000, 199999, 1001)            // touches the start of a part
	write(299999, 1, 1000, 5000, 199999, 1001, 299999, 1) // last byte of the file

	read(1000, 5000, StatusOK)
	read(1000, 1, StatusOK)
	read(5999, 1, StatusOK)
	read(2000, 3000, StatusOK)
	read(199999, 1001, StatusOK)
	read(299999, 1, StatusOK)
	read(3000, 0, StatusOK)
	read(6000, 0, StatusOK)                  // no byte to read
	read(999, 2, StatusErrorPartRange)       // starts before a part
	read(5999, 2, StatusErrorPartRange)      // ends after a part
	read(6000, 1, StatusErrorPartRange)      // between the parts
	read(0, 1, StatusErrorPartRange)         // start of the file
	read(1000, 199001, StatusErrorPartRange) // across two parts
	read(299999, 2, StatusErrorPartRange)    // beyond the end of the file
	read(300000, 1, StatusErrorPartRange)

	// The file is not among the files stored whole, and the files of the warehouse do not list it.
	if _, _, status, _ := wh.FileExists(hash); status != StatusFileNotFound {
		t.Fatalf("file stored whole while parts are missing: status %d", status)
	}
	wh.IterateFiles(func(Hash []byte, Size int64) bool {
		t.Errorf("file %x listed while only parts are stored", Hash)
		return true
	})

	// The parts are kept by a warehouse that is opened again.
	again, err := Init(wh.Directory)
	if err != nil {
		t.Fatal(err)
	}
	if fileSize, ranges, found := again.StoredRanges(hash); !found || fileSize != size || !slices.Equal(ranges, testRanges(1000, 5000, 199999, 1001, 299999, 1)) {
		t.Fatalf("warehouse opened again: file size %d with the byte ranges %v", fileSize, ranges)
	}

	// The last parts. The file is then stored whole, with its hash tree, and the parts are gone.
	write(0, 1000, 0, 6000, 199999, 1001, 299999, 1)
	write(201000, 98999, 0, 6000, 199999, 100001)

	if complete, status, err := wh.WritePart(hash, size, 6000, data[6000:199999]); status != StatusOK || !complete {
		t.Fatalf("last part: status %d, complete %t: %v", status, complete, err)
	}

	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != size {
		t.Fatalf("file not stored whole after the last part: status %d, size %d", status, fileSize)
	}
	if fileSize, treeSize, found := wh.HashTreeStored(hash); !found || fileSize != size || treeSize != 64 {
		t.Fatalf("hash tree of the file after the last part: found %t, file size %d, size %d", found, fileSize, treeSize)
	}
	if entries, _ := os.ReadDir(filepath.Join(wh.Directory, "_Parts")); len(entries) != 0 {
		t.Fatalf("%d files of parts after the last part, expected none", len(entries))
	}
	if fileSize, ranges, found := wh.StoredRanges(hash); !found || fileSize != size || !slices.Equal(ranges, testRanges(0, size)) {
		t.Fatalf("file stored whole: file size %d with the byte ranges %v", fileSize, ranges)
	}

	var buffer bytes.Buffer
	if status, _, _ := wh.ReadFile(hash, 0, 0, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data) {
		t.Fatalf("the file stored whole differs from the data of the parts: status %d", status)
	}
	read(0, size, StatusOK)
	read(150000, 60000, StatusOK)
	read(299999, 2, StatusErrorPartRange)

	// A part of a file that is stored whole is not stored.
	if complete, status, _ := wh.WritePart(hash, size, 10, data[10:20]); status != StatusOK || !complete {
		t.Fatalf("part of a file stored whole: status %d, complete %t", status, complete)
	}
	if complete, status, _ := wh.CompleteParts(hash); status != StatusOK || !complete {
		t.Fatalf("CompleteParts of a file stored whole: status %d, complete %t", status, complete)
	}
	if entries, _ := os.ReadDir(filepath.Join(wh.Directory, "_Parts")); len(entries) != 0 {
		t.Fatalf("%d files of parts after a part of a file stored whole, expected none", len(entries))
	}
}

// TestWritePartInvalid checks the parts that are not stored, and a file whose data does not match its hash once its parts cover it: all its parts are deleted.
func TestWritePartInvalid(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(1000)

	for _, test := range []struct {
		name           string
		hash           []byte
		fileSize       uint64
		offset         uint64
		data           []byte
		expectedStatus int
	}{
		{"hash of 31 bytes", hash[:31], 1000, 0, data[:10], StatusInvalidHash},
		{"no data", hash, 1000, 0, nil, StatusErrorPartRange},
		{"offset at the end of the file", hash, 1000, 1000, data[:1], StatusErrorPartRange},
		{"offset beyond the end of the file", hash, 1000, 5000, data[:1], StatusErrorPartRange},
		{"one byte beyond the end of the file", hash, 1000, 991, data[:10], StatusErrorPartRange},
		{"file of size 0", hash, 0, 0, data[:1], StatusErrorPartRange},
		{"largest offset", hash, 1000, 1<<64 - 1, data[:10], StatusErrorPartRange},
		{"largest file size and offset", hash, 1<<64 - 1, 1<<64 - 5, data[:10], StatusErrorPartRange},
	} {
		if complete, status, _ := wh.WritePart(test.hash, test.fileSize, test.offset, test.data); status != test.expectedStatus || complete {
			t.Errorf("%s: status %d, complete %t, expected status %d", test.name, status, complete, test.expectedStatus)
		}
	}

	if _, _, found := wh.StoredRanges(hash); found {
		t.Fatalf("data of the file found after parts that are not valid")
	}
	if _, _, found := wh.StoredRanges(hash[:31]); found {
		t.Fatalf("data of a file with a hash of 31 bytes found")
	}

	// The size of the file is the one of the first part.
	if _, status, _ := wh.WritePart(hash, 1000, 100, data[100:200]); status != StatusOK {
		t.Fatalf("first part: status %d", status)
	}
	for _, fileSize := range []uint64{999, 1001, 5000} {
		if _, status, _ := wh.WritePart(hash, fileSize, 300, data[300:400]); status != StatusErrorPartRange {
			t.Errorf("part with the file size %d: status %d, expected %d", fileSize, status, StatusErrorPartRange)
		}
	}
	if _, ranges, _ := wh.StoredRanges(hash); !slices.Equal(ranges, testRanges(100, 100)) {
		t.Fatalf("byte ranges %v after parts with another file size", ranges)
	}

	// Parts that cover the file with one byte that differs: the data does not match the hash, and all parts are deleted.
	changed := slices.Clone(data)
	changed[500] ^= 1

	if _, status, _ := wh.WritePart(hash, 1000, 0, changed[:100]); status != StatusOK {
		t.Fatalf("part at 0: status %d", status)
	}
	if complete, status, _ := wh.WritePart(hash, 1000, 200, changed[200:]); status != StatusErrorHashMismatch || complete {
		t.Fatalf("last part of data that differs: status %d, complete %t, expected status %d", status, complete, StatusErrorHashMismatch)
	}
	if _, _, found := wh.StoredRanges(hash); found {
		t.Fatalf("data of the file found after it did not match the hash")
	}
	if _, _, status, _ := wh.FileExists(hash); status != StatusFileNotFound {
		t.Fatalf("file stored whole with data that does not match the hash: status %d", status)
	}
	if entries, _ := os.ReadDir(filepath.Join(wh.Directory, "_Parts")); len(entries) != 0 {
		t.Fatalf("%d files of parts after the data did not match the hash, expected none", len(entries))
	}

	// The same parts with the data of the file: the file is stored whole with its last byte. It is below the size from which a file has a hash tree.
	if _, status, _ := wh.WritePart(hash, 1000, 0, data[:500]); status != StatusOK {
		t.Fatalf("part at 0: status %d", status)
	}
	if complete, status, err := wh.WritePart(hash, 1000, 500, data[500:999]); status != StatusOK || complete {
		t.Fatalf("part up to the last byte: status %d, complete %t: %v", status, complete, err)
	}
	if _, ranges, _ := wh.StoredRanges(hash); !slices.Equal(ranges, testRanges(0, 999)) {
		t.Fatalf("byte ranges %v without the last byte", ranges)
	}
	if complete, status, err := wh.WritePart(hash, 1000, 999, data[999:]); status != StatusOK || !complete {
		t.Fatalf("last byte: status %d, complete %t: %v", status, complete, err)
	}
	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != 1000 {
		t.Fatalf("file not stored whole: status %d", status)
	}
}

// TestCompleteParts checks a file whose parts cover it and that was not moved to the files stored whole: CompleteParts moves it, and until then its data is read from the parts.
func TestCompleteParts(t *testing.T) {
	wh := testWarehouse(t)
	data, hash := testData(5000)
	_, unknown := testData(10)

	if complete, status, _ := wh.CompleteParts(unknown); status != StatusFileNotFound || complete {
		t.Fatalf("file without parts: status %d, complete %t", status, complete)
	}
	if _, status, _ := wh.CompleteParts(hash[:31]); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	if _, status, _ := wh.WritePart(hash, 5000, 0, data[:4000]); status != StatusOK {
		t.Fatalf("first part: status %d", status)
	}
	if complete, status, _ := wh.CompleteParts(hash); status != StatusOK || complete {
		t.Fatalf("parts that do not cover the file: status %d, complete %t", status, complete)
	}

	// The byte ranges state the whole file, as after a part that completed the file and a move that failed.
	pathData := filepath.Join(wh.Directory, "_Parts", hex.EncodeToString(hash))
	file, err := os.OpenFile(pathData, os.O_WRONLY, 0666)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteAt(data[4000:], 4000)
	file.Close()
	if err = writeRanges(pathData+".ranges", 5000, testRanges(0, 5000)); err != nil {
		t.Fatal(err)
	}

	var buffer bytes.Buffer
	if status, _, _ := wh.ReadStored(hash, 3000, 2000, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data[3000:]) {
		t.Fatalf("reading from parts that cover the file: status %d", status)
	}
	if _, _, status, _ := wh.FileExists(hash); status != StatusFileNotFound {
		t.Fatalf("file stored whole before CompleteParts: status %d", status)
	}

	if complete, status, err := wh.CompleteParts(hash); status != StatusOK || !complete {
		t.Fatalf("parts that cover the file: status %d, complete %t: %v", status, complete, err)
	}
	if _, fileSize, status, _ := wh.FileExists(hash); status != StatusOK || fileSize != 5000 {
		t.Fatalf("file not stored whole after CompleteParts: status %d", status)
	}

	buffer.Reset()
	if status, _, _ := wh.ReadStored(hash, 0, 5000, &buffer); status != StatusOK || !bytes.Equal(buffer.Bytes(), data) {
		t.Fatalf("reading the file stored whole: status %d", status)
	}
}

// TestDeleteParts checks that the parts of a file are deleted, of that file only, and that DeleteWarehouse deletes all parts.
func TestDeleteParts(t *testing.T) {
	wh := testWarehouse(t)
	data1, hash1 := testData(1000)
	data2, hash2 := testData(1000)
	data3, hash3 := testData(1000)

	wh.WritePart(hash1, 1000, 0, data1[:100])
	wh.WritePart(hash2, 1000, 500, data2[500:600])
	if _, status, _ := wh.CreateFile(bytes.NewReader(data3)); status != StatusOK {
		t.Fatalf("creating a file: status %d", status)
	}

	if status, _ := wh.DeleteParts(hash3); status != StatusFileNotFound {
		t.Fatalf("deleting the parts of a file stored whole: status %d", status)
	}
	if status, _ := wh.DeleteParts(hash1[:31]); status != StatusInvalidHash {
		t.Fatalf("hash of 31 bytes: status %d", status)
	}

	if status, err := wh.DeleteParts(hash1); status != StatusOK {
		t.Fatalf("deleting parts: status %d: %v", status, err)
	}
	if _, _, found := wh.StoredRanges(hash1); found {
		t.Fatalf("data of the file found after its parts were deleted")
	}
	if status, _ := wh.DeleteParts(hash1); status != StatusFileNotFound {
		t.Fatalf("deleting parts a second time: status %d", status)
	}
	if _, ranges, found := wh.StoredRanges(hash2); !found || !slices.Equal(ranges, testRanges(500, 100)) {
		t.Fatalf("parts of the other file: %v", ranges)
	}
	if entries, _ := os.ReadDir(filepath.Join(wh.Directory, "_Parts")); len(entries) != 2 {
		t.Fatalf("%d files of parts, expected the 2 of the other file", len(entries))
	}

	// After the parts were deleted, a part may be written with another file size.
	if _, status, _ := wh.WritePart(hash1, 2000, 1500, data1[:100]); status != StatusOK {
		t.Fatalf("part after the parts were deleted: status %d", status)
	}

	if err := wh.DeleteWarehouse(); err != nil {
		t.Fatal(err)
	}
	for _, hash := range [][]byte{hash1, hash2, hash3} {
		if _, _, found := wh.StoredRanges(hash); found {
			t.Fatalf("data of file %x found after the warehouse was deleted", hash)
		}
	}

	// A file of byte ranges that is not a size and byte ranges of 16 bytes each: no data of the file is found, and no part is written.
	wh.WritePart(hash1, 1000, 0, data1[:100])
	pathRanges := filepath.Join(wh.Directory, "_Parts", hex.EncodeToString(hash1)+".ranges")
	for _, size := range []int{0, 7, 8 + 15, 8 + 17} {
		if err := os.WriteFile(pathRanges, make([]byte, size), 0666); err != nil {
			t.Fatal(err)
		}
		if _, _, found := wh.StoredRanges(hash1); found {
			t.Errorf("file of byte ranges of %d bytes: data of the file found", size)
		}
		if _, status, _ := wh.WritePart(hash1, 1000, 200, data1[200:300]); status != StatusErrorReadFile {
			t.Errorf("file of byte ranges of %d bytes: part written with the status %d, expected %d", size, status, StatusErrorReadFile)
		}
		var buffer bytes.Buffer
		if status, _, _ := wh.ReadStored(hash1, 0, 10, &buffer); status != StatusFileNotFound {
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
