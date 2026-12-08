/*
File Name:  File_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package blockchainfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io/fs"
	"maps"
	"math"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"testing"
	"time"
)

// testRandom returns the source of everything random in a test. Its seed is logged; a failing run is repeated by setting the seed here.
func testRandom(t *testing.T) (random *mathrand.Rand) {
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)

	return mathrand.New(mathrand.NewSource(seed))
}

// testKey returns a key pair.
func testKey(t *testing.T, random *mathrand.Rand) (publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) {
	publicKey, privateKey, err := ed25519.GenerateKey(random)
	if err != nil {
		t.Fatal(err)
	}

	return publicKey, privateKey
}

// testBlock returns a block of the size with the blockchain version and the number, signed with the private key. Its other bytes are random.
func testBlock(random *mathrand.Rand, privateKey ed25519.PrivateKey, version, number uint64, size int) (raw []byte) {
	raw = make([]byte, size)
	random.Read(raw)
	binary.LittleEndian.PutUint64(raw[96:104], version)
	binary.LittleEndian.PutUint64(raw[104:112], number)
	binary.LittleEndian.PutUint32(raw[112:116], uint32(size))
	copy(raw[:64], ed25519.Sign(privateKey, raw[64:]))

	return raw
}

// testOpen opens the blockchain file at the path. The file is closed when the test ends.
func testOpen(t *testing.T, path string, publicKey ed25519.PublicKey, create bool) (file *File) {
	t.Helper()

	file, err := Open(path, publicKey, create)
	if err != nil {
		t.Fatalf("opening the file: %v", err)
	}
	t.Cleanup(func() { file.Close() })

	return file
}

// testReopen closes the file and opens it again. It fails the test if the file is rebuilt.
func testReopen(t *testing.T, name string, file *File) (reopened *File) {
	t.Helper()

	if err := file.Close(); err != nil {
		t.Fatalf("%s: closing the file: %v", name, err)
	}

	reopened = testOpen(t, file.path, file.publicKey, false)
	if reopened.Rebuilt() {
		t.Fatalf("%s: the file was rebuilt when it was opened again", name)
	}

	return reopened
}

// testRanges returns the block numbers as block ranges in ascending order.
func testRanges(blocks map[uint64][]byte) (ranges []BlockRange) {
	var numbers []uint64
	for number := range blocks {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)

	for _, number := range numbers {
		if last := len(ranges) - 1; last >= 0 && ranges[last].Number+ranges[last].Count == number {
			ranges[last].Count++
		} else {
			ranges = append(ranges, BlockRange{Number: number, Count: 1})
		}
	}

	return ranges
}

// testExpect checks that the file is of the blockchain version and holds exactly the blocks. They are read in a random order.
func testExpect(t *testing.T, name string, random *mathrand.Rand, file *File, version uint64, blocks map[uint64][]byte) {
	t.Helper()

	if file.Version() != version {
		t.Fatalf("%s: the file is of the version %d, expected %d", name, file.Version(), version)
	} else if file.Count() != uint64(len(blocks)) {
		t.Fatalf("%s: the file lists %d blocks, expected %d", name, file.Count(), len(blocks))
	} else if ranges := file.Blocks(); !slices.Equal(ranges, testRanges(blocks)) {
		t.Fatalf("%s: the file lists the blocks %v, expected %v", name, ranges, testRanges(blocks))
	}

	var numbers []uint64
	for number := range blocks {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)
	random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })

	for _, number := range numbers {
		if raw, err := file.Read(number); err != nil || !bytes.Equal(raw, blocks[number]) || !file.Stored(number) {
			t.Fatalf("%s: reading block %d: %v, or it differs from the block, or the file does not state it as stored", name, number, err)
		}
	}

	// A number next to the blocks that is not one of them.
	for _, number := range numbers {
		if _, ok := blocks[number+1]; !ok {
			if _, err := file.Read(number + 1); err != ErrNotFound || file.Stored(number+1) {
				t.Fatalf("%s: reading block %d, which is not stored: %v, or the file states it as stored", name, number+1, err)
			}
			break
		}
	}

	if info, err := os.Stat(file.path); err != nil || info.Size() != file.Size() {
		t.Fatalf("%s: the file has the size %d on disk (%v), the file states %d", name, info.Size(), err, file.Size())
	}
}

// testNumbers returns the count of block numbers in ascending order, with gaps between some of them.
func testNumbers(random *mathrand.Rand, count int) (numbers []uint64) {
	number := uint64(random.Intn(3))
	for n := 0; n < count; n++ {
		numbers = append(numbers, number)

		if number++; random.Intn(4) == 0 {
			number += uint64(1 + random.Intn(3))
		}
	}

	return numbers
}

// testFill appends a block of 118 to sizeMax bytes for each number to the file, in the order given, and returns the blocks.
func testFill(t *testing.T, random *mathrand.Rand, file *File, privateKey ed25519.PrivateKey, numbers []uint64, sizeMax int) (blocks map[uint64][]byte) {
	t.Helper()
	blocks = make(map[uint64][]byte)

	for _, number := range numbers {
		raw := testBlock(random, privateKey, file.Version(), number, blockHeaderSize+random.Intn(sizeMax-blockHeaderSize+1))
		if err := file.Append(raw, nil); err != nil {
			t.Fatalf("appending block %d: %v", number, err)
		}

		blocks[number] = raw
	}

	return blocks
}

// testSize returns the size of the blocks in bytes.
func testSize(blocks map[uint64][]byte) (size int64) {
	for _, raw := range blocks {
		size += int64(len(raw))
	}

	return size
}

// testFileBytes reads the file from disk.
func testFileBytes(t *testing.T, path string) (data []byte) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// testWrite writes a file with the data into a new directory and returns its path.
func testWrite(t *testing.T, publicKey ed25519.PublicKey, data []byte) (path string) {
	t.Helper()

	path = filepath.Join(t.TempDir(), FileName(publicKey))
	if err := os.WriteFile(path, data, 0666); err != nil {
		t.Fatal(err)
	}

	return path
}

// testLocal returns a local part with the count of reasons.
func testLocal(random *mathrand.Rand, count int) (local Local) {
	local = Local{CountFileRecords: random.Uint64(), SizeAllFiles: random.Uint64()}
	for n := 0; n < count; n++ {
		local.Reasons = append(local.Reasons, Reason{Number: uint8(n + random.Intn(20)*10), Since: time.Unix(random.Int63n(1<<40), 0), Until: time.Unix(random.Int63n(1<<40), 0), Flags: uint8(random.Intn(256))})
	}

	return local
}

// testLocalEqual returns whether two local parts are equal.
func testLocalEqual(a, b Local) bool {
	return a.CountFileRecords == b.CountFileRecords && a.SizeAllFiles == b.SizeAllFiles && slices.EqualFunc(a.Reasons, b.Reasons, func(x, y Reason) bool {
		return x.Number == y.Number && x.Since.Equal(y.Since) && x.Until.Equal(y.Until) && x.Flags == y.Flags
	})
}

// TestAppendRead checks that blocks appended in ascending, descending and random order, with gaps between their numbers, are listed and read, also after the file is opened again.
// Blocks that follow each other in number and in the file take one block range, a header holds 32 block ranges, and the file has the size of its blocks and headers.
func TestAppendRead(t *testing.T) {
	random := testRandom(t)

	for _, order := range []string{"ascending", "descending", "random"} {
		publicKey, privateKey := testKey(t, random)
		file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

		if file.Version() != 0 || file.Count() != 0 || file.Size() != HeaderSize || file.Permanent() || len(file.Blocks()) != 0 {
			t.Fatalf("%s: new file of the version %d with %d blocks and the size %d", order, file.Version(), file.Count(), file.Size())
		}

		numbers := testNumbers(random, 60+random.Intn(100))
		switch order {
		case "descending":
			slices.Reverse(numbers)
		case "random":
			random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })
		}

		blocks := testFill(t, random, file, privateKey, numbers, 2000)

		// A block starts a block range unless it follows the block appended before it in number.
		ranges := 1
		for n := 1; n < len(numbers); n++ {
			if numbers[n] != numbers[n-1]+1 {
				ranges++
			}
		}
		headers := (ranges + maxRanges - 1) / maxRanges
		t.Logf("%s: %d blocks in %d block ranges and %d headers", order, len(numbers), ranges, headers)

		if len(file.headers) != headers {
			t.Fatalf("%s: the file has %d headers, expected %d", order, len(file.headers), headers)
		} else if expected := testSize(blocks) + int64(headers)*HeaderSize; file.Size() != expected {
			t.Fatalf("%s: the file has the size %d, expected %d", order, file.Size(), expected)
		}

		testExpect(t, order, random, file, 0, blocks)
		file = testReopen(t, order, file)
		testExpect(t, order+", opened again", random, file, 0, blocks)

		// A block appended after the file is opened again continues the last block range if it follows its last block.
		last := numbers[len(numbers)-1]
		for _, number := range []uint64{last + 1, last + 2, last + 10} {
			if _, ok := blocks[number]; ok {
				continue
			}

			blocks[number] = testBlock(random, privateKey, 0, number, 300)
			if err := file.Append(blocks[number], nil); err != nil {
				t.Fatalf("%s: appending block %d: %v", order, number, err)
			}
		}

		testExpect(t, order+", further blocks", random, file, 0, blocks)
		testExpect(t, order+", further blocks, opened again", random, testReopen(t, order, file), 0, blocks)
	}
}

// TestAppendRanges checks the block ranges that blocks appended in a fixed order take: a block that follows the last block of the file in number continues its block range,
// any other block starts one, and the 33rd block range starts a new header.
func TestAppendRanges(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	// expect checks the count of block ranges of each header.
	expect := func(name string, counts ...int) {
		t.Helper()

		var got []int
		for _, current := range file.headers {
			got = append(got, len(current.runs))
		}

		if !slices.Equal(got, counts) {
			t.Fatalf("%s: block ranges per header %v, expected %v", name, got, counts)
		}
	}

	blocks := testFill(t, random, file, privateKey, []uint64{5, 6, 7}, 200)
	expect("blocks 5 to 7", 1)

	blocks[4] = testFill(t, random, file, privateKey, []uint64{4}, 200)[4]
	expect("block 4, which precedes", 2)

	blocks[8] = testFill(t, random, file, privateKey, []uint64{8}, 200)[8]
	expect("block 8, which follows a block that is not the last one of the file", 3)

	blocks[9] = testFill(t, random, file, privateKey, []uint64{9}, 200)[9]
	expect("block 9, which follows the last block of the file", 3)

	// Further block ranges up to the 32nd one, then the 33rd.
	for n := uint64(0); n < 29; n++ {
		blocks[100+2*n] = testFill(t, random, file, privateKey, []uint64{100 + 2*n}, 200)[100+2*n]
	}
	expect("32 block ranges", 32)

	blocks[157] = testFill(t, random, file, privateKey, []uint64{157}, 200)[157]
	expect("block that continues the 32nd block range", 32)

	blocks[200] = testFill(t, random, file, privateKey, []uint64{200}, 200)[200]
	expect("33rd block range", 32, 1)

	// The new header lies in front of its block, and the first header points to it.
	if second := file.headers[1]; file.headers[0].next != second.offset || second.runs[0].offsets[0] != second.offset+HeaderSize || second.offset+HeaderSize+int64(len(blocks[200])) != file.Size() {
		t.Fatalf("second header at %d, its block at %d, the first header points to %d, file size %d", second.offset, second.runs[0].offsets[0], file.headers[0].next, file.Size())
	}

	blocks[201] = testFill(t, random, file, privateKey, []uint64{201}, 200)[201]
	expect("block that continues the 33rd block range", 32, 1)

	testExpect(t, "blocks", random, file, 0, blocks)
	file = testReopen(t, "blocks", file)
	expect("opened again", 32, 1)
	testExpect(t, "opened again", random, file, 0, blocks)
}

// TestAppendRefused checks the blocks that are refused: one that is not signed by the owner of the blockchain, one of another blockchain version, one with a number that is stored,
// one above the maximum size, one that states another size than it has, and one smaller than the header of a block. The file stays as it is.
func TestAppendRefused(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	_, privateKeyOther := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	version := uint64(1 + random.Intn(100))
	if err := file.Reset(version); err != nil {
		t.Fatal(err)
	}

	blocks := testFill(t, random, file, privateKey, []uint64{0, 1, 2}, 500)
	before := testFileBytes(t, file.path)

	wrongSize := testBlock(random, privateKey, version, 3, 200)
	binary.LittleEndian.PutUint32(wrongSize[112:116], 201)
	copy(wrongSize[:64], ed25519.Sign(privateKey, wrongSize[64:]))

	for name, raw := range map[string][]byte{
		"signed with another key":     testBlock(random, privateKeyOther, version, 3, 200),
		"lower blockchain version":    testBlock(random, privateKey, version-1, 3, 200),
		"higher blockchain version":   testBlock(random, privateKey, version+1, 3, 200),
		"number that is stored":       testBlock(random, privateKey, version, uint64(random.Intn(3)), 200),
		"above the maximum size":      testBlock(random, privateKey, version, 3, MaxBlockSize+1),
		"states another size":         wrongSize,
		"smaller than a block header": testBlock(random, privateKey, version, 3, 200)[: blockHeaderSize-1 : blockHeaderSize-1],
		"of 100 bytes":                testBlock(random, privateKey, version, 3, 200)[:100:100],
		"of 10 bytes":                 testBlock(random, privateKey, version, 3, 200)[:10:10],
	} {
		if err := file.Append(raw, nil); err == nil {
			t.Errorf("%s: the block was appended", name)
		} else if file.Failed() != nil {
			t.Errorf("%s: the file is marked as failed: %v", name, file.Failed())
		}

		if !bytes.Equal(testFileBytes(t, file.path), before) {
			t.Fatalf("%s: the file changed", name)
		}
	}

	testExpect(t, "after the refused blocks", random, file, version, blocks)

	// A block of the maximum size is appended.
	blocks[3] = testBlock(random, privateKey, version, 3, MaxBlockSize)
	if err := file.Append(blocks[3], nil); err != nil {
		t.Fatalf("block of the maximum size: %v", err)
	}

	testExpect(t, "block of the maximum size", random, testReopen(t, "block of the maximum size", file), version, blocks)
}

// TestLocalDates checks that the dates of a reason are returned in seconds, as they are stored, from the time they are given on.
func TestLocalDates(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	since, until := time.Unix(1000+random.Int63n(1<<40), 1+random.Int63n(999999999)), time.Unix(1000+random.Int63n(1<<40), 1+random.Int63n(999999999))
	given := Local{Reasons: []Reason{{Number: 3, Since: since, Until: until}}}

	// expect checks the dates of the reason of the file.
	expect := func(name string) {
		t.Helper()

		reasons := file.Local().Reasons
		if len(reasons) != 1 || !reasons[0].Since.Equal(time.Unix(since.Unix(), 0)) || !reasons[0].Until.Equal(time.Unix(until.Unix(), 0)) {
			t.Fatalf("%s: reasons %+v, expected one set at %d that ends at %d", name, reasons, since.Unix(), until.Unix())
		}
	}

	if err := file.SetLocal(given); err != nil {
		t.Fatal(err)
	}
	expect("local part set")

	file = testReopen(t, "local part set", file)
	expect("local part set, file opened again")

	if err := file.SetLocal(Local{}); err != nil {
		t.Fatal(err)
	} else if err = file.Append(testBlock(random, privateKey, 0, 0, 200), &given); err != nil {
		t.Fatal(err)
	}
	expect("local part given with a block")

	file = testReopen(t, "local part given with a block", file)
	expect("local part given with a block, file opened again")
}

// TestLocal checks the local part and the flag Permanent: they are stored with the first header, up to 8 reasons, and a local part given with a block is stored with it.
func TestLocal(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	if local := file.Local(); !testLocalEqual(local, Local{}) {
		t.Fatalf("new file with the local part %+v", local)
	}

	local := testLocal(random, MaxReasons)
	given := local.clone()
	if err := file.SetLocal(given); err != nil {
		t.Fatal(err)
	} else if err = file.SetPermanent(true); err != nil {
		t.Fatal(err)
	}

	// The file holds a copy of the local part given, and returns a copy.
	given.Reasons[0].Number++
	file.Local().Reasons[1].Number++
	if !testLocalEqual(file.Local(), local) {
		t.Fatalf("8 reasons: local part %+v, expected %+v", file.Local(), local)
	}

	if file = testReopen(t, "8 reasons", file); !testLocalEqual(file.Local(), local) || !file.Permanent() {
		t.Fatalf("8 reasons: local part %+v, permanent %t, expected %+v and permanent", file.Local(), file.Permanent(), local)
	}

	if err := file.SetLocal(testLocal(random, MaxReasons+1)); err == nil {
		t.Fatal("9 reasons were stored")
	} else if err = file.Append(testBlock(random, privateKey, 0, 0, 200), &Local{Reasons: testLocal(random, MaxReasons+1).Reasons}); err == nil {
		t.Fatal("a block with 9 reasons was appended")
	} else if file.Count() != 0 || !testLocalEqual(file.Local(), local) {
		t.Fatalf("after 9 reasons: %d blocks, local part %+v", file.Count(), file.Local())
	}

	// A local part given with a block replaces the one of the file.
	local = testLocal(random, 1+random.Intn(MaxReasons))
	given = local.clone()
	block := testBlock(random, privateKey, 0, 0, 200)
	if err := file.Append(block, &given); err != nil {
		t.Fatal(err)
	} else if err = file.SetPermanent(false); err != nil {
		t.Fatal(err)
	}

	given.Reasons[0].Number++
	if !testLocalEqual(file.Local(), local) {
		t.Fatalf("local part with a block: local part %+v, expected %+v", file.Local(), local)
	}

	if file = testReopen(t, "local part with a block", file); !testLocalEqual(file.Local(), local) || file.Permanent() {
		t.Fatalf("local part with a block: local part %+v, permanent %t, expected %+v and not permanent", file.Local(), file.Permanent(), local)
	}
	testExpect(t, "local part with a block", random, file, 0, map[uint64][]byte{0: block})
}

// testOffsets returns the file offset of each block of the file, and the offset after it.
func testOffsets(t *testing.T, file *File, blocks map[uint64][]byte) (start, end map[uint64]int64) {
	t.Helper()
	start, end = make(map[uint64]int64), make(map[uint64]int64)

	for number, raw := range blocks {
		listed, index := file.find(number)
		offset, err := file.runOffset(listed, index)
		if err != nil {
			t.Fatal(err)
		}

		start[number], end[number] = offset, offset+int64(len(raw))
	}

	return start, end
}

// testTruncatedFile is a file that is cut for a test.
type testTruncatedFile struct {
	publicKey ed25519.PublicKey
	version   uint64
	local     Local
	blocks    map[uint64][]byte
	end       map[uint64]int64 // File offset after each block
	data      []byte           // The file
}

// testTruncatedCreate creates a file of a random blockchain version with the flag Permanent, a local part and a block for each number.
func testTruncatedCreate(t *testing.T, random *mathrand.Rand, numbers []uint64) (created *testTruncatedFile) {
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	created = &testTruncatedFile{publicKey: publicKey, version: uint64(1 + random.Intn(100)), local: testLocal(random, 1+random.Intn(MaxReasons))}
	if err := file.Reset(created.version); err != nil {
		t.Fatal(err)
	} else if err = file.SetPermanent(true); err != nil {
		t.Fatal(err)
	}

	created.blocks = testFill(t, random, file, privateKey, numbers, 130)
	if err := file.SetLocal(created.local); err != nil {
		t.Fatal(err)
	}

	_, created.end = testOffsets(t, file, created.blocks)
	created.data = testFileBytes(t, file.path)

	return created
}

// check opens the file cut at the position, in the directory. It holds the blocks that lie in front of the cut.
// With the first header in front of the cut, the blockchain version, the flag Permanent and the local part stay.
func (created *testTruncatedFile) check(t *testing.T, random *mathrand.Rand, directory string, cut int) {
	name := "cut at " + strconv.Itoa(cut)
	path := filepath.Join(directory, FileName(created.publicKey))
	if err := os.WriteFile(path, created.data[:cut], 0666); err != nil {
		t.Fatal(err)
	}

	file, err := Open(path, created.publicKey, false)
	if err != nil {
		t.Fatalf("%s: opening the file: %v", name, err)
	}
	defer file.Close()

	expected := make(map[uint64][]byte)
	for number, raw := range created.blocks {
		if created.end[number] <= int64(cut) {
			expected[number] = raw
		}
	}

	if cut >= HeaderSize {
		if !file.Rebuilt() || !file.Permanent() || !testLocalEqual(file.Local(), created.local) {
			t.Fatalf("%s: permanent %t, local part %+v, expected permanent, %+v and the file rebuilt", name, file.Permanent(), file.Local(), created.local)
		}
		testExpect(t, name, random, file, created.version, expected)
	} else {
		if file.Rebuilt() != (cut > 0) || file.Permanent() || !testLocalEqual(file.Local(), Local{}) {
			t.Fatalf("%s: rebuilt %t, permanent %t, local part %+v", name, file.Rebuilt(), file.Permanent(), file.Local())
		}
		testExpect(t, name, random, file, 0, expected)
	}

	// The file is valid after it was rebuilt: the next open leaves it as it is.
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := Open(path, created.publicKey, false)
	if err != nil {
		t.Fatalf("%s: opening the file again: %v", name, err)
	}
	defer again.Close()

	if again.Rebuilt() || again.Count() != uint64(len(expected)) {
		t.Fatalf("%s: opened again: rebuilt %t, %d blocks, expected %d", name, again.Rebuilt(), again.Count(), len(expected))
	}
}

// TestTruncated checks a file of three blocks that is cut at each byte position, and a file of two headers that is cut at positions around its second header and at random ones.
// The file holds the blocks that lie in front of the cut.
func TestTruncated(t *testing.T) {
	random := testRandom(t)

	type cutFile struct {
		file *testTruncatedFile
		cut  int
	}
	var cuts []cutFile

	// Three blocks, of which two follow each other.
	small := testTruncatedCreate(t, random, []uint64{7, 3, 4})
	for cut := 0; cut < len(small.data); cut++ {
		cuts = append(cuts, cutFile{small, cut})
	}

	// Two headers: 31 single blocks, then three blocks that follow each other, then two blocks behind the second header.
	var numbers []uint64
	for n := uint64(0); n < 31; n++ {
		numbers = append(numbers, 100-2*n)
	}
	large := testTruncatedCreate(t, random, append(numbers, 200, 201, 202, 300, 301))

	second := int(large.end[202])
	if !bytes.Equal(large.data[second:second+len(magic)], magic) {
		t.Fatal("the second header does not follow block 202")
	}

	for cut := second - 20; cut < len(large.data); cut++ {
		if cut < second+20 || cut >= second+HeaderSize-20 {
			cuts = append(cuts, cutFile{large, cut})
		}
	}
	for n := 0; n < 40; n++ {
		cuts = append(cuts, cutFile{large, random.Intn(len(large.data))})
	}

	// The cuts are checked by groups that run at the same time.
	t.Logf("%d cuts", len(cuts))

	const groups = 8
	for group := 0; group < groups; group++ {
		seed := random.Int63()

		t.Run("group "+strconv.Itoa(group), func(t *testing.T) {
			t.Parallel()
			random, directory := mathrand.New(mathrand.NewSource(seed)), t.TempDir()

			for n := group; n < len(cuts); n += groups {
				cuts[n].file.check(t, random, directory, cuts[n].cut)
			}
		})
	}
}

// testDamagedFile returns the bytes of a file with blocks in several headers, the flag Permanent and a local part, and the file offsets of its headers and blocks.
func testDamagedFile(t *testing.T, random *mathrand.Rand) (publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, version uint64, local Local, blocks map[uint64][]byte, data []byte, headers []int64, start map[uint64]int64) {
	publicKey, privateKey = testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	version = uint64(1 + random.Intn(100))
	local = testLocal(random, 1+random.Intn(MaxReasons))
	if err := file.Reset(version); err != nil {
		t.Fatal(err)
	} else if err = file.SetPermanent(true); err != nil {
		t.Fatal(err)
	}

	numbers := testNumbers(random, 150)
	random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })
	blocks = testFill(t, random, file, privateKey, numbers, 400)

	if err := file.SetLocal(local); err != nil {
		t.Fatal(err)
	} else if len(file.headers) < 3 {
		t.Fatalf("file with %d headers, expected 3 or more", len(file.headers))
	}

	for _, current := range file.headers {
		headers = append(headers, current.offset)
	}
	start, _ = testOffsets(t, file, blocks)

	return publicKey, privateKey, version, local, blocks, testFileBytes(t, file.path), headers, start
}

// TestDamagedHeader checks a file with one byte changed in a header: it is rebuilt from its blocks and holds all of them.
// The first header carries the flag Permanent and the local part, which are lost with it; the blockchain version is then the one of the blocks.
func TestDamagedHeader(t *testing.T) {
	random := testRandom(t)
	publicKey, _, version, local, blocks, data, headers, _ := testDamagedFile(t, random)

	// A random byte of each header, and a byte of the first header that no field uses.
	positions := []int64{1010}
	for _, offset := range headers {
		positions = append(positions, offset+int64(random.Intn(HeaderSize)))
	}

	for _, position := range positions {
		n := sort.Search(len(headers), func(n int) bool { return headers[n] > position }) - 1
		damaged := bytes.Clone(data)
		damaged[position] ^= byte(1 + random.Intn(255))
		t.Logf("header %d: byte %d of it changed", n, position-headers[n])

		file := testOpen(t, testWrite(t, publicKey, damaged), publicKey, false)
		if !file.Rebuilt() {
			t.Fatalf("header %d: the file was not rebuilt", n)
		}

		if n == 0 {
			if file.Permanent() || !testLocalEqual(file.Local(), Local{}) {
				t.Fatalf("first header: permanent %t, local part %+v, expected neither", file.Permanent(), file.Local())
			}
		} else if !file.Permanent() || !testLocalEqual(file.Local(), local) {
			t.Fatalf("header %d: permanent %t, local part %+v, expected permanent and %+v", n, file.Permanent(), file.Local(), local)
		}

		testExpect(t, "damaged header", random, file, version, blocks)
		testExpect(t, "damaged header, opened again", random, testReopen(t, "damaged header", file), version, blocks)
	}
}

// TestDamagedBlock checks a file with one byte changed in a block: the block is returned as damaged, and a rebuild leaves it out and keeps every other block.
// A change of the size that the block states is one case of it; the blocks behind it in its block range are then not found at their place until the rebuild.
func TestDamagedBlock(t *testing.T) {
	random := testRandom(t)
	publicKey, _, version, local, blocks, data, _, start := testDamagedFile(t, random)

	var numbers []uint64
	for number := range blocks {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)

	for _, name := range []string{"any byte", "size"} {
		number := numbers[random.Intn(len(numbers))]
		position := start[number] + int64(random.Intn(len(blocks[number])))
		if name == "size" {
			position = start[number] + 112 + int64(random.Intn(4))
		}
		t.Logf("%s: block %d of %d bytes, byte %d of it changed", name, number, len(blocks[number]), position-start[number])

		damaged := bytes.Clone(data)
		damaged[position] ^= byte(1 + random.Intn(255))

		file := testOpen(t, testWrite(t, publicKey, damaged), publicKey, false)
		if file.Rebuilt() {
			t.Fatalf("%s: the file was rebuilt when it was opened", name)
		}

		if _, err := file.Read(number); err != ErrDamaged {
			t.Fatalf("%s: reading the damaged block: %v", name, err)
		}

		// With the size unchanged, every other block is read.
		if name == "any byte" && position-start[number] < 112 || position-start[number] >= 116 {
			for other, raw := range blocks {
				if read, err := file.Read(other); other != number && (err != nil || !bytes.Equal(read, raw)) {
					t.Fatalf("%s: reading block %d: %v, or it differs from the block", name, other, err)
				}
			}
		}

		if err := file.Export(filepath.Join(t.TempDir(), "export")); err != ErrDamaged {
			t.Fatalf("%s: exporting the file: %v", name, err)
		}

		if err := file.Rebuild(); err != nil {
			t.Fatalf("%s: rebuilding the file: %v", name, err)
		} else if !file.Rebuilt() || file.Rebuilt() {
			t.Fatalf("%s: the file does not state that it was rebuilt, or states it twice", name)
		} else if !file.Permanent() || !testLocalEqual(file.Local(), local) {
			t.Fatalf("%s: permanent %t, local part %+v, expected permanent and %+v", name, file.Permanent(), file.Local(), local)
		}

		expected := make(map[uint64][]byte)
		for other, raw := range blocks {
			if other != number {
				expected[other] = raw
			}
		}

		testExpect(t, name, random, file, version, expected)
		testExpect(t, name+", opened again", random, testReopen(t, name, file), version, expected)
	}
}

// testStorage records the file offsets of the writes to a file. The write with the number failAt fails, counted from 1, and writes nothing.
type testStorage struct {
	storage
	writes []int64
	failAt int
	syncs  int // Count of flushes to disk
}

func (recorded *testStorage) Sync() (err error) {
	recorded.syncs++

	return recorded.storage.Sync()
}

var errTestWrite = errors.New("test: the write failed")

func (recorded *testStorage) WriteAt(data []byte, offset int64) (n int, err error) {
	if recorded.writes = append(recorded.writes, offset); len(recorded.writes) == recorded.failAt {
		return 0, errTestWrite
	}

	return recorded.storage.WriteAt(data, offset)
}

// TestAppendInterrupted checks the writes of an append and the file after each of them, as a crash leaves it: the block is written first, behind the end of the file,
// then the header that lists it or points to its header, then the first header. Once the block is written the file holds it. A block that is written in part is not held.
// A write that fails leaves the file read only until it is opened again.
func TestAppendInterrupted(t *testing.T) {
	random := testRandom(t)

	// The count of block ranges before the append, and whether the block appended continues the last one.
	for _, test := range []struct {
		name      string
		ranges    int
		continues bool
		writes    int // Count of writes of the append
	}{
		{"block that continues a block range of the first header", 1 + random.Intn(maxRanges), true, 2},
		{"block range in the first header", 1 + random.Intn(maxRanges-1), false, 2},
		{"block that continues a block range of the second header", maxRanges + 1 + random.Intn(maxRanges), true, 3},
		{"block range in the second header", maxRanges + 1 + random.Intn(maxRanges-1), false, 3},
		{"second header", maxRanges, false, 2},
		{"third header", 2 * maxRanges, false, 3},
	} {
		publicKey, privateKey := testKey(t, random)
		file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

		local := testLocal(random, random.Intn(MaxReasons+1))
		if err := file.SetLocal(local); err != nil {
			t.Fatal(err)
		}

		var numbers []uint64
		for n := 0; n < test.ranges; n++ {
			numbers = append(numbers, uint64(1000-10*n))
		}
		blocks := testFill(t, random, file, privateKey, numbers, 300)

		number := numbers[len(numbers)-1] + 5
		if test.continues {
			number = numbers[len(numbers)-1] + 1
		}
		block := testBlock(random, privateKey, 0, number, blockHeaderSize+random.Intn(300))

		before := testFileBytes(t, file.path)
		lastHeader := file.headers[len(file.headers)-1].offset
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}

		// The append with each of its writes failing, and at last with none.
		for failAt := 1; failAt <= test.writes+1; failAt++ {
			name := test.name + ", write " + strconv.Itoa(failAt) + " fails"

			appended := testOpen(t, testWrite(t, publicKey, before), publicKey, false)
			recorded := &testStorage{storage: appended.file, failAt: failAt}
			appended.file = recorded

			err := appended.Append(block, nil)

			if failAt <= test.writes {
				if err != errTestWrite || appended.Failed() != errTestWrite {
					t.Fatalf("%s: the append returned %v, the file states %v", name, err, appended.Failed())
				} else if err = appended.Append(testBlock(random, privateKey, 0, 5000, 200), nil); err != errTestWrite {
					t.Fatalf("%s: a further append returned %v", name, err)
				} else if err = appended.SetLocal(Local{}); err != errTestWrite {
					t.Fatalf("%s: setting the local part returned %v", name, err)
				} else if err = appended.SetPermanent(true); err != errTestWrite {
					t.Fatalf("%s: setting the flag returned %v", name, err)
				} else if err = appended.Replace(1, nil); err != errTestWrite {
					t.Fatalf("%s: replacing the blocks returned %v", name, err)
				} else if len(recorded.writes) != failAt {
					t.Fatalf("%s: %d writes, expected %d", name, len(recorded.writes), failAt)
				}
			} else {
				// The writes: the block behind the end of the file, with its header in front of it if it starts one; the last header from before if it is not the first; the first header.
				expected := []int64{int64(len(before)), 0}
				if test.writes == 3 {
					expected = []int64{int64(len(before)), lastHeader, 0}
				}

				if err != nil || !slices.Equal(recorded.writes, expected) {
					t.Fatalf("%s: the append returned %v with writes at %v, expected %v", name, err, recorded.writes, expected)
				}
			}

			// The file as it is on disk. It is rebuilt unless every write or none was made, and holds the block once the first write was made.
			if err := appended.Close(); err != nil {
				t.Fatal(err)
			}

			expected := maps.Clone(blocks)
			if failAt > 1 {
				expected[number] = block
			}

			reopened := testOpen(t, appended.path, publicKey, false)
			if rebuilt := reopened.Rebuilt(); rebuilt != (failAt > 1 && failAt <= test.writes) || !testLocalEqual(reopened.Local(), local) {
				t.Fatalf("%s: rebuilt %t, local part %+v, expected %+v", name, rebuilt, reopened.Local(), local)
			}

			testExpect(t, name, random, reopened, 0, expected)
			testExpect(t, name+", opened again", random, testReopen(t, name, reopened), 0, expected)
		}

		// The first write in part: the file holds the blocks from before.
		file = testOpen(t, file.path, publicKey, false)
		if err := file.Append(block, nil); err != nil {
			t.Fatal(err)
		}
		after := testFileBytes(t, file.path)

		part := append(bytes.Clone(before), after[len(before):len(after)-1-random.Intn(len(block)-1)]...)

		interrupted := testOpen(t, testWrite(t, publicKey, part), publicKey, false)
		if !interrupted.Rebuilt() {
			t.Fatalf("%s, first write in part: the file was not rebuilt", test.name)
		}
		testExpect(t, test.name+", first write in part", random, interrupted, 0, blocks)
	}
}

// TestTemporaryFile checks that a temporary file left from a rewrite that did not end is removed when the file is opened, and that the file is as it was.
func TestTemporaryFile(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)
	blocks := testFill(t, random, file, privateKey, testNumbers(random, 20), 300)
	data := testFileBytes(t, file.path)

	// The temporary file is a part of a file, or a whole file without a block.
	other := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	for name, temporary := range map[string][]byte{"part of a file": data[:random.Intn(len(data))], "whole file": testFileBytes(t, other.path)} {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		} else if err = os.WriteFile(file.path+tempSuffix, temporary, 0666); err != nil {
			t.Fatal(err)
		}

		file = testOpen(t, file.path, publicKey, false)
		if _, err := os.Stat(file.path + tempSuffix); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the temporary file is there after the file was opened: %v", name, err)
		} else if file.Rebuilt() || !bytes.Equal(testFileBytes(t, file.path), data) {
			t.Fatalf("%s: the file was rebuilt or changed", name)
		}

		testExpect(t, name, random, file, 0, blocks)
	}
}

// TestReplace checks that the blocks of a file are replaced by those of another blockchain version, in ascending order, and that the flag Permanent and the reasons stay.
// Blocks that are not of that version, not signed by the owner, or given twice by number leave the file as it is.
func TestReplace(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	_, privateKeyOther := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	local := testLocal(random, 1+random.Intn(MaxReasons))
	testFill(t, random, file, privateKey, testNumbers(random, 50), 300)
	if err := file.SetLocal(local); err != nil {
		t.Fatal(err)
	} else if err = file.SetPermanent(true); err != nil {
		t.Fatal(err)
	}

	// expect checks the file: the blocks, the reasons and the flag Permanent. The statistics of the local part are those of no block.
	expect := func(name string, version uint64, blocks map[uint64][]byte) {
		t.Helper()

		for _, opened := range []string{"", ", opened again"} {
			if opened != "" {
				file = testReopen(t, name, file)
			}

			if !file.Permanent() || !testLocalEqual(file.Local(), Local{Reasons: local.Reasons}) {
				t.Fatalf("%s%s: permanent %t, local part %+v, expected permanent and the reasons %+v", name, opened, file.Permanent(), file.Local(), local.Reasons)
			}
			testExpect(t, name+opened, random, file, version, blocks)
		}

		if _, err := os.Stat(file.path + tempSuffix); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the temporary file is there: %v", name, err)
		}
	}

	// Blocks of a higher version, given in random order. They take more than one header.
	version := uint64(1 + random.Intn(100))
	numbers := testNumbers(random, 200)
	random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })

	blocks := make(map[uint64][]byte)
	var blocksRaw [][]byte
	for _, number := range numbers {
		blocks[number] = testBlock(random, privateKey, version, number, blockHeaderSize+random.Intn(300))
		blocksRaw = append(blocksRaw, blocks[number])
	}

	if err := file.Replace(version, blocksRaw); err != nil {
		t.Fatal(err)
	}

	// Blocks that follow each other in number take one block range.
	ranges := 0
	for _, current := range file.headers {
		ranges += len(current.runs)
	}
	if expected := len(testRanges(blocks)); ranges != expected || len(file.headers) != (expected+maxRanges-1)/maxRanges || expected <= maxRanges {
		t.Fatalf("file with %d block ranges in %d headers, expected %d block ranges, which are more than a header holds", ranges, len(file.headers), expected)
	}
	expect("blocks replaced", version, blocks)

	// The blocks lie in the file in ascending order.
	start, _ := testOffsets(t, file, blocks)
	slices.Sort(numbers)
	if !sort.SliceIsSorted(numbers, func(i, j int) bool { return start[numbers[i]] < start[numbers[j]] }) {
		t.Fatal("the blocks do not lie in the file in ascending order")
	}

	// Blocks that are refused.
	for name, refused := range map[string][]byte{
		"signed with another key":    testBlock(random, privateKeyOther, version+1, 7, 200),
		"another blockchain version": testBlock(random, privateKey, version, 7, 200),
		"number given twice":         testBlock(random, privateKey, version+1, 3, 200),
		"above the maximum size":     testBlock(random, privateKey, version+1, 7, MaxBlockSize+1),
	} {
		given := [][]byte{testBlock(random, privateKey, version+1, 3, 200), refused, testBlock(random, privateKey, version+1, 4, 200)}

		if err := file.Replace(version+1, given); err == nil {
			t.Fatalf("%s: the blocks were replaced", name)
		}
		expect(name, version, blocks)
	}

	// A file without a block.
	if err := file.Reset(version + 5); err != nil {
		t.Fatal(err)
	} else if file.Size() != HeaderSize {
		t.Fatalf("file without a block of the size %d", file.Size())
	}
	expect("without a block", version+5, nil)
}

// TestExport checks that the exported file holds the blocks, the blockchain version and the flag Permanent of the file, and an empty local part. The file keeps its own.
func TestExport(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)

	version := uint64(1 + random.Intn(100))
	if err := file.Reset(version); err != nil {
		t.Fatal(err)
	}

	numbers := testNumbers(random, 100)
	random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })
	blocks := testFill(t, random, file, privateKey, numbers, 300)

	local := testLocal(random, 1+random.Intn(MaxReasons))
	if err := file.SetLocal(local); err != nil {
		t.Fatal(err)
	}

	for _, permanent := range []bool{true, false} {
		if err := file.SetPermanent(permanent); err != nil {
			t.Fatal(err)
		}

		// The path of the export holds a file, which is replaced.
		path := filepath.Join(t.TempDir(), "export"+Extension)
		if err := os.WriteFile(path, make([]byte, 5000), 0666); err != nil {
			t.Fatal(err)
		} else if err = file.Export(path); err != nil {
			t.Fatal(err)
		}

		exported := testOpen(t, path, publicKey, false)
		if exported.Rebuilt() || exported.Permanent() != permanent || !testLocalEqual(exported.Local(), Local{}) {
			t.Fatalf("exported file: rebuilt %t, permanent %t, local part %+v, expected permanent %t and an empty local part", exported.Rebuilt(), exported.Permanent(), exported.Local(), permanent)
		}
		testExpect(t, "exported file", random, exported, version, blocks)

		if !testLocalEqual(file.Local(), local) || file.Permanent() != permanent {
			t.Fatalf("file after the export: permanent %t, local part %+v", file.Permanent(), file.Local())
		}
		testExpect(t, "file after the export", random, file, version, blocks)
	}
}

// TestOpenOther checks the files that are returned as an error and left as they are: one of another public key, and one of another format. A file that does not exist is created on request only.
func TestOpenOther(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	publicKeyOther, _ := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)
	testFill(t, random, file, privateKey, testNumbers(random, 10), 300)

	data := testFileBytes(t, file.path)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(file.path, publicKeyOther, false); err != ErrPublicKey {
		t.Fatalf("file of another public key: %v", err)
	} else if !bytes.Equal(testFileBytes(t, file.path), data) {
		t.Fatal("file of another public key: the file changed")
	}

	// The same with headers that differ from the file: the file is not rebuilt.
	if err := os.WriteFile(file.path, data[:len(data)-1], 0666); err != nil {
		t.Fatal(err)
	} else if _, err = Open(file.path, publicKeyOther, false); err != ErrPublicKey {
		t.Fatalf("file of another public key, cut: %v", err)
	} else if !bytes.Equal(testFileBytes(t, file.path), data[:len(data)-1]) {
		t.Fatal("file of another public key, cut: the file changed")
	}

	// Another format, with headers that describe the file and with headers that differ from it.
	for _, cut := range []int{0, 1} {
		format := bytes.Clone(data[:len(data)-cut])
		binary.LittleEndian.PutUint16(format[8:10], formatFile+1)
		binary.LittleEndian.PutUint32(format[1020:1024], crc32.ChecksumIEEE(format[:1020]))

		if err := os.WriteFile(file.path, format, 0666); err != nil {
			t.Fatal(err)
		} else if _, err = Open(file.path, publicKey, false); err != ErrFormat {
			t.Fatalf("file of another format, cut by %d: %v", cut, err)
		} else if !bytes.Equal(testFileBytes(t, file.path), format) {
			t.Fatalf("file of another format, cut by %d: the file changed", cut)
		}
	}

	// A file that does not exist.
	missing := filepath.Join(t.TempDir(), FileName(publicKey))
	if _, err := Open(missing, publicKey, false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file that does not exist: %v", err)
	} else if _, err = os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file that does not exist: it was created: %v", err)
	}

	if _, err := Open(missing, publicKey[:31], true); err == nil {
		t.Fatal("a public key of 31 bytes was accepted")
	}
}

// TestRebuildVersion checks which blocks a rebuild takes from a file that holds blocks of several blockchain versions: those of the version of the first header,
// and without a valid first header those of the highest version. A block number is taken once, and blocks signed with another key or above the maximum size are left out.
func TestRebuildVersion(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	_, privateKeyOther := testKey(t, random)

	garbage := make([]byte, 100+random.Intn(3000))
	random.Read(garbage)

	low0 := testBlock(random, privateKey, 1, 0, 200)
	high0 := testBlock(random, privateKey, 3, 0, 250)
	high1 := testBlock(random, privateKey, 3, 1, 300)
	high0Again := testBlock(random, privateKey, 3, 0, 350)
	middle5 := testBlock(random, privateKey, 2, 5, 400)
	other := testBlock(random, privateKeyOther, 9, 2, 450)
	large := testBlock(random, privateKey, 3, 4, MaxBlockSize+1)

	content := slices.Concat(garbage, low0, high1, garbage[:50], large, high0, high0Again, middle5, other, garbage[:117])

	file := testOpen(t, testWrite(t, publicKey, content), publicKey, false)
	if !file.Rebuilt() {
		t.Fatal("without a header: the file was not rebuilt")
	}
	testExpect(t, "without a header", random, file, 3, map[uint64][]byte{0: high0, 1: high1})

	// With a first header of a version: the blocks of that version.
	for version, expected := range map[uint64]map[uint64][]byte{1: {0: low0}, 2: {5: middle5}, 3: {0: high0, 1: high1}, 4: {}} {
		header := encodeHeader(&headerFields{publicKey: publicKey, version: version, size: HeaderSize})

		file := testOpen(t, testWrite(t, publicKey, slices.Concat(header, content)), publicKey, false)
		if !file.Rebuilt() {
			t.Fatalf("header of version %d: the file was not rebuilt", version)
		}
		testExpect(t, "with a header", random, file, version, expected)
	}
}

// TestFileName checks the name of a blockchain file and the public key that a name states.
func TestFileName(t *testing.T) {
	random := testRandom(t)
	publicKey, _ := testKey(t, random)

	name := FileName(publicKey)
	if len(name) != 64+len(Extension) || name[64:] != ".blockchain" {
		t.Fatalf("file name %q", name)
	}

	if key, valid := FileNameKey(name); !valid || !key.Equal(publicKey) {
		t.Fatalf("public key of the file name %q: %x, valid %t", name, key, valid)
	}

	for _, invalid := range []string{"", Extension, name[1:], "0" + name, name + tempSuffix, name[:64] + ".blockchains", name[:64] + ".blockchaim", "zz" + name[2:], name[:64]} {
		if _, valid := FileNameKey(invalid); valid {
			t.Errorf("file name %q is taken as valid", invalid)
		}
	}
}

// TestSyncWrites checks that a file with SyncWrites is flushed to disk with each write, of a block, of a header, of the local part and of the flags,
// and that a file without it is flushed when Sync is called.
func TestSyncWrites(t *testing.T) {
	random := testRandom(t)

	for _, syncWrites := range []bool{true, false} {
		publicKey, privateKey := testKey(t, random)
		file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)
		file.SyncWrites = syncWrites

		recorded := &testStorage{storage: file.file}
		file.file = recorded

		// expect checks the count of flushes against the count of writes.
		expect := func(name string) {
			t.Helper()

			if expected := len(recorded.writes); len(recorded.writes) == 0 || syncWrites && recorded.syncs != expected || !syncWrites && recorded.syncs != 0 {
				t.Fatalf("SyncWrites %t, %s: %d writes and %d flushes", syncWrites, name, len(recorded.writes), recorded.syncs)
			}
		}

		numbers := testNumbers(random, 40)
		random.Shuffle(len(numbers), func(i, j int) { numbers[i], numbers[j] = numbers[j], numbers[i] })
		blocks := testFill(t, random, file, privateKey, numbers, 300)
		expect("blocks appended")

		if err := file.SetLocal(testLocal(random, 2)); err != nil {
			t.Fatal(err)
		} else if err = file.SetPermanent(true); err != nil {
			t.Fatal(err)
		}
		expect("local part and flags set")

		syncs := recorded.syncs
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		} else if recorded.syncs != syncs+1 {
			t.Fatalf("SyncWrites %t: Sync flushed the file %d times", syncWrites, recorded.syncs-syncs)
		}

		testExpect(t, "synced writes", random, testReopen(t, "synced writes", file), 0, blocks)
	}
}

// testCraft writes a file whose first header states the blockchain version and the block ranges, followed by the content. It returns the path.
func testCraft(t *testing.T, publicKey ed25519.PublicKey, version uint64, ranges []blockRange, content []byte) (path string) {
	header := encodeHeader(&headerFields{publicKey: publicKey, version: version, size: HeaderSize + int64(len(content)), ranges: ranges})

	return testWrite(t, publicKey, slices.Concat(header, content))
}

// TestReadChecked checks that a block is returned as damaged if the bytes at its place are not that block: a block with another number or of another blockchain version,
// a block above the maximum size, a block that states a size below the one of its header or more bytes than the file has, and a place at the end of the file.
// The file opens as it is. A rebuild leaves the block out and keeps the others.
func TestReadChecked(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)

	version := uint64(1 + random.Intn(100))
	valid := testBlock(random, privateKey, version, 1, blockHeaderSize+random.Intn(300))
	first := []blockRange{{number: 1, count: 1, offset: HeaderSize}}
	second := HeaderSize + int64(len(valid))

	sizeBelow := testBlock(random, privateKey, version, 7, 200)
	binary.LittleEndian.PutUint32(sizeBelow[112:116], uint32(random.Intn(100)))

	sizeAbove := testBlock(random, privateKey, version, 7, 200)
	binary.LittleEndian.PutUint32(sizeAbove[112:116], 201)

	for _, test := range []struct {
		name    string
		content []byte
		ranges  []blockRange
		rebuilt map[uint64][]byte // The blocks after the rebuild, other than the valid one
	}{
		{"block with another number", testBlock(random, privateKey, version, 8, 200), []blockRange{{number: 7, count: 1, offset: second}}, map[uint64][]byte{8: nil}},
		{"block of another blockchain version", testBlock(random, privateKey, version+1, 7, 200), []blockRange{{number: 7, count: 1, offset: second}}, nil},
		{"block above the maximum size", testBlock(random, privateKey, version, 7, MaxBlockSize+1), []blockRange{{number: 7, count: 1, offset: second}}, nil},
		{"block that states a size below its header", sizeBelow, []blockRange{{number: 7, count: 1, offset: second}}, nil},
		{"block that states more bytes than the file has", sizeAbove, []blockRange{{number: 7, count: 1, offset: second}}, nil},
		{"place at the end of the file", nil, []blockRange{{number: 7, count: 1, offset: second - 50}}, nil},
		{"second block of a block range", testBlock(random, privateKey, version, 8, 200), []blockRange{{number: 7, count: 2, offset: second}}, map[uint64][]byte{8: nil}},
	} {
		file := testOpen(t, testCraft(t, publicKey, version, append(first, test.ranges...), slices.Concat(valid, test.content)), publicKey, false)
		if file.Rebuilt() {
			t.Fatalf("%s: the file was rebuilt when it was opened", test.name)
		}

		// In the last case block 7 is the block with the number 8, and block 8 lies behind the end of the file.
		for number := uint64(7); number < 7+test.ranges[0].count; number++ {
			if _, err := file.Read(number); err != ErrDamaged {
				t.Fatalf("%s: reading block %d: %v", test.name, number, err)
			}
		}

		if raw, err := file.Read(1); err != nil || !bytes.Equal(raw, valid) {
			t.Fatalf("%s: reading the valid block: %v", test.name, err)
		}

		if err := file.Rebuild(); err != nil {
			t.Fatalf("%s: rebuilding the file: %v", test.name, err)
		}

		expected := map[uint64][]byte{1: valid}
		for number := range test.rebuilt {
			expected[number] = test.content
		}
		testExpect(t, test.name+", rebuilt", random, file, version, expected)
	}
}

// testHeaderChange changes the header at the file offset in the data of a file and encodes it again.
func testHeaderChange(t *testing.T, data []byte, offset int64, change func(fields *headerFields)) {
	t.Helper()

	fields, err := decodeHeader(data[offset : offset+HeaderSize])
	if err != nil {
		t.Fatal(err)
	}

	change(fields)
	copy(data[offset:], encodeHeader(fields))
}

// TestHeaderInvalid checks that a file is rebuilt if a header states what the file cannot hold: another magic, more block ranges or reasons than a header has room for,
// a block range without a block, above the highest block number, in front of the first block or behind the end of the file, a block listed twice,
// and a next header that is the header itself, lies in front of it or behind the end of the file. The file holds all blocks after it.
func TestHeaderInvalid(t *testing.T) {
	random := testRandom(t)
	publicKey, _, version, _, blocks, data, headers, _ := testDamagedFile(t, random)
	last := headers[len(headers)-1]

	// raw changes bytes of the first header and sets its CRC.
	raw := func(change func(header []byte)) func(data []byte) {
		return func(data []byte) {
			change(data[:HeaderSize])
			binary.LittleEndian.PutUint32(data[1020:1024], crc32.ChecksumIEEE(data[:1020]))
		}
	}

	// fields changes the fields of the header at the file offset.
	fields := func(offset int64, change func(fields *headerFields)) func(data []byte) {
		return func(data []byte) { testHeaderChange(t, data, offset, change) }
	}

	for _, test := range []struct {
		name   string
		change func(data []byte)
	}{
		{"another magic", raw(func(header []byte) { header[random.Intn(len(magic))] ^= byte(1 + random.Intn(255)) })},
		{"100 block ranges", raw(func(header []byte) { binary.LittleEndian.PutUint16(header[68:70], 100) })},
		{"33 block ranges", raw(func(header []byte) { binary.LittleEndian.PutUint16(header[68:70], maxRanges+1) })},
		{"9 reasons", raw(func(header []byte) { binary.LittleEndian.PutUint16(header[70:72], MaxReasons+1) })},
		{"block range without a block", fields(0, func(fields *headerFields) { fields.ranges[random.Intn(maxRanges)].count = 0 })},
		{"block range above the highest block number", fields(0, func(fields *headerFields) {
			fields.ranges[random.Intn(maxRanges)] = blockRange{number: math.MaxUint64 - 1, count: 3, offset: HeaderSize}
		})},
		{"block range in front of the first block", fields(headers[1], func(fields *headerFields) { fields.ranges[0].offset = HeaderSize - 1 })},
		{"block range behind the end of the file", fields(headers[1], func(fields *headerFields) { fields.ranges[0].offset = int64(len(data)) })},
		{"block range at a negative offset", fields(headers[1], func(fields *headerFields) { fields.ranges[0].offset = -HeaderSize - 1 })},
		{"block listed twice", func(data []byte) {
			first, _ := decodeHeader(data[:HeaderSize])
			testHeaderChange(t, data, last, func(fields *headerFields) {
				fields.ranges = append(fields.ranges[:len(fields.ranges)-1], first.ranges[random.Intn(maxRanges)])
			})
		}},
		{"next header is the header", fields(headers[1], func(fields *headerFields) { fields.next = headers[1] })},
		{"next header in front of the header", fields(last, func(fields *headerFields) { fields.next = headers[len(headers)-2] })},
		{"next header behind the end of the file", fields(last, func(fields *headerFields) { fields.next = int64(len(data)) - random.Int63n(HeaderSize) })},
		{"next header at a negative offset", fields(last, func(fields *headerFields) { fields.next = -1 - random.Int63n(1<<40) })},
		{"size of another file", fields(0, func(fields *headerFields) { fields.size += 1 - 2*int64(random.Intn(2)) })},
	} {
		changed := bytes.Clone(data)
		test.change(changed)

		if bytes.Equal(changed, data) {
			t.Fatalf("%s: the file is not changed", test.name)
		}

		file := testOpen(t, testWrite(t, publicKey, changed), publicKey, false)
		if !file.Rebuilt() {
			t.Fatalf("%s: the file was not rebuilt", test.name)
		}

		testExpect(t, test.name, random, file, version, blocks)
		testExpect(t, test.name+", opened again", random, testReopen(t, test.name, file), version, blocks)
	}

	// A file whose only block range is one without a block, with the number 0.
	file := testOpen(t, testCraft(t, publicKey, version, []blockRange{{number: 0, count: 0, offset: HeaderSize}}, make([]byte, 200)), publicKey, false)
	if !file.Rebuilt() {
		t.Fatal("only block range without a block: the file was not rebuilt")
	}
	testExpect(t, "only block range without a block", random, file, version, nil)
}

// TestAppendListedLast checks a block that follows the last block of the block range that the last header lists last, with that block range in front of another one in the file:
// it starts a block range.
func TestAppendListedLast(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)

	blocks := make(map[uint64][]byte)
	for _, number := range []uint64{5, 6, 7, 20, 8} {
		blocks[number] = testBlock(random, privateKey, 0, number, blockHeaderSize+random.Intn(300))
	}

	behind := HeaderSize + int64(len(blocks[5])+len(blocks[6])+len(blocks[7]))
	ranges := []blockRange{{number: 20, count: 1, offset: behind}, {number: 5, count: 3, offset: HeaderSize}}

	file := testOpen(t, testCraft(t, publicKey, 0, ranges, slices.Concat(blocks[5], blocks[6], blocks[7], blocks[20])), publicKey, false)
	if file.Rebuilt() {
		t.Fatal("the file was rebuilt when it was opened")
	}

	if err := file.Append(blocks[8], nil); err != nil {
		t.Fatal(err)
	} else if len(file.headers[0].runs) != 3 {
		t.Fatalf("%d block ranges, expected 3", len(file.headers[0].runs))
	}

	testExpect(t, "block appended", random, file, 0, blocks)
	testExpect(t, "block appended, opened again", random, testReopen(t, "block appended", file), 0, blocks)
}

// TestReplaceFails checks that the file stays as it is, and in use, if it cannot be replaced: the temporary file cannot be written, or the file is open a second time.
func TestReplaceFails(t *testing.T) {
	random := testRandom(t)
	publicKey, privateKey := testKey(t, random)
	file := testOpen(t, filepath.Join(t.TempDir(), FileName(publicKey)), publicKey, true)
	blocks := testFill(t, random, file, privateKey, testNumbers(random, 40), 300)
	data := testFileBytes(t, file.path)

	// expect checks that the file is as it was and takes a further block.
	expect := func(name string) {
		t.Helper()

		if !bytes.Equal(testFileBytes(t, file.path), data) || file.Failed() != nil {
			t.Fatalf("%s: the file changed, or it states the failure %v", name, file.Failed())
		}
		testExpect(t, name, random, file, 0, blocks)

		number := uint64(1000 + len(blocks))
		blocks[number] = testBlock(random, privateKey, 0, number, 200)
		if err := file.Append(blocks[number], nil); err != nil {
			t.Fatalf("%s: appending a block: %v", name, err)
		}

		testExpect(t, name+", further block", random, file, 0, blocks)
		data = testFileBytes(t, file.path)
	}

	// A directory with a file in it has the name of the temporary file.
	if err := os.MkdirAll(filepath.Join(file.path+tempSuffix, "directory"), 0777); err != nil {
		t.Fatal(err)
	}

	if err := file.Reset(1); err == nil {
		t.Fatal("temporary file cannot be written: the file was replaced")
	}
	expect("temporary file cannot be written")

	if err := os.RemoveAll(file.path + tempSuffix); err != nil {
		t.Fatal(err)
	}

	// The file is open a second time. On Windows such a file is not replaced.
	if runtime.GOOS == "windows" {
		second, err := os.Open(file.path)
		if err != nil {
			t.Fatal(err)
		}

		if err = file.Rebuild(); err == nil {
			t.Fatal("file open a second time: the file was replaced")
		} else if _, errStat := os.Stat(file.path + tempSuffix); !errors.Is(errStat, fs.ErrNotExist) {
			t.Fatalf("file open a second time: the temporary file is there: %v", errStat)
		} else if file.Rebuilt() {
			t.Fatal("file open a second time: the file states that it was rebuilt")
		}
		expect("file open a second time")

		if err = second.Close(); err != nil {
			t.Fatal(err)
		}
	}

	if err := file.Reset(1); err != nil {
		t.Fatal(err)
	}
	testExpect(t, "replaced", random, file, 1, nil)
}

// TestOpenChecked checks the check of the blocks that a file is rebuilt from when it is opened: it is called with each block in ascending order of the block numbers
// before the file is changed, and an error of it leaves the file as it is and is returned. A file whose headers describe it is opened without the check.
func TestOpenChecked(t *testing.T) {
	random := testRandom(t)
	publicKey, _, version, _, blocks, data, _, _ := testDamagedFile(t, random)

	var numbers []uint64
	for number := range blocks {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)

	errCheck := errors.New("test: the blocks are refused")

	// open opens a file with the data. The check notes the numbers of its blocks and refuses the block with the count. When it refuses, it compares the file with the data.
	open := func(name string, data []byte, refuse int) (file *File, called []uint64, err error) {
		t.Helper()
		path := testWrite(t, publicKey, data)

		file, err = OpenChecked(path, publicKey, false, func(raw []byte) error {
			if !bytes.Equal(raw, blocks[blockNumber(raw)]) {
				t.Fatalf("%s: the check was called with data that is not block %d", name, blockNumber(raw))
			}

			if called = append(called, blockNumber(raw)); len(called) == refuse {
				if written := testFileBytes(t, path); !bytes.Equal(written, data) {
					t.Fatalf("%s: the file was changed before the check of block %d", name, blockNumber(raw))
				}
				return errCheck
			}
			return nil
		})

		if err != nil {
			if file != nil {
				t.Fatalf("%s: a file was returned with the error", name)
			} else if written := testFileBytes(t, path); !bytes.Equal(written, data) {
				t.Fatalf("%s: the file was changed", name)
			} else if _, errStat := os.Stat(path + tempSuffix); !errors.Is(errStat, fs.ErrNotExist) {
				t.Fatalf("%s: a temporary file lies beside the file (%v)", name, errStat)
			}
			return nil, called, err
		}
		t.Cleanup(func() { file.Close() })

		return file, called, nil
	}

	// A file whose headers describe it.
	if file, called, err := open("file as it was written", data, 1); err != nil || len(called) != 0 || file.Rebuilt() {
		t.Fatalf("file as it was written: %v, check called for %d blocks", err, len(called))
	}

	// A file with a byte changed in its first header, and one that is cut by a byte.
	damaged := bytes.Clone(data)
	damaged[random.Intn(HeaderSize)] ^= byte(1 + random.Intn(255))

	for name, changed := range map[string][]byte{"byte changed in the first header": damaged, "file cut by a byte": data[:len(data)-1]} {
		// The last block in the file is the one that is not whole in the file that is cut.
		expected := numbers
		if name == "file cut by a byte" {
			expected = nil
			whole := testOpen(t, testWrite(t, publicKey, changed), publicKey, false)
			for _, number := range numbers {
				if whole.Stored(number) {
					expected = append(expected, number)
				}
			}

			if len(expected) != len(numbers)-1 {
				t.Fatalf("%s: %d of %d blocks are whole, expected all but one", name, len(expected), len(numbers))
			}
		}

		file, called, err := open(name, changed, 0)
		if err != nil || !slices.Equal(called, expected) || !file.Rebuilt() || file.Count() != uint64(len(expected)) {
			t.Fatalf("%s: %v, check called for the blocks %v, expected %v", name, err, called, expected)
		} else if file.Version() != version {
			t.Fatalf("%s: file of the version %d, expected %d", name, file.Version(), version)
		}

		// The check refuses the first block, one in the middle, and the last one.
		for _, refuse := range []int{1, 2 + random.Intn(len(expected)-2), len(expected)} {
			if _, called, err := open(name, changed, refuse); !errors.Is(err, errCheck) || !slices.Equal(called, expected[:refuse]) {
				t.Fatalf("%s, block %d refused: %v, check called for the blocks %v", name, refuse, err, called)
			}
		}
	}

	// Rebuild is not checked.
	file, _, err := open("rebuild", data, 1)
	if err != nil {
		t.Fatal(err)
	} else if err = file.Rebuild(); err != nil || file.Count() != uint64(len(numbers)) {
		t.Fatalf("rebuild: %v, %d blocks", err, file.Count())
	}
}
