/*
File Name:  Hash Tree_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package hashtree

import (
	"bytes"
	"math"
	"math/rand"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/bao"
)

// testSeed is the seed of every random choice of the tests. It is random in each run and logged by every test that uses it. Set it here to repeat a run.
var testSeed = time.Now().UnixNano()

// testRandom returns the random generator of a test and logs the seed. Each test uses a stream of its own.
func testRandom(t *testing.T, stream int64) *rand.Rand {
	t.Logf("seed %d", testSeed)
	return rand.New(rand.NewSource(testSeed + stream))
}

// testBuffer is a file in memory that is written at any offset.
type testBuffer struct {
	data []byte
}

func (buffer *testBuffer) WriteAt(p []byte, offset int64) (n int, err error) {
	if size := int(offset) + len(p); size > len(buffer.data) {
		buffer.data = append(buffer.data, make([]byte, size-len(buffer.data))...)
	}

	return copy(buffer.data[offset:], p), nil
}

// testEndless is data without an end.
type testEndless struct{}

func (testEndless) Read(p []byte) (n int, err error) {
	return len(p), nil
}

// testFile returns a file of the size with random data, its blake3 hash and its encoded hash tree.
func testFile(t *testing.T, random *rand.Rand, size int) (data, hash, tree []byte) {
	t.Helper()

	data = make([]byte, size)
	random.Read(data)

	buffer := &testBuffer{}
	hash, err := Create(buffer, bytes.NewReader(data), uint64(size))
	if err != nil {
		t.Fatalf("file of %d bytes: %v", size, err)
	}

	return data, hash, buffer.data
}

// testSizes are sizes of files: without a fragment, of one fragment, and of several fragments with a last fragment of one byte, of a whole fragment and of a size between.
func testSizes(random *rand.Rand) (sizes []int) {
	sizes = []int{0, 1, FragmentSize - 1, FragmentSize, FragmentSize + 1, 2 * FragmentSize, 2*FragmentSize + 1, 3 * FragmentSize, 4 * FragmentSize, 5*FragmentSize - 1, 8*FragmentSize + 1, 5<<20 + 123}

	for n := 0; n < 3; n++ {
		sizes = append(sizes, 1+random.Intn(24*FragmentSize))
	}

	return sizes
}

// TestSize checks the number of fragments and the size of the encoded hash tree by the size of the file, and the size of the fragment at an offset.
func TestSize(t *testing.T) {
	for _, test := range []struct {
		fileSize  uint64
		fragments uint64
		treeSize  uint64
	}{
		{0, 0, 0},
		{1, 1, 0},
		{262143, 1, 0},
		{262144, 1, 0},
		{262145, 2, 64},
		{524288, 2, 64},
		{524289, 3, 128},
		{100 << 20, 400, 25536},
		{1 << 30, 4096, 262080},
		{1 << 40, 4194304, 268435392},
		{math.MaxUint64, 1 << 46, (1<<46 - 1) * 64},
	} {
		if fragments := Fragments(test.fileSize); fragments != test.fragments {
			t.Errorf("file of %d bytes: %d fragments, expected %d", test.fileSize, fragments, test.fragments)
		}
		if treeSize := Size(test.fileSize); treeSize != test.treeSize {
			t.Errorf("file of %d bytes: hash tree of %d bytes, expected %d", test.fileSize, treeSize, test.treeSize)
		}
	}

	for _, test := range []struct {
		fileSize, offset uint64
		size             uint64
		valid            bool
	}{
		{0, 0, 0, false},
		{1, 0, 1, true},
		{1, 1, 0, false},
		{262144, 0, 262144, true},
		{262144, 262144, 0, false},
		{262145, 0, 262144, true},
		{262145, 262144, 1, true},
		{262145, 1, 0, false},
		{262145, 262143, 0, false},
		{1000000, 524288, 262144, true},
		{1000000, 786432, 213568, true},
		{1000000, 1048576, 0, false},
		{math.MaxUint64, math.MaxUint64 - 262143, 262143, true},
	} {
		if size, valid := FragmentLength(test.fileSize, test.offset); size != test.size || valid != test.valid {
			t.Errorf("file of %d bytes, offset %d: fragment of %d bytes, valid %t, expected %d, %t", test.fileSize, test.offset, size, valid, test.size, test.valid)
		}
	}
}

// TestCreate checks the hash tree that is computed for a file: the hash returned is the blake3 hash of the file, the encoded tree has a node for each fragment but one,
// every node is valid from the root node on, and the tree is the encoding of the blake3 module without the size of the data.
func TestCreate(t *testing.T) {
	random := testRandom(t, 1)

	for _, size := range testSizes(random) {
		data, hash, tree := testFile(t, random, size)

		if sum := blake3.Sum256(data); !bytes.Equal(hash, sum[:]) {
			t.Errorf("file of %d bytes: hash %x, the blake3 hash is %x", size, hash, sum)
		}

		if uint64(len(tree)) != Size(uint64(size)) {
			t.Fatalf("file of %d bytes: hash tree of %d bytes, expected %d", size, len(tree), Size(uint64(size)))
		} else if size > FragmentSize && len(tree) != (int(Fragments(uint64(size)))-1)*64 {
			t.Fatalf("file of %d bytes, %d fragments: hash tree of %d bytes", size, Fragments(uint64(size)), len(tree))
		}

		verifier, err := NewVerifier(hash, uint64(size))
		if err != nil {
			t.Fatal(err)
		}
		for offset := 0; offset < len(tree); offset += NodeSize {
			if !verifier.Node(tree[offset : offset+NodeSize]) {
				t.Fatalf("file of %d bytes: the node at %d is not valid", size, offset)
			}
		}
		if !verifier.Complete() {
			t.Errorf("file of %d bytes: the hash tree is not complete after its last node", size)
		}

		if encoded, _ := bao.EncodeBuf(data, 8, true); !bytes.Equal(tree, encoded[8:]) {
			t.Errorf("file of %d bytes: the hash tree is not the encoding of the blake3 module", size)
		}
	}

	// A file that ends before its size has no hash tree.
	if _, err := Create(&testBuffer{}, bytes.NewReader(make([]byte, 3*FragmentSize-1)), 3*FragmentSize); err == nil {
		t.Errorf("a file that ends before its size has a hash tree")
	}

	// A size above the limit is refused before any data is read.
	done := make(chan error, 1)
	go func() {
		_, err := Create(&testBuffer{}, testEndless{}, math.MaxInt64+1)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Errorf("a file above the limit of the size has a hash tree")
		}
	case <-time.After(5 * time.Second):
		t.Errorf("a file above the limit of the size is read")
	}
}

// testVerify returns the count of nodes of the encoded hash tree that are valid from the start on, and whether the hash tree is complete with them.
func testVerify(t *testing.T, hash []byte, fileSize uint64, tree []byte) (nodes int, complete bool) {
	t.Helper()

	verifier, err := NewVerifier(hash, fileSize)
	if err != nil {
		t.Fatal(err)
	}

	for ; (nodes+1)*NodeSize <= len(tree) && verifier.Node(tree[nodes*NodeSize:(nodes+1)*NodeSize]); nodes++ {
	}

	if verifier.Nodes() != uint64(nodes) {
		t.Fatalf("the verifier counts %d nodes after %d valid nodes", verifier.Nodes(), nodes)
	}

	return nodes, verifier.Complete()
}

// TestVerifier checks the nodes of an encoded hash tree in their sequence. Every first part of the tree is valid as far as it goes, and the tree is complete with its last node only.
// A node with one bit flipped is not valid, and the nodes before it are. After it the same node is the next one: the node as it was is valid, and the tree continues.
// A node that follows the last one is not valid. A file of one fragment has no node.
func TestVerifier(t *testing.T) {
	random := testRandom(t, 2)

	for _, size := range testSizes(random) {
		_, hash, tree := testFile(t, random, size)
		count := len(tree) / NodeSize

		for part := 0; part <= count; part++ {
			if nodes, complete := testVerify(t, hash, uint64(size), tree[:part*NodeSize]); nodes != part || complete != (part == count) {
				t.Fatalf("file of %d bytes, first %d of %d nodes: %d valid, complete %t", size, part, count, nodes, complete)
			}
		}

		for node := 0; node < count; node++ {
			bit := random.Intn(NodeSize * 8)
			tree[node*NodeSize+bit/8] ^= 1 << (bit % 8)
			nodes, complete := testVerify(t, hash, uint64(size), tree)
			tree[node*NodeSize+bit/8] ^= 1 << (bit % 8)

			if nodes != node || complete {
				t.Fatalf("file of %d bytes, bit %d of node %d flipped: %d nodes valid, complete %t", size, bit, node, nodes, complete)
			}
		}

		// The verifier stays at a node that is not valid.
		verifier, _ := NewVerifier(hash, uint64(size))
		for node := 0; node < count; node++ {
			other := bytes.Clone(tree[node*NodeSize : (node+1)*NodeSize])
			other[random.Intn(NodeSize)] ^= 0x80

			if verifier.Node(other) {
				t.Fatalf("file of %d bytes: node %d with a bit flipped is valid", size, node)
			} else if verifier.Node(tree[node*NodeSize : node*NodeSize+NodeSize-1]) {
				t.Fatalf("file of %d bytes: node %d without its last byte is valid", size, node)
			} else if !verifier.Node(tree[node*NodeSize : (node+1)*NodeSize]) {
				t.Fatalf("file of %d bytes: node %d is not valid after a node that was not valid", size, node)
			}
		}

		if !verifier.Complete() || verifier.Nodes() != uint64(count) {
			t.Fatalf("file of %d bytes: complete %t with %d of %d nodes", size, verifier.Complete(), verifier.Nodes(), count)
		}

		// A node after the last one is not valid: neither the root node again, nor the last node.
		if count > 0 && (verifier.Node(tree[:NodeSize]) || verifier.Node(tree[len(tree)-NodeSize:])) {
			t.Errorf("file of %d bytes: a node after the last node is valid", size)
		}
	}

	// The nodes are those of the file with the hash: the tree of another file, and the tree checked against another hash, end at the root node.
	_, hash1, tree1 := testFile(t, random, 5*FragmentSize)
	_, hash2, tree2 := testFile(t, random, 5*FragmentSize)

	if nodes, _ := testVerify(t, hash1, 5*FragmentSize, tree2); nodes != 0 {
		t.Errorf("%d nodes of the hash tree of another file are valid", nodes)
	}
	if nodes, _ := testVerify(t, hash2, 5*FragmentSize, tree1); nodes != 0 {
		t.Errorf("%d nodes are valid against the hash of another file", nodes)
	}

	if _, err := NewVerifier(hash1[:31], 5*FragmentSize); err == nil {
		t.Errorf("verifier for a hash of 31 bytes")
	}
}

// TestVerifierSize checks the hash tree against the size of the file. The tree of a file with another number of fragments is not valid or not complete.
// With the same number of fragments the tree is valid for another size: the size is checked with the last fragment, see TestFragmentValid.
func TestVerifierSize(t *testing.T) {
	random := testRandom(t, 3)
	_, hash, tree := testFile(t, random, 5*FragmentSize)

	for _, test := range []struct {
		fileSize uint64
		nodes    int
		complete bool
	}{
		{5 * FragmentSize, 4, true},
		{5*FragmentSize - 1, 4, true},
		{4*FragmentSize + 1, 4, true},
		{4 * FragmentSize, 2, false},
		{5*FragmentSize + 1, 4, false},
		{FragmentSize, 0, true},
	} {
		if nodes, complete := testVerify(t, hash, test.fileSize, tree); nodes != test.nodes || complete != test.complete {
			t.Errorf("hash tree of 5 fragments against a file of %d bytes: %d nodes valid, complete %t, expected %d, %t", test.fileSize, nodes, complete, test.nodes, test.complete)
		}
	}
}

// TestVerifierAt checks a verifier that continues after the first nodes of a hash tree, for every count of nodes: the nodes that follow are valid up to the last one,
// and a node with a bit flipped is not. The nodes above the node that follows are read and checked: with a bit flipped in one of them there is no verifier.
func TestVerifierAt(t *testing.T) {
	random := testRandom(t, 4)

	for _, size := range testSizes(random) {
		_, hash, tree := testFile(t, random, size)
		count := len(tree) / NodeSize

		for stored := 0; stored <= count; stored++ {
			verifier, err := NewVerifierAt(hash, uint64(size), bytes.NewReader(tree[:stored*NodeSize]), uint64(stored))
			if err != nil {
				t.Fatalf("file of %d bytes, %d of %d nodes stored: %v", size, stored, count, err)
			} else if verifier.Nodes() != uint64(stored) || verifier.Complete() != (stored == count) {
				t.Fatalf("file of %d bytes, %d of %d nodes stored: verifier at %d nodes, complete %t", size, stored, count, verifier.Nodes(), verifier.Complete())
			}

			for node := stored; node < count; node++ {
				other := bytes.Clone(tree[node*NodeSize : (node+1)*NodeSize])
				other[random.Intn(NodeSize)] ^= 1

				if verifier.Node(other) {
					t.Fatalf("file of %d bytes, %d nodes stored: node %d with a bit flipped is valid", size, stored, node)
				} else if !verifier.Node(tree[node*NodeSize : (node+1)*NodeSize]) {
					t.Fatalf("file of %d bytes, %d nodes stored: node %d is not valid", size, stored, node)
				}
			}

			if !verifier.Complete() || verifier.Nodes() != uint64(count) {
				t.Fatalf("file of %d bytes, %d nodes stored: complete %t with %d of %d nodes", size, stored, verifier.Complete(), verifier.Nodes(), count)
			}
		}

		if _, err := NewVerifierAt(hash, uint64(size), bytes.NewReader(tree), uint64(count)+1); err == nil {
			t.Errorf("file of %d bytes: verifier after %d nodes of %d", size, count+1, count)
		}
	}

	// A file of 8 fragments has 7 nodes: the root node, the 3 nodes of the fragments 0 to 3, the 3 nodes of the fragments 4 to 7.
	// Node 5 follows the root node and node 4, which are read. The nodes 1 to 3 are a part of the tree that is stored whole.
	// Node 4 follows the root node, and node 2 the root node and node 1.
	_, hash, tree := testFile(t, random, 8*FragmentSize)

	for _, test := range []struct {
		stored int
		read   []bool
	}{
		{5, []bool{true, false, false, false, true}},
		{4, []bool{true, false, false, false}},
		{2, []bool{true, true}},
	} {
		for node, read := range test.read {
			other := bytes.Clone(tree)
			other[node*NodeSize+random.Intn(NodeSize)] ^= 1

			if _, err := NewVerifierAt(hash, 8*FragmentSize, bytes.NewReader(other), uint64(test.stored)); (err != nil) != read {
				t.Errorf("verifier after %d nodes with a bit flipped in node %d: error %v, the node is read %t", test.stored, node, err, read)
			}
		}
	}

	// The nodes stored end before the count.
	if _, err := NewVerifierAt(hash, 8*FragmentSize, bytes.NewReader(tree[:4*NodeSize]), 5); err == nil {
		t.Errorf("verifier after 5 nodes of which 4 are stored")
	}
}

// TestFragmentValid checks the fragments of a file against its hash tree. Each fragment is valid at its offset. It is not valid with one bit flipped, at the offset of another fragment,
// without its last byte or with a byte more, and with a bit flipped in a node above it. The last fragment is not valid for a file of another size.
// The fragment of a file of one fragment is checked against the file hash, without a hash tree.
func TestFragmentValid(t *testing.T) {
	random := testRandom(t, 5)

	expect := func(name string, expected bool, hash []byte, fileSize, offset uint64, data, tree []byte) {
		t.Helper()

		if valid, err := FragmentValid(hash, fileSize, offset, data, bytes.NewReader(tree)); err != nil {
			t.Fatalf("file of %d bytes, fragment at %d, %s: %v", fileSize, offset, name, err)
		} else if valid != expected {
			t.Fatalf("file of %d bytes, fragment at %d, %s: valid %t", fileSize, offset, name, valid)
		}
	}

	for _, size := range testSizes(random) {
		data, hash, tree := testFile(t, random, size)
		fileSize := uint64(size)

		for offset := uint64(0); offset < fileSize; offset += FragmentSize {
			fragment := data[offset:min(offset+FragmentSize, fileSize)]
			expect("as it is", true, hash, fileSize, offset, fragment, tree)

			bit := random.Intn(len(fragment) * 8)
			fragment[bit/8] ^= 1 << (bit % 8)
			expect("with a bit flipped", false, hash, fileSize, offset, fragment, tree)
			fragment[bit/8] ^= 1 << (bit % 8)

			expect("without its last byte", false, hash, fileSize, offset, fragment[:len(fragment)-1], tree)
			expect("with a byte more", false, hash, fileSize, offset, append(bytes.Clone(fragment), 0), tree)
			expect("without data", false, hash, fileSize, offset, nil, tree)
			expect("at an offset that is not the start of a fragment", false, hash, fileSize, offset+1, fragment[1:], tree)

			// The data of the fragment at the offset of each other fragment of that size.
			for other := uint64(0); other < fileSize; other += FragmentSize {
				if other != offset && min(other+FragmentSize, fileSize)-other == uint64(len(fragment)) {
					expect("with the data of another fragment", false, hash, fileSize, other, fragment, tree)
				}
			}
		}

		expect("at the end of the file", false, hash, fileSize, fileSize, nil, tree)

		// The last fragment, and the file of one byte less or more: the hash tree does not state the size of the file.
		if size > 0 {
			last := (fileSize - 1) / FragmentSize * FragmentSize
			if last < fileSize-1 {
				expect("the last fragment of a file of a byte less", false, hash, fileSize-1, last, data[last:fileSize-1], tree)
			}
			if fileSize%FragmentSize != 0 {
				expect("the last fragment of a file of a byte more", false, hash, fileSize+1, last, append(bytes.Clone(data[last:]), 0), tree)
			}
		}
	}

	// A file of 8 fragments: fragment 5 is under the root node, node 4 (fragments 4 to 7) and node 5 (fragments 4 and 5).
	data, hash, tree := testFile(t, random, 8*FragmentSize)
	fragment := data[5*FragmentSize : 6*FragmentSize]

	for node, above := range []bool{true, false, false, false, true, true, false} {
		other := bytes.Clone(tree)
		other[node*NodeSize+random.Intn(NodeSize)] ^= 1
		expect("with a bit flipped in a node", !above, hash, 8*FragmentSize, 5*FragmentSize, fragment, other)
	}

	// A hash tree that ends before a node above the fragment, and a hash of another size.
	if valid, err := FragmentValid(hash, 8*FragmentSize, 5*FragmentSize, fragment, bytes.NewReader(tree[:5*NodeSize])); valid || err == nil {
		t.Errorf("fragment against a hash tree that ends before its nodes: valid %t, error %v", valid, err)
	}
	if valid, err := FragmentValid(hash[:31], 8*FragmentSize, 5*FragmentSize, fragment, bytes.NewReader(tree)); valid || err == nil {
		t.Errorf("fragment against a hash of 31 bytes: valid %t, error %v", valid, err)
	}

	// A file of one fragment is checked without a hash tree, and against the hash of that file.
	data, hash, _ = testFile(t, random, 1000)
	_, hashOther, _ := testFile(t, random, 1000)

	expect("file of one fragment", true, hash, 1000, 0, data, nil)
	expect("file of one fragment against the hash of another file", false, hashOther, 1000, 0, data, nil)
}
