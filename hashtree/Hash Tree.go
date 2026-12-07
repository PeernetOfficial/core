/*
File Name:  Hash Tree.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The hash tree of a file (whitepaper § Blockchain, Hash Tree).

The blake3 hash of a file is the chaining value of the root node of a binary tree over the file. A file is divided into fragments of 262,144 bytes; the last fragment may be shorter.
Each fragment is the data under one node of that tree, and the hash of a fragment is the chaining value of that node. The hash tree of a file is the nodes above the fragments:
n - 1 nodes for a file of n fragments. A file of at most 262,144 bytes has no hash tree; the hash of its fragment is the file hash.

The hash tree is encoded as its nodes in sequence, starting with the root node. A node is followed by the nodes under its left child, then by the nodes under its right child. Each node is encoded as:

Offset  Size    Info
0       32      Chaining value of the left child
32      32      Chaining value of the right child

A node is valid if its chaining value is the one that its parent node states for it; the root node is valid if its chaining value is the file hash.
A fragment is valid if its hash is the chaining value that its parent node states for it, or the file hash if the file has no hash tree.
*/

package hashtree

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/bits"

	"lukechampine.com/blake3/bao"
	"lukechampine.com/blake3/guts"
)

// FragmentSize is the size of a fragment of a file in bytes. The last fragment of a file may be shorter.
const FragmentSize = 262144

// NodeSize is the size of an encoded node of the hash tree: the chaining values of its left and of its right child.
const NodeSize = 64

// hashSize is the size of a blake3 hash and of a chaining value.
const hashSize = 32

// fragmentGroup is the size of a fragment as the blake3 module counts it: 2^8 chunks of 1024 bytes.
const fragmentGroup = 8

// Fragments returns the number of fragments of a file of the size.
func Fragments(fileSize uint64) (count uint64) {
	count = fileSize / FragmentSize
	if fileSize%FragmentSize != 0 {
		count++
	}

	return count
}

// Size returns the size of the encoded hash tree of a file of the size. It is 0 for a file of at most one fragment, which has no hash tree.
func Size(fileSize uint64) (size uint64) {
	if fileSize == 0 {
		return 0
	}

	return (Fragments(fileSize) - 1) * NodeSize
}

// FragmentLength returns the size of the fragment that starts at the offset of a file of the size. valid is false if no fragment of the file starts at the offset.
func FragmentLength(fileSize, offset uint64) (size uint64, valid bool) {
	if offset >= fileSize || offset%FragmentSize != 0 {
		return 0, false
	}

	return min(FragmentSize, fileSize-offset), true
}

// split returns the size of the data under the left child of a node with data of the size under it, which is above the size of a fragment:
// the largest power of two below the size. The remainder is the data under the right child.
func split(size uint64) (left uint64) {
	return uint64(1) << (bits.Len64(size-1) - 1)
}

// chainingValue returns the 32 bytes as the chaining value that the blake3 module computes with.
func chainingValue(data []byte) (value [8]uint32) {
	for n := range value {
		value[n] = binary.LittleEndian.Uint32(data[4*n:])
	}

	return value
}

// treeWriter writes the encoding of the blake3 module at the offset of the hash tree: that encoding starts with the size of the data, 8 bytes, which is left out.
type treeWriter struct {
	tree io.WriterAt
}

func (writer treeWriter) WriteAt(p []byte, offset int64) (n int, err error) {
	if offset < 8 {
		return len(p), nil
	}

	return writer.tree.WriteAt(p, offset-8)
}

// Create computes the hash tree of a file and writes the encoded hash tree to tree. The file is the size of bytes read from data.
// It returns the blake3 hash of the file. Nothing is written for a file of at most one fragment.
func Create(tree io.WriterAt, data io.Reader, fileSize uint64) (fileHash []byte, err error) {
	if fileSize > math.MaxInt64 {
		return nil, errors.New("hash tree: size of the file exceeds the limit")
	}

	root, err := bao.Encode(treeWriter{tree}, data, int64(fileSize), fragmentGroup, true)
	if err != nil {
		return nil, err
	}

	return root[:], nil
}

// expected is a node or a fragment that follows in the sequence of the hash tree, as its parent node states it.
type expected struct {
	value [8]uint32 // Chaining value that the parent node states for it. The file hash for the root.
	size  uint64    // Size of the file data under it. A fragment if it is at most the size of a fragment.
	flags uint32    // Flags of the node: the root flag for the root, 0 otherwise.
}

// Verifier checks the nodes of an encoded hash tree in their sequence against the file hash. Each node is checked on its own, against the chaining value that its parent node stated for it.
type Verifier struct {
	pending []expected // The nodes that follow, the next one last. A fragment is not kept.
	nodes   uint64     // Count of nodes that were checked and are valid
}

// NewVerifier returns a verifier for the hash tree of the file with the hash and the size. The first node to check is the root node.
func NewVerifier(fileHash []byte, fileSize uint64) (verifier *Verifier, err error) {
	if len(fileHash) != hashSize {
		return nil, errors.New("hash tree: invalid file hash")
	}

	verifier = &Verifier{}
	verifier.push(expected{value: chainingValue(fileHash), size: fileSize, flags: guts.FlagRoot})

	return verifier, nil
}

// NewVerifierAt returns a verifier that continues after the first nodes of the hash tree of the file: the count of nodes that are stored in tree, from its start on.
// It reads from tree the nodes above the node that follows, and checks them. The other nodes that are stored are taken as valid.
func NewVerifierAt(fileHash []byte, fileSize uint64, tree io.ReaderAt, nodes uint64) (verifier *Verifier, err error) {
	if nodes > Size(fileSize)/NodeSize {
		return nil, errors.New("hash tree: count of nodes exceeds the hash tree")
	} else if verifier, err = NewVerifier(fileHash, fileSize); err != nil {
		return nil, err
	}

	var node [NodeSize]byte

	// index is the place of the next node in the sequence. While it is stored, it is the root of a part of the tree that is stored whole, which is skipped,
	// or one of the nodes above the node that follows, which is read.
	for index := uint64(0); index < nodes; {
		if count := Fragments(verifier.pending[len(verifier.pending)-1].size) - 1; count <= nodes-index {
			verifier.pending = verifier.pending[:len(verifier.pending)-1]
			index += count
			continue
		}

		if _, err = tree.ReadAt(node[:], int64(index*NodeSize)); err != nil {
			return nil, err
		} else if !verifier.Node(node[:]) {
			return nil, errors.New("hash tree: a node that is stored is not valid")
		}
		index++
	}

	verifier.nodes = nodes

	return verifier, nil
}

// push adds what follows a node in the sequence. A fragment has no node and is left out.
func (verifier *Verifier) push(next expected) {
	if next.size > FragmentSize {
		verifier.pending = append(verifier.pending, next)
	}
}

// Node checks the next node of the sequence. It returns false if the node is not valid, and if the hash tree is complete. After a node that is not valid, the same node is the next one.
func (verifier *Verifier) Node(node []byte) (valid bool) {
	if len(node) != NodeSize || len(verifier.pending) == 0 {
		return false
	}

	next := verifier.pending[len(verifier.pending)-1]
	left, right := chainingValue(node[:hashSize]), chainingValue(node[hashSize:])

	if guts.ChainingValue(guts.ParentNode(left, right, &guts.IV, next.flags)) != next.value {
		return false
	}

	// The node is followed by the nodes under its left child, then by the nodes under its right child.
	sizeLeft := split(next.size)

	verifier.pending = verifier.pending[:len(verifier.pending)-1]
	verifier.push(expected{value: right, size: next.size - sizeLeft})
	verifier.push(expected{value: left, size: sizeLeft})
	verifier.nodes++

	return true
}

// Nodes returns the count of nodes that were checked and are valid, including the nodes that the verifier continued after.
func (verifier *Verifier) Nodes() (count uint64) {
	return verifier.nodes
}

// Complete returns whether all nodes of the hash tree were checked and are valid.
func (verifier *Verifier) Complete() bool {
	return len(verifier.pending) == 0
}

// FragmentValid checks a fragment of the file with the hash and the size: the data of the fragment that starts at the offset.
// tree is the encoded hash tree of the file; the nodes above the fragment are read from it and checked. It is not read for a file of one fragment, which is checked against the file hash.
// valid is false if the data is not that of the fragment, if no fragment of the file starts at the offset, and if a node above the fragment is not valid.
func FragmentValid(fileHash []byte, fileSize, offset uint64, data []byte, tree io.ReaderAt) (valid bool, err error) {
	if len(fileHash) != hashSize {
		return false, errors.New("hash tree: invalid file hash")
	} else if size, valid := FragmentLength(fileSize, offset); !valid || uint64(len(data)) != size {
		return false, nil
	}

	// The blake3 module checks the data against the file hash through the nodes above it: the size of the file, then those nodes from the root node on.
	nodes := binary.LittleEndian.AppendUint64(nil, fileSize)

	for index, start, size := uint64(0), uint64(0), fileSize; size > FragmentSize; {
		var node [NodeSize]byte
		if _, err = tree.ReadAt(node[:], int64(index*NodeSize)); err != nil {
			return false, err
		}
		nodes = append(nodes, node[:]...)

		// The node is followed by the nodes under its left child, then by the nodes under its right child.
		if sizeLeft := split(size); offset < start+sizeLeft {
			index, size = index+1, sizeLeft
		} else {
			index, start, size = index+Fragments(sizeLeft), start+sizeLeft, size-sizeLeft
		}
	}

	return bao.DecodeSlice(io.Discard, io.MultiReader(bytes.NewReader(nodes), bytes.NewReader(data)), fragmentGroup, offset, uint64(len(data)), [hashSize]byte(fileHash))
}
