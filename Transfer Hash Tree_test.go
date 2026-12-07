/*
File Name:  Transfer Hash Tree_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// requestHashTree waits for the next message sent and returns it. It fails the test unless that is one request for a hash tree.
func (watch *testTransferWatch) requestHashTree(t *testing.T, name string) (request *protocol.MessageTransfer) {
	t.Helper()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		transfers, getBlocks := watch.take()

		if len(transfers) == 1 && len(getBlocks) == 0 && transfers[0].Control == protocol.TransferControlRequestHashTree {
			return transfers[0]
		} else if len(transfers)+len(getBlocks) > 0 {
			t.Fatalf("%s: %d Transfer and %d Get Block messages sent, expected one request for a hash tree", name, len(transfers), len(getBlocks))
		}
	}

	t.Fatalf("%s: no request sent", name)
	return nil
}

// testExpectHashTree checks the bytes of the hash tree of a file that the warehouse stores.
func testExpectHashTree(t *testing.T, name string, wh *warehouse.Warehouse, hash []byte, fileSize uint64, tree []byte, complete bool) {
	t.Helper()

	if fileSizeStored, treeSize, completeStored := wh.HashTreeStored(hash); fileSizeStored != fileSize || treeSize != uint64(len(tree)) || completeStored != complete {
		t.Fatalf("%s: hash tree stored of %d bytes, complete %t, file size %d, expected %d, %t, %d", name, treeSize, completeStored, fileSizeStored, len(tree), complete, fileSize)
	}

	if complete {
		var buffer bytes.Buffer
		if status, _, err := wh.ReadHashTree(hash, 0, uint64(len(tree)), &buffer); status != warehouse.StatusOK || !bytes.Equal(buffer.Bytes(), tree) {
			t.Fatalf("%s: the hash tree stored is not the one of the file: status %d: %v", name, status, err)
		}
	}
}

// TestHashTreeTransfer requests the hash tree of a file through the packet workers of two backends on the loopback address. The peer that stores the hash tree answers each request with the size of the file,
// the offset and the size of the bytes that follow: the encoded hash tree from the offset up to the limit or its end, whichever comes first. The one message of each transfer is the request.
// The peer answers Not available at the end of the hash tree, for a file of one fragment, for a file it does not store, and while it stores the first nodes of the hash tree only.
// A peer that stores the hash tree of a file and fragments of it answers as one that stores the file.
func TestHashTreeTransfer(t *testing.T) {
	network := testFilePeers(t, 5<<20+123, 0)
	size := uint64(len(network.file))
	wh := network.backendB.UserWarehouse

	_, tree := testHashTree(t, network.file)
	treeSize := uint64(len(tree))
	if treeSize != 20*64 {
		t.Fatalf("hash tree of %d bytes, expected 20 nodes", treeSize)
	}

	// A file that B stores the hash tree and two fragments of, a file of one fragment, and a file that B stores the first nodes of the hash tree of.
	fragments := make([]byte, 3*hashtree.FragmentSize+10)
	rand.Read(fragments)
	hashFragments := testFragments(t, wh, fragments, 0, 2)
	_, treeFragments := testHashTree(t, fragments)

	hashSmall := testFile(t, network.backendB, 1000)

	nodes := make([]byte, 9*hashtree.FragmentSize)
	rand.Read(nodes)
	hashNodes, treeNodes := testHashTree(t, nodes)
	if _, status, err := wh.WriteHashTree(hashNodes, uint64(len(nodes)), 0, treeNodes[:3*64]); status != warehouse.StatusOK {
		t.Fatalf("writing the first nodes of a hash tree: status %d: %v", status, err)
	}

	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)

	for _, test := range []struct {
		name          string
		hash          []byte
		fileSize      uint64
		tree          []byte
		offset, limit uint64
		expected      uint64 // The size of the bytes of the hash tree that follow the header
		available     bool
	}{
		{"whole hash tree", network.hash, size, tree, 0, math.MaxUint64, treeSize, true},
		{"whole hash tree, limit of its size", network.hash, size, tree, 0, treeSize, treeSize, true},
		{"limit below its size", network.hash, size, tree, 0, treeSize - 1, treeSize - 1, true},
		{"limit above its size", network.hash, size, tree, 0, treeSize + 1, treeSize, true},
		{"two nodes", network.hash, size, tree, 64, 128, 128, true},
		{"from a node to the end", network.hash, size, tree, 5 * 64, math.MaxUint64, treeSize - 5*64, true},
		{"within a node", network.hash, size, tree, 70, 100, 100, true},
		{"last byte", network.hash, size, tree, treeSize - 1, 10, 1, true},
		{"limit 0", network.hash, size, tree, 64, 0, 0, true},
		{"end of the hash tree", network.hash, size, tree, treeSize, 10, 0, false},
		{"after the end of the hash tree", network.hash, size, tree, treeSize + 64, 10, 0, false},
		{"offset of the size of the file", network.hash, size, tree, size, 10, 0, false},
		{"file with fragments", hashFragments, uint64(len(fragments)), treeFragments, 0, math.MaxUint64, 192, true},
		{"file with fragments, last node", hashFragments, uint64(len(fragments)), treeFragments, 128, math.MaxUint64, 64, true},
		{"file of one fragment", hashSmall, 1000, nil, 0, math.MaxUint64, 0, false},
		{"file with the first nodes of its hash tree", hashNodes, uint64(len(nodes)), treeNodes, 0, math.MaxUint64, 0, false},
		{"file that is not stored", unknown, 0, nil, 0, math.MaxUint64, 0, false},
	} {
		var reader io.ReadCloser
		var fileSize, transferSize uint64
		var transferA *VirtualPacketConn
		var data []byte
		var err, errRead error

		testWait(t, test.name, 10*time.Second, func() {
			if reader, fileSize, transferSize, transferA, err = network.peerB.transferRequest(protocol.TransferControlRequestHashTree, test.hash, test.offset, test.limit); err == nil {
				data, errRead = io.ReadAll(reader)
				reader.Close()
			}
		})

		request := network.watchA.requestHashTree(t, test.name)
		if !bytes.Equal(request.Hash, test.hash) || request.Offset != test.offset || request.Limit != test.limit || request.TransferProtocol != protocol.TransferProtocolPDT {
			t.Fatalf("%s: request with the hash %x, the offset %d and the limit %d", test.name, request.Hash, request.Offset, request.Limit)
		}

		if !test.available {
			if err != errTransferNotAvailable {
				t.Fatalf("%s: the request returned the error %v, expected %v", test.name, err, errTransferNotAvailable)
			}
			if transfers, getBlocks := network.watchB.take(); len(transfers) != 1 || len(getBlocks) != 0 || transfers[0].Control != protocol.TransferControlNotAvailable || transfers[0].LiteID != request.LiteID || !bytes.Equal(transfers[0].Hash, test.hash) {
				t.Fatalf("%s: %d Transfer and %d Get Block messages sent by the peer that serves, expected one Transfer message with Not available", test.name, len(transfers), len(getBlocks))
			}
			continue
		}

		if err != nil || errRead != nil {
			t.Fatalf("%s: the request returned the error %v, reading the error %v", test.name, err, errRead)
		} else if fileSize != test.fileSize || transferSize != test.expected {
			t.Fatalf("%s: file size %d and size of the bytes of the hash tree %d, expected %d and %d", test.name, fileSize, transferSize, test.fileSize, test.expected)
		} else if !bytes.Equal(data, test.tree[test.offset:test.offset+test.expected]) {
			t.Fatalf("%s: the %d bytes read are not the %d bytes of the hash tree from the offset %d", test.name, len(data), test.expected, test.offset)
		}

		// The transfer states at both peers that it is the one of a hash tree, and it ends with the data complete. No further message is sent.
		transferB := testTransferOf(t, test.name, network.backendB, request.LiteID)
		testTransferEnded(t, test.name+", peer that requested", transferA, TransferEndComplete)
		testTransferEnded(t, test.name+", peer that serves", transferB, TransferEndComplete)

		statsA, statsB := transferA.Stats.(*FileTransferStats), transferB.Stats.(*FileTransferStats)
		if !statsA.HashTree || !statsB.HashTree || statsB.FileSize != test.fileSize || statsB.Offset != test.offset || statsB.Limit != test.expected || statsB.Direction != DirectionOut {
			t.Fatalf("%s: transfer of a hash tree %t at the peer that requested; %t, file size %d, offset %d, limit %d at the peer that serves", test.name, statsA.HashTree, statsB.HashTree, statsB.FileSize, statsB.Offset, statsB.Limit)
		}

		network.watchA.expectTerminate(t, test.name+", peer that requested", 0, transferA)
		network.watchB.expectTerminate(t, test.name+", peer that serves", 0, transferB)
	}

	// A peer without a warehouse answers Not available.
	var errNone error
	testWait(t, "peer without a warehouse", 10*time.Second, func() {
		_, _, _, _, errNone = network.peerA.transferRequest(protocol.TransferControlRequestHashTree, network.hash, 0, math.MaxUint64)
	})
	if errNone != errTransferNotAvailable {
		t.Fatalf("peer without a warehouse: the request returned the error %v, expected %v", errNone, errTransferNotAvailable)
	}
	network.watchA.take()
	network.watchB.take()

	// A request for file data states that it is not the transfer of a hash tree.
	reader, _, _, transfer, err := network.peerB.FileTransferRequest(network.hash, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()

	if transfer.Stats.(*FileTransferStats).HashTree {
		t.Errorf("the transfer of file data states that it is the one of a hash tree")
	}
}

// TestHashTreeDownload downloads the hash tree of a file from a peer into the warehouse. The download requests the bytes that follow the ones stored, up to the end of the hash tree.
// With the hash tree stored, a fragment of the file is written, and the peer serves the hash tree itself. A hash tree that is stored, and a file of one fragment, need no request.
func TestHashTreeDownload(t *testing.T) {
	network := testFilePeers(t, 5<<20+123, 0)
	size := uint64(len(network.file))

	// Without a warehouse there is no download.
	if err := network.peerB.HashTreeDownload(network.hash, size); err == nil {
		t.Fatalf("download without a warehouse returned no error")
	} else if transfers, _ := network.watchA.take(); len(transfers) != 0 {
		t.Fatalf("download without a warehouse: %d Transfer messages sent", len(transfers))
	}

	whA, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	network.backendA.UserWarehouse = whA

	_, tree := testHashTree(t, network.file)
	treeSize := uint64(len(tree))

	// The nodes are checked and stored in steps of 3 nodes.
	defer func(size int) { hashTreeWriteSize = size }(hashTreeWriteSize)
	hashTreeWriteSize = 3 * hashtree.NodeSize

	download := func(name string, hash []byte, fileSize uint64, expected error) {
		t.Helper()

		var err error
		testWait(t, name, 10*time.Second, func() { err = network.peerB.HashTreeDownload(hash, fileSize) })
		if err != expected {
			t.Fatalf("%s: the download returned the error %v, expected %v", name, err, expected)
		}
	}

	expectNoRequest := func(name string) {
		t.Helper()

		if transfers, getBlocks := network.watchA.take(); len(transfers)+len(getBlocks) != 0 {
			t.Fatalf("%s: %d Transfer and %d Get Block messages sent, expected none", name, len(transfers), len(getBlocks))
		}
	}

	// The whole hash tree.
	download("whole hash tree", network.hash, size, nil)
	if request := network.watchA.requestHashTree(t, "whole hash tree"); request.Offset != 0 || request.Limit != treeSize || !bytes.Equal(request.Hash, network.hash) {
		t.Fatalf("whole hash tree: request with the offset %d and the limit %d", request.Offset, request.Limit)
	}
	testExpectHashTree(t, "whole hash tree", whA, network.hash, size, tree, true)

	// A hash tree that is stored needs no request. The size of the file has to be the one stored.
	download("hash tree that is stored", network.hash, size, nil)
	expectNoRequest("hash tree that is stored")
	download("hash tree that is stored, another size of the file", network.hash, size+1, ErrHashTreeFileSize)
	expectNoRequest("hash tree that is stored, another size of the file")

	// A fragment of the file is requested and written. A reports it, and serves the hash tree to B.
	const fragment = hashtree.FragmentSize
	reader, _, transferSize, _, err := network.peerB.FileTransferRequest(network.hash, 3*fragment, fragment)
	if err != nil || transferSize != fragment {
		t.Fatalf("request for a fragment: size %d: %v", transferSize, err)
	}
	data, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	network.watchA.take()

	if complete, status, err := whA.WriteFragment(network.hash, size, 3*fragment, data); status != warehouse.StatusOK || complete {
		t.Fatalf("writing the fragment: status %d, complete %t: %v", status, complete, err)
	}
	if _, ranges := network.backendA.storedFile(network.hash); len(ranges) != 1 || ranges[0] != (protocol.ByteRange{Offset: 3 * fragment, Size: fragment}) {
		t.Fatalf("byte ranges %v of the file after a fragment was written", ranges)
	}

	testWait(t, "hash tree from the peer that stores a fragment", 10*time.Second, func() {
		reader, fileSize, _, _, err := network.peerA.transferRequest(protocol.TransferControlRequestHashTree, network.hash, 0, math.MaxUint64)
		if err != nil {
			t.Errorf("hash tree from the peer that stores a fragment: %v", err)
			return
		}
		defer reader.Close()

		if received, err := io.ReadAll(reader); err != nil || !bytes.Equal(received, tree) || fileSize != size {
			t.Errorf("hash tree from the peer that stores a fragment: %d bytes, file size %d: %v", len(received), fileSize, err)
		}
	})
	network.watchB.take()

	// A file of which A stores the first 4 nodes: the download requests the nodes after them.
	second := make([]byte, 30*fragment+7)
	rand.Read(second)
	hashSecond := testFragments(t, network.backendB.UserWarehouse, second)
	_, treeSecond := testHashTree(t, second)

	if _, status, err := whA.WriteHashTree(hashSecond, uint64(len(second)), 0, treeSecond[:4*64]); status != warehouse.StatusOK {
		t.Fatalf("writing the first nodes: status %d: %v", status, err)
	}

	download("hash tree after its first nodes", hashSecond, uint64(len(second)), nil)
	if request := network.watchA.requestHashTree(t, "hash tree after its first nodes"); request.Offset != 4*64 || request.Limit != uint64(len(treeSecond))-4*64 {
		t.Fatalf("hash tree after its first nodes: request with the offset %d and the limit %d", request.Offset, request.Limit)
	}
	testExpectHashTree(t, "hash tree after its first nodes", whA, hashSecond, uint64(len(second)), treeSecond, true)

	// A file of which A stores the first 4 nodes, with a bit flipped in the root node on disk: the nodes that arrive are not checked against it.
	// The download returns the error of the warehouse, which deletes the nodes stored, and the next download stores the whole hash tree.
	fifth := make([]byte, 10*fragment)
	rand.Read(fifth)
	hashFifth := testFragments(t, network.backendB.UserWarehouse, fifth)
	_, treeFifth := testHashTree(t, fifth)

	if _, status, err := whA.WriteHashTree(hashFifth, uint64(len(fifth)), 0, treeFifth[:4*64]); status != warehouse.StatusOK {
		t.Fatalf("writing the first nodes: status %d: %v", status, err)
	}
	pathNodes := filepath.Join(whA.Directory, "_Fragments", hex.EncodeToString(hashFifth)+".tree")
	stored, err := os.ReadFile(pathNodes)
	if err != nil {
		t.Fatal(err)
	}
	stored[9] ^= 1
	os.WriteFile(pathNodes, stored, 0666)

	var errStored error
	testWait(t, "nodes stored that are not valid", 10*time.Second, func() { errStored = network.peerB.HashTreeDownload(hashFifth, uint64(len(fifth))) })
	if errStored == nil || errStored == ErrHashTreeInvalid || errStored == ErrHashTreeIncomplete {
		t.Fatalf("nodes stored that are not valid: the download returned the error %v", errStored)
	}
	network.watchA.take()
	testExpectHashTree(t, "nodes stored that are not valid", whA, hashFifth, uint64(len(fifth)), nil, false)

	download("hash tree after the nodes stored were deleted", hashFifth, uint64(len(fifth)), nil)
	network.watchA.take()
	testExpectHashTree(t, "hash tree after the nodes stored were deleted", whA, hashFifth, uint64(len(fifth)), treeFifth, true)

	// A file of one fragment has no hash tree, and needs no request.
	download("file of one fragment", testFile(t, network.backendB, 1000), 1000, nil)
	expectNoRequest("file of one fragment")

	// A file that B does not store, and one that it stores the first nodes of the hash tree of.
	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)
	download("file that is not stored", unknown, size, errTransferNotAvailable)
	network.watchA.take()

	third := make([]byte, 9*fragment)
	rand.Read(third)
	hashThird, treeThird := testHashTree(t, third)
	if _, status, err := network.backendB.UserWarehouse.WriteHashTree(hashThird, uint64(len(third)), 0, treeThird[:3*64]); status != warehouse.StatusOK {
		t.Fatalf("writing the first nodes: status %d: %v", status, err)
	}
	download("file with the first nodes of its hash tree", hashThird, uint64(len(third)), errTransferNotAvailable)
	network.watchA.take()

	// The file with a size of one fragment more: the nodes of B are valid for that size as well, and the hash tree of B ends before the one of such a file.
	fourth := make([]byte, 6*fragment)
	rand.Read(fourth)
	hashFourth := testFragments(t, network.backendB.UserWarehouse, fourth)
	_, treeFourth := testHashTree(t, fourth)

	download("file of another size", hashFourth, 7*fragment, ErrHashTreeIncomplete)
	network.watchA.take()
	if fileSize, stored, complete := whA.HashTreeStored(hashFourth); complete || fileSize != 7*fragment || stored != uint64(len(treeFourth)) {
		t.Fatalf("file of another size: hash tree stored of %d bytes, complete %t, file size %d", stored, complete, fileSize)
	}
	download("file of the size, after another size", hashFourth, 6*fragment, ErrHashTreeFileSize)
	expectNoRequest("file of the size, after another size")

	// After what is stored of the file was deleted, the hash tree is downloaded with the size.
	if status, err := whA.DeleteFragments(hashFourth); status != warehouse.StatusOK {
		t.Fatalf("deleting the nodes stored: status %d: %v", status, err)
	}
	download("file of the size, after the nodes stored were deleted", hashFourth, 6*fragment, nil)
	if request := network.watchA.requestHashTree(t, "file of the size, after the nodes stored were deleted"); request.Offset != 0 || request.Limit != uint64(len(treeFourth)) {
		t.Fatalf("file of the size, after the nodes stored were deleted: request with the offset %d and the limit %d", request.Offset, request.Limit)
	}
	testExpectHashTree(t, "file of the size, after the nodes stored were deleted", whA, hashFourth, 6*fragment, treeFourth, true)
}

// TestHashTreeDownloadInvalid checks what the download of a hash tree does with the bytes that a peer sends. With a node that is not valid the download ends the transfer with Terminate:
// the nodes before it are stored, and the hash tree is continued after them. A peer that sends a part of the hash tree leaves the download incomplete, with the whole nodes stored.
func TestHashTreeDownloadInvalid(t *testing.T) {
	server := testTransferServerNew(t)

	wh, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server.backend.UserWarehouse = wh

	file := make([]byte, 12*hashtree.FragmentSize+1)
	rand.Read(file)
	size := uint64(len(file))
	hash, tree := testHashTree(t, file)
	if len(tree) != 12*64 {
		t.Fatalf("hash tree of %d bytes, expected 12 nodes", len(tree))
	}

	defer func(size int) { hashTreeWriteSize = size }(hashTreeWriteSize)
	hashTreeWriteSize = 2 * hashtree.NodeSize

	// flipped returns the nodes of the hash tree from the first one up to the one before the last one, with a bit flipped in the node with the number.
	flipped := func(first, last, node int) (nodes []byte) {
		nodes = bytes.Clone(tree[first*64 : last*64])
		nodes[(node-first)*64+33] ^= 2
		return nodes
	}

	for _, test := range []struct {
		name      string
		answer    []byte // The data of the transfer that the peer sends
		last      bool   // Whether the data of the transfer is complete with it
		offset    uint64 // The offset of the request
		expected  error  // The error that the download returns. errTestOther stands for an error that is none of the others.
		stored    int    // The count of nodes stored after it
		terminate int    // The count of Terminate messages sent
		reason    int    // The reason the transfer ended with
	}{
		{"root node that is not valid", testFileHeader(size, 0, 768, flipped(0, 12, 0)), true, 0, ErrHashTreeInvalid, 0, 0, TransferEndComplete},
		{"node 5 that is not valid", testFileHeader(size, 0, 768, flipped(0, 12, 5)), true, 0, ErrHashTreeInvalid, 5, 0, TransferEndComplete},
		{"node 5 that is not valid again, more data to follow", testFileHeader(size, 320, 448, flipped(5, 9, 5)), false, 320, ErrHashTreeInvalid, 5, 1, TransferEndLocal},
		{"2 nodes and a part of one", testFileHeader(size, 320, 150, tree[320:470]), true, 320, ErrHashTreeIncomplete, 7, 0, TransferEndComplete},
		{"a part of a node, more data to follow", testFileHeader(size, 448, 40, tree[448:488]), false, 448, ErrHashTreeIncomplete, 7, 1, TransferEndLocal},
		{"no node", testFileHeader(size, 448, 0, nil), true, 448, ErrHashTreeIncomplete, 7, 0, TransferEndComplete},
		{"data that ends before the size", testFileHeader(size, 448, 320, tree[448:640]), true, 448, errTestOther, 9, 0, TransferEndComplete},
		{"another offset", testFileHeader(size, 512, 192, tree[512:704]), true, 576, errTestOther, 9, 0, TransferEndComplete},
		{"the last nodes", testFileHeader(size, 576, 192, tree[576:]), true, 576, nil, 12, 0, TransferEndComplete},
	} {
		done := make(chan error, 1)
		go func() { done <- server.peer.HashTreeDownload(hash, size) }()

		request := server.watch.requestHashTree(t, test.name)
		if request.Offset != test.offset || request.Limit != 768-test.offset {
			t.Fatalf("%s: request with the offset %d and the limit %d", test.name, request.Offset, request.Limit)
		}
		server.send(request.LiteID, pdt.EncodeData(test.last, 0, 0, test.answer))

		select {
		case err := <-done:
			if err != test.expected && !(test.expected == errTestOther && err != nil && err != ErrHashTreeInvalid && err != ErrHashTreeIncomplete) {
				t.Fatalf("%s: the download returned the error %v, expected %v", test.name, err, test.expected)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the download did not return", test.name)
		}

		// The size of the file is stored with the first node.
		sizeStored := size
		if test.stored == 0 {
			sizeStored = 0
		}
		testExpectHashTree(t, test.name, wh, hash, sizeStored, tree[:test.stored*64], test.stored == 12)

		transfer := testTransferOf(t, test.name, server.backend, request.LiteID)
		transfer.fileHash = hash
		server.watch.expectTerminate(t, test.name, test.terminate, transfer)
		testTransferEnded(t, test.name, transfer, test.reason)
	}
}

// TestHashTreeDownloadFileSize checks a download of a hash tree while the file is written with another size: the warehouse refuses the nodes that arrive,
// the download returns ErrHashTreeFileSize, and what is stored of the file is kept. After it was deleted, the hash tree is downloaded.
func TestHashTreeDownloadFileSize(t *testing.T) {
	server := testTransferServerNew(t)

	wh, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server.backend.UserWarehouse = wh

	file := make([]byte, 4*hashtree.FragmentSize)
	rand.Read(file)
	size := uint64(len(file))
	hash, tree := testHashTree(t, file)

	// download starts the download and returns the request sent, and the channel that the download returns its error on.
	download := func(name string) (request *protocol.MessageTransfer, done chan error) {
		t.Helper()

		done = make(chan error, 1)
		go func() { done <- server.peer.HashTreeDownload(hash, size) }()

		if request = server.watch.requestHashTree(t, name); request.Offset != 0 || request.Limit != 192 {
			t.Fatalf("%s: request with the offset %d and the limit %d", name, request.Offset, request.Limit)
		}
		return request, done
	}
	expect := func(name string, done chan error, expected error) {
		t.Helper()

		select {
		case err := <-done:
			if err != expected {
				t.Fatalf("%s: the download returned the error %v, expected %v", name, err, expected)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the download did not return", name)
		}
	}

	// The root node is written with a size of one byte less after the request was sent. The hash tree is the same for both sizes.
	request, done := download("another size")
	if _, status, err := wh.WriteHashTree(hash, size-1, 0, tree[:64]); status != warehouse.StatusOK {
		t.Fatalf("writing the root node: status %d: %v", status, err)
	}
	server.send(request.LiteID, pdt.EncodeData(true, 0, 0, testFileHeader(size, 0, 192, tree)))

	expect("another size", done, ErrHashTreeFileSize)
	testExpectHashTree(t, "another size", wh, hash, size-1, tree[:64], false)
	server.watch.take()

	if err := server.peer.HashTreeDownload(hash, size); err != ErrHashTreeFileSize {
		t.Fatalf("another size stored: the download returned the error %v, expected %v", err, ErrHashTreeFileSize)
	}
	if transfers, _ := server.watch.take(); len(transfers) != 0 {
		t.Fatalf("another size stored: %d Transfer messages sent, expected none", len(transfers))
	}

	if status, err := wh.DeleteFragments(hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the node stored: status %d: %v", status, err)
	}

	request, done = download("after the node stored was deleted")
	server.send(request.LiteID, pdt.EncodeData(true, 0, 0, testFileHeader(size, 0, 192, tree)))

	expect("after the node stored was deleted", done, nil)
	testExpectHashTree(t, "after the node stored was deleted", wh, hash, size, tree, true)
}

// TestHashTreeRequestIgnored checks that a request for a hash tree is ignored if its Lite ID is in use, and if its transfer protocol is another one than PDT: no message is sent, and no transfer starts.
func TestHashTreeRequestIgnored(t *testing.T) {
	network := testFilePeers(t, 2*hashtree.FragmentSize, 0)
	router := network.backendB.networks.LiteRouter

	inUse := testRequestedTransfer(t, network.peerA, true)

	var liteIDOther protocol.LiteID
	rand.Read(liteIDOther[:])
	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)

	for _, request := range []struct {
		transferProtocol uint8
		liteID           protocol.LiteID
		hash             []byte
	}{
		{protocol.TransferProtocolPDT, inUse.liteID, network.hash},
		{protocol.TransferProtocolPDT, inUse.liteID, unknown},
		{1, liteIDOther, network.hash},
		{1, liteIDOther, unknown},
	} {
		raw, err := protocol.EncodeTransfer(protocol.TransferControlRequestHashTree, request.transferProtocol, request.hash, request.liteID, 0, 64)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}})
		if err != nil {
			t.Fatal(err)
		}

		network.peerA.cmdTransfer(msg, nil)
	}

	if transfers, _ := network.watchB.take(); len(transfers) != 0 {
		t.Errorf("%d Transfer messages sent, expected none", len(transfers))
	}
	if router.LookupLiteID(liteIDOther) != nil {
		t.Errorf("transfer protocol 1: transfer started")
	}
	if count := atomic.LoadInt32(&network.peerA.transfers); count != 1 || network.peerA.liteTransfer(inUse.liteID) != inUse || inUse.IsTerminated() {
		t.Errorf("%d transfers are running with the peer, expected the one that has the Lite ID", count)
	}

	// The same request with a Lite ID that is not in use starts the transfer.
	var liteID protocol.LiteID
	rand.Read(liteID[:])

	raw, _ := protocol.EncodeTransfer(protocol.TransferControlRequestHashTree, protocol.TransferProtocolPDT, network.hash, liteID, 0, 64)
	msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}})
	if err != nil {
		t.Fatal(err)
	}
	network.peerA.cmdTransfer(msg, nil)

	testTransferOf(t, "Lite ID that is not in use", network.backendB, liteID).Terminate(TransferEndExpired)
}

// TestFileDownloadFragments downloads a file from a peer in fragments, as a download does: it requests what the peer stores of the file and the hash tree of the file,
// then each fragment with a Transfer request of its own, in an order that is not the one of the file. Each fragment is checked as it is written.
// While the download runs, the peer that downloads reports the fragments it stores, within the byte range it is asked for. It stores the file whole once the last fragment is written.
func TestFileDownloadFragments(t *testing.T) {
	network := testFilePeers(t, 5<<20+123, 0)
	size := uint64(len(network.file))
	const fragment = hashtree.FragmentSize
	const count = 21

	whA, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	network.backendA.UserWarehouse = whA

	// B stores the whole file.
	_, _, stored, err := network.peerB.SwarmRequestStored(network.backendB.peerPublicKey, nil, testWholeFiles(network.hash))
	if err != nil || !testFilesEqual(stored, [][]protocol.ByteRange{testByteRanges(0, size)}) {
		t.Fatalf("stored data of the peer that stores the file: %v: %v", stored, err)
	}

	// A fragment is not written before the hash tree is stored.
	if _, status, _ := whA.WriteFragment(network.hash, size, 0, network.file[:fragment]); status == warehouse.StatusOK {
		t.Fatalf("fragment written without the hash tree")
	}

	if err = network.peerB.HashTreeDownload(network.hash, size); err != nil {
		t.Fatalf("download of the hash tree: %v", err)
	}

	// expected returns the byte ranges of the fragments written, within the byte range of the offset and the limit.
	written := make([]bool, count)
	expected := func(offset, limit uint64) (ranges []protocol.ByteRange) {
		for number, has := range written {
			if !has {
				continue
			}
			first := uint64(number) * fragment
			if last := len(ranges) - 1; last >= 0 && ranges[last].Offset+ranges[last].Size == first {
				ranges[last].Size += min(fragment, size-first)
			} else {
				ranges = append(ranges, protocol.ByteRange{Offset: first, Size: min(fragment, size-first)})
			}
		}
		return byteRangesWithin(ranges, offset, limit)
	}

	for n := 0; n < count; n++ {
		number := (n*8 + 5) % count
		offset := uint64(number) * fragment
		limit := min(fragment, size-offset)

		reader, fileSize, transferSize, _, err := network.peerB.FileTransferRequest(network.hash, offset, limit)
		if err != nil || fileSize != size || transferSize != limit {
			t.Fatalf("fragment %d: file size %d, size of the file data %d: %v", number, fileSize, transferSize, err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatalf("fragment %d: %v", number, err)
		}

		// A fragment with one bit flipped is refused, and is not reported.
		data[len(data)/2] ^= 4
		if _, status, _ := whA.WriteFragment(network.hash, size, offset, data); status != warehouse.StatusErrorHashMismatch {
			t.Fatalf("fragment %d with a bit flipped: status %d, expected %d", number, status, warehouse.StatusErrorHashMismatch)
		}
		data[len(data)/2] ^= 4

		complete, status, err := whA.WriteFragment(network.hash, size, offset, data)
		if status != warehouse.StatusOK || complete != (n == count-1) {
			t.Fatalf("fragment %d: status %d, complete %t: %v", number, status, complete, err)
		}
		written[number] = true

		// B requests what A stores of the file: the whole file, and a byte range that starts and ends within a fragment.
		if n%5 == 2 || n == count-1 {
			files := []protocol.FileRange{{Hash: network.hash, Offset: 0, Size: math.MaxUint64}, {Hash: network.hash, Offset: 3*fragment + 100, Size: 9 * fragment}}

			_, _, stored, err := network.peerA.SwarmRequestStored(network.backendA.peerPublicKey, nil, files)
			if err != nil || !testFilesEqual(stored, [][]protocol.ByteRange{expected(0, math.MaxUint64), expected(3*fragment+100, 9*fragment)}) {
				t.Fatalf("after %d fragments: the peer reports %v, expected %v and %v: %v", n+1, stored, expected(0, math.MaxUint64), expected(3*fragment+100, 9*fragment), err)
			}
		}
	}

	// A stores the file whole, with its hash tree, and serves it.
	if _, fileSize, status, err := whA.FileExists(network.hash); status != warehouse.StatusOK || fileSize != size {
		t.Fatalf("file after the last fragment: status %d, size %d: %v", status, fileSize, err)
	}

	var buffer bytes.Buffer
	if status, _, err := whA.ReadFile(network.hash, 0, 0, &buffer); status != warehouse.StatusOK || !bytes.Equal(buffer.Bytes(), network.file) {
		t.Fatalf("file after the last fragment: status %d, %d bytes: %v", status, buffer.Len(), err)
	}

	_, tree := testHashTree(t, network.file)
	testExpectHashTree(t, "file after the last fragment", whA, network.hash, size, tree, true)

	reader, _, transferSize, _, err := network.peerA.FileTransferRequest(network.hash, size-1000, 5000)
	if err != nil || transferSize != 1000 {
		t.Fatalf("request to the peer that downloaded: size %d: %v", transferSize, err)
	}
	data, err := io.ReadAll(reader)
	reader.Close()
	if err != nil || !bytes.Equal(data, network.file[size-1000:]) {
		t.Fatalf("request to the peer that downloaded: %d bytes: %v", len(data), err)
	}
}
