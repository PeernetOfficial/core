/*
File Name:  Swarm Stored_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// TestBlockRangesMerge checks the block ranges of a request as they are sent: in ascending order, without a block twice, and no two that touch.
func TestBlockRangesMerge(t *testing.T) {
	const top = math.MaxUint64

	for _, test := range []struct {
		name     string
		blocks   []protocol.BlockRange
		expected []protocol.BlockRange
	}{
		{"none", nil, nil},
		{"one", testRanges(5, 3), testRanges(5, 3)},
		{"count of 0", testRanges(5, 0, 9, 2, 20, 0), testRanges(9, 2)},
		{"order", testRanges(20, 2, 5, 3, 10, 1), testRanges(5, 3, 10, 1, 20, 2)},
		{"overlap", testRanges(5, 5, 7, 10), testRanges(5, 12)},
		{"inside", testRanges(5, 10, 7, 2), testRanges(5, 10)},
		{"same twice", testRanges(5, 3, 5, 3), testRanges(5, 3)},
		{"same start", testRanges(5, 3, 5, 8, 5, 1), testRanges(5, 8)},
		{"touch", testRanges(5, 3, 8, 2), testRanges(5, 5)},
		{"gap of one block", testRanges(5, 3, 9, 2), testRanges(5, 3, 9, 2)},
		{"chain", testRanges(30, 1, 0, 10, 10, 10, 15, 10, 26, 2), testRanges(0, 25, 26, 2, 30, 1)},
		{"beyond the last block number", testRanges(top-3, 100), testRanges(top-3, 4)},
		{"two beyond the last block number", testRanges(top-3, 100, top-1, top), testRanges(top-3, 4)},
		{"touch at the last block number", testRanges(top-3, 3, top, 1), testRanges(top-3, 4)},
		{"last block number and a range before it", testRanges(top, 1, 4, 2), testRanges(4, 2, top, 1)},
		{"range after one that ends at the last block number", testRanges(7, top, top, 5), testRanges(7, top-6)},
		{"all block numbers but the last", testRanges(0, top), testRanges(0, top)},
		{"all block numbers", testRanges(0, top, top, 1), testRanges(0, top)},
	} {
		if merged := blockRangesMerge(test.blocks); !slices.Equal(merged, test.expected) {
			t.Errorf("%s: %v, expected %v", test.name, merged, test.expected)
		}
	}
}

// TestBlockRangesAfter checks the blocks of a request that remain after an answer that is complete up to a block.
func TestBlockRangesAfter(t *testing.T) {
	const top = math.MaxUint64

	blocks := testRanges(5, 3, 10, 1, 20, 5, top-1, 2)

	for _, test := range []struct {
		number   uint64
		expected []protocol.BlockRange
	}{
		{0, blocks},
		{4, blocks},
		{5, testRanges(6, 2, 10, 1, 20, 5, top-1, 2)},
		{6, testRanges(7, 1, 10, 1, 20, 5, top-1, 2)},
		{7, testRanges(10, 1, 20, 5, top-1, 2)},
		{9, testRanges(10, 1, 20, 5, top-1, 2)},
		{10, testRanges(20, 5, top-1, 2)},
		{22, testRanges(23, 2, top-1, 2)},
		{24, testRanges(top-1, 2)},
		{top - 2, testRanges(top-1, 2)},
		{top - 1, testRanges(top, 1)},
		{top, nil},
	} {
		if after := blockRangesAfter(blocks, test.number); !slices.Equal(after, test.expected) {
			t.Errorf("after block %d: %v, expected %v", test.number, after, test.expected)
		}
	}

	if after := blockRangesAfter(testRanges(3, 0, 5, top), 5); !slices.Equal(after, testRanges(6, top-5)) {
		t.Errorf("range beyond the last block number: %v", after)
	}
}

// testFile stores a file of the given size with random data in the warehouse of the backend, which is created if there is none. It returns the hash of the file.
func testFile(t *testing.T, backend *Backend, size int) (hash []byte) {
	t.Helper()

	var err error
	if backend.UserWarehouse == nil {
		if backend.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}

	data := make([]byte, size)
	rand.Read(data)

	if hash, _, err = backend.UserWarehouse.CreateFile(bytes.NewReader(data), uint64(size)); err != nil {
		t.Fatal(err)
	}

	return hash
}

// testFilesEqual compares file entries: an entry without byte ranges is equal whether it is nil or empty.
func testFilesEqual(a, b [][]protocol.ByteRange) bool {
	return slices.EqualFunc(a, b, func(x, y []protocol.ByteRange) bool { return slices.Equal(x, y) })
}

// TestSwarmStored checks what a peer answers to a request for stored data: the version it stores, the blocks of the requested block ranges that it stores,
// in the order of the request, and for each file hash the byte ranges of the file that it stores. It has no answer if it stores no block of the blockchain and no data of the files.
func TestSwarmStored(t *testing.T) {
	backend := testListingBackend(t, 6)
	self := backend.peerPublicKey
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	file1 := testFile(t, backend, 700)
	file2 := testFile(t, backend, 1)
	empty := testFile(t, backend, 0)
	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)

	whole := func(size uint64) []protocol.ByteRange { return []protocol.ByteRange{{Offset: 0, Size: size}} }

	for _, test := range []struct {
		name      string
		key       ed25519.PublicKey
		blocks    []protocol.BlockRange
		files     [][]byte
		available bool
		expected  []protocol.BlockRange
		entries   [][]protocol.ByteRange
	}{
		{"all blocks", self, testRanges(0, math.MaxUint64), nil, true, testRanges(0, 6), nil},
		{"blocks below and across the height", self, testRanges(1, 2, 4, 100), nil, true, testRanges(1, 2, 4, 2), nil},
		{"order of the request", self, testRanges(4, 1, 0, 2, 4, 1), nil, true, testRanges(4, 1, 0, 2, 4, 1), nil},
		{"blocks above the height", self, testRanges(6, 5, math.MaxUint64, 1), nil, true, nil, nil},
		{"count of 0", self, testRanges(2, 0), nil, true, nil, nil},
		{"nothing requested", self, nil, nil, true, nil, nil},
		{"files", self, nil, [][]byte{file1, unknown, file2, empty, file1}, true, nil, [][]protocol.ByteRange{whole(700), nil, whole(1), nil, whole(700)}},
		{"blocks and files", self, testRanges(5, 5), [][]byte{unknown, file2}, true, testRanges(5, 1), [][]protocol.ByteRange{nil, whole(1)}},
		{"file hash of 31 bytes", self, nil, [][]byte{file1[:31]}, true, nil, [][]protocol.ByteRange{nil}},
		{"other blockchain, blocks", other, testRanges(0, 10), nil, false, nil, nil},
		{"other blockchain, nothing requested", other, nil, nil, false, nil, nil},
		{"other blockchain, files not stored", other, testRanges(0, 10), [][]byte{unknown, empty}, false, nil, [][]protocol.ByteRange{nil, nil}},
		{"other blockchain, file stored", other, testRanges(0, 10), [][]byte{unknown, file1}, true, nil, [][]protocol.ByteRange{nil, whole(700)}},
	} {
		stored, available := backend.swarmStored(test.key, test.blocks, test.files)

		if available != test.available {
			t.Errorf("%s: available %t, expected %t", test.name, available, test.available)
		}
		if stored.Version != 0 || stored.More || !slices.Equal(stored.Blocks, test.expected) || !testFilesEqual(stored.Files, test.entries) {
			t.Errorf("%s: blocks %v and files %v, expected %v and %v", test.name, stored.Blocks, stored.Files, test.expected, test.entries)
		}
	}

	// The version is the one of the blockchain. A blockchain without a block is not stored.
	backend.UserBlockchain.DeleteBlockchain()
	if _, available := backend.swarmStored(self, testRanges(0, 10), nil); available {
		t.Errorf("blockchain without a block: available")
	}

	testBlockchainAppend(t, backend, 2)
	_, _, version := backend.UserBlockchain.Header()
	if stored, available := backend.swarmStored(self, testRanges(0, 10), nil); !available || stored.Version != version || version == 0 || !slices.Equal(stored.Blocks, testRanges(0, 2)) {
		t.Errorf("new version: version %d with the blocks %v, expected version %d with blocks 0 and 1", stored.Version, stored.Blocks, version)
	}

	// Without a warehouse no file is stored.
	backend.UserWarehouse = nil
	if stored, available := backend.swarmStored(other, nil, [][]byte{file1}); available || !testFilesEqual(stored.Files, [][]protocol.ByteRange{nil}) {
		t.Errorf("no warehouse: available %t with the files %v", available, stored.Files)
	}
}

// TestSwarmRequestStoredLive requests stored data from another backend through the packet workers on the loopback address.
// The request has a sequence, and the answer is a Swarm message with the same sequence.
func TestSwarmRequestStoredLive(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	file := testFile(t, backendB, 3000)
	unknown := make([]byte, protocol.HashSize)
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	var mutex sync.Mutex
	var requests, answers []*protocol.PacketRaw
	backendA.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		mutex.Lock()
		requests = append(requests, packet)
		mutex.Unlock()
	}
	backendB.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		mutex.Lock()
		answers = append(answers, packet)
		mutex.Unlock()
	}

	// request sends the request and checks the packets: one request and one answer with the control expected, the same sequence, and a size within a packet of 1232 bytes.
	request := func(name string, key ed25519.PublicKey, blocks []protocol.BlockRange, files [][]byte, control uint8) (version uint64, blocksStored []protocol.BlockRange, filesStored [][]protocol.ByteRange, err error) {
		t.Helper()

		mutex.Lock()
		requests, answers = nil, nil
		mutex.Unlock()

		testWait(t, name, 15*time.Second, func() {
			version, blocksStored, filesStored, err = peerB.SwarmRequestStored(key, blocks, files)
		})

		mutex.Lock()
		defer mutex.Unlock()

		if len(requests) != 1 || len(answers) != 1 {
			t.Fatalf("%s: %d requests and %d answers, expected 1 and 1", name, len(requests), len(answers))
		}
		if requests[0].Command != 9 || requests[0].Payload[0] != 2 || requests[0].Sequence == 0 {
			t.Fatalf("%s: request with command %d, control %d, sequence %d", name, requests[0].Command, requests[0].Payload[0], requests[0].Sequence)
		}
		if answers[0].Command != 9 || answers[0].Payload[0] != control || answers[0].Sequence != requests[0].Sequence {
			t.Fatalf("%s: answer with command %d, control %d, sequence %d, expected control %d and sequence %d", name, answers[0].Command, answers[0].Payload[0], answers[0].Sequence, control, requests[0].Sequence)
		}
		if !bytes.Equal(answers[0].Payload[1:33], key) || protocol.PacketLengthMin+len(answers[0].Payload) > 1232 {
			t.Fatalf("%s: answer of %d bytes for blockchain %x", name, len(answers[0].Payload), answers[0].Payload[1:33])
		}

		return version, blocksStored, filesStored, err
	}

	version, blocks, files, err := request("blocks and files", backendB.peerPublicKey, testRanges(3, 100, 0, 1), [][]byte{unknown, file}, protocol.SwarmControlStored)
	if err != nil {
		t.Fatalf("blocks and files: %v", err)
	}
	if version != 0 || !slices.Equal(blocks, testRanges(0, 1, 3, 2)) || !testFilesEqual(files, [][]protocol.ByteRange{nil, {{Offset: 0, Size: 3000}}}) {
		t.Fatalf("blocks and files: version %d, blocks %v, files %v", version, blocks, files)
	}

	// A blockchain the peer stores no block of: the answer states the file it stores.
	version, blocks, files, err = request("other blockchain, file stored", other, testRanges(0, 5), [][]byte{file}, protocol.SwarmControlStored)
	if err != nil || version != 0 || len(blocks) != 0 || !testFilesEqual(files, [][]protocol.ByteRange{{{Offset: 0, Size: 3000}}}) {
		t.Fatalf("other blockchain, file stored: version %d, blocks %v, files %v: %v", version, blocks, files, err)
	}

	// No data of the blockchain: Not available.
	if _, blocks, files, err = request("other blockchain", other, testRanges(0, 5), [][]byte{unknown}, protocol.SwarmControlNotAvailable); err != ErrSwarmNotAvailable || blocks != nil || files != nil {
		t.Fatalf("other blockchain: %v with blocks %v and files %v, expected %v", err, blocks, files, ErrSwarmNotAvailable)
	}

	// A request that names nothing is answered with the version.
	if _, blocks, files, err = request("nothing requested", backendB.peerPublicKey, nil, nil, protocol.SwarmControlStored); err != nil || len(blocks) != 0 || len(files) != 0 {
		t.Fatalf("nothing requested: blocks %v and files %v: %v", blocks, files, err)
	}
}

// testSwarmServer answers the requests for stored data that a backend sends to a peer, in place of that peer.
type testSwarmServer struct {
	sync.Mutex
	peer     *PeerInfo
	requests []*protocol.MessageSwarm // The requests received.

	// answer returns the payload of the answer to the request with the given number, from 0. No answer is sent for nil.
	answer func(number int, request *protocol.MessageSwarm) (payload []byte)
}

// testSwarmServerNew returns a peer of the backend whose requests for stored data are answered by the answer function.
func testSwarmServerNew(t *testing.T, backend *Backend, network *Network) (server *testSwarmServer) {
	server = &testSwarmServer{}
	server.peer, _, _ = testPeerSocket(t, backend, network)

	backend.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		request, err := protocol.DecodeSwarm(&protocol.MessageRaw{PacketRaw: *packet})
		if err != nil || request.Control != protocol.SwarmControlRequestStored || protocol.PacketLengthMin+len(packet.Payload) > 1232 {
			t.Errorf("Swarm message sent is not a request for stored data within a packet of 1232 bytes: %v", err)
			return
		}

		server.Lock()
		number := len(server.requests)
		server.requests = append(server.requests, request)
		server.Unlock()

		if payload := server.answer(number, request); payload != nil {
			go server.send(payload, packet.Sequence)
		}
	}

	return server
}

// send lets the backend handle the payload as Swarm message of the peer with the sequence.
func (server *testSwarmServer) send(payload []byte, sequence uint32) {
	raw := &protocol.MessageRaw{SenderPublicKey: server.peer.PublicKey, PacketRaw: protocol.PacketRaw{Command: protocol.CommandSwarm, Sequence: sequence, Payload: payload}}
	if msg, err := protocol.DecodeSwarm(raw); err == nil {
		server.peer.cmdSwarm(msg, nil)
	}
}

// testSwarmModel is what a peer stores in a test: block ranges in ascending order and the byte ranges of files by their hash.
type testSwarmModel struct {
	version uint64
	blocks  []protocol.BlockRange
	files   map[string][]protocol.ByteRange
}

// answer returns the answer of a peer that stores the model to the request, in a payload of at most payloadMax bytes.
func (model *testSwarmModel) answer(key ed25519.PublicKey, request *protocol.MessageSwarm, payloadMax int) (payload []byte) {
	stored := &protocol.SwarmStored{Version: model.version}
	for _, target := range request.RequestBlocks {
		stored.Blocks = append(stored.Blocks, blockRangesStored(target, model.blocks)...)
	}
	for _, hash := range request.RequestFiles {
		stored.Files = append(stored.Files, model.files[string(hash)])
	}

	payload, _, _, _ = protocol.EncodeSwarmStored(key, stored, payloadMax)
	return payload
}

// TestSwarmRequestStoredMore checks a request that takes several requests: block ranges and file hashes that do not fit into one request,
// and answers that set MORE. Each further request names what the answers before it left open, and the result is everything the peer stores of the request.
func TestSwarmRequestStoredMore(t *testing.T) {
	backend, network := testBackendLoopback(t)
	server := testSwarmServerNew(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	// The peer stores every second block of the blocks 0 to 999, the blocks 5000 to 5999, and of 150 files three byte ranges each. Another 150 files it does not store.
	model := &testSwarmModel{version: 3, files: map[string][]protocol.ByteRange{}}
	for n := uint64(0); n < 1000; n += 2 {
		model.blocks = append(model.blocks, protocol.BlockRange{Offset: n, Limit: 1})
	}
	model.blocks = append(model.blocks, protocol.BlockRange{Offset: 5000, Limit: 1000})

	var files [][]byte
	var entries [][]protocol.ByteRange
	for n := 0; n < 300; n++ {
		hash := make([]byte, protocol.HashSize)
		rand.Read(hash)
		files = append(files, hash)

		if n%2 == 0 {
			model.files[string(hash)] = []protocol.ByteRange{{Offset: 0, Size: uint64(n + 1)}, {Offset: 1000, Size: 10}, {Offset: uint64(5000 + n), Size: 1}}
		}
		entries = append(entries, model.files[string(hash)])
	}

	payloadMax := protocol.SwarmPayloadMax
	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		return model.answer(key, request, payloadMax)
	}

	// run sends the request and returns the count of requests it took.
	run := func(name string, blocks []protocol.BlockRange, hashes [][]byte, expectedBlocks []protocol.BlockRange, expectedFiles [][]protocol.ByteRange) (count int) {
		t.Helper()

		server.Lock()
		server.requests = nil
		server.Unlock()

		var version uint64
		var blocksStored []protocol.BlockRange
		var filesStored [][]protocol.ByteRange
		var err error

		testWait(t, name, 30*time.Second, func() {
			version, blocksStored, filesStored, err = server.peer.SwarmRequestStored(key, blocks, hashes)
		})

		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if version != 3 || !slices.Equal(blocksStored, expectedBlocks) {
			t.Fatalf("%s: version %d with %d block ranges, expected version 3 with %d block ranges", name, version, len(blocksStored), len(expectedBlocks))
		}
		if !testFilesEqual(filesStored, expectedFiles) {
			t.Fatalf("%s: %d file entries, expected %d, or they differ", name, len(filesStored), len(expectedFiles))
		}

		server.Lock()
		defer server.Unlock()
		return len(server.requests)
	}

	// One block range that the peer stores 501 block ranges of: an answer lists 70, so 8 answers. Each further request starts after the last block of the answer before.
	if count := run("one block range", testRanges(0, 1<<40), nil, model.blocks, nil); count != 8 {
		t.Errorf("one block range: %d requests, expected 8", count)
	}
	for n, request := range server.requests {
		// The answer before listed the blocks up to 140 * n - 2.
		first := uint64(0)
		if n > 0 {
			first = uint64(140*n - 1)
		}

		if !slices.Equal(request.RequestBlocks, testRanges(first, 1<<40-first)) {
			t.Errorf("one block range: request %d names the blocks %v, expected the blocks from %d on", n, request.RequestBlocks, first)
		}
	}

	// 300 files: a request names 35 file hashes, and an answer lists the entries that fit into its 1120 bytes: 2 bytes each, and 48 bytes for the three byte ranges
	// of a file that is stored. Each further request starts at the first file without an entry.
	count := run("files", nil, files, nil, entries)
	position := 0
	for n, request := range server.requests {
		named := min(35, 300-position)
		if len(request.RequestFiles) != named || !bytes.Equal(request.RequestFiles[0], files[position]) || len(request.RequestBlocks) != 0 {
			t.Fatalf("files: request %d names %d files, expected %d from file %d on", n, len(request.RequestFiles), named, position)
		}

		space := protocol.SwarmPayloadMax - 44
		for end := position + named; position < end && space >= 2+len(entries[position])*16; position++ {
			space -= 2 + len(entries[position])*16
		}
	}
	if position != 300 || count < 300/35 {
		t.Errorf("files: the %d requests end at file %d, expected 300", count, position)
	}

	// 200 block ranges of 4 blocks, 10 blocks apart, in descending order with every range twice, and the files. The first requests name 70 block ranges in ascending order.
	var blocks, expectedBlocks []protocol.BlockRange
	for n := uint64(0); n < 200; n++ {
		blocks = append(blocks, protocol.BlockRange{Offset: 4000 - n*10, Limit: 4}, protocol.BlockRange{Offset: 4000 - n*10, Limit: 2})
	}
	for _, target := range blockRangesMerge(blocks) {
		expectedBlocks = append(expectedBlocks, blockRangesStored(target, model.blocks)...)
	}

	run("block ranges and files", blocks, files, expectedBlocks, entries)

	if first := server.requests[0]; len(first.RequestBlocks) != 70 || len(first.RequestFiles) != 0 || first.RequestBlocks[0] != (protocol.BlockRange{Offset: 2010, Limit: 4}) || first.RequestBlocks[69] != (protocol.BlockRange{Offset: 2700, Limit: 4}) {
		t.Errorf("block ranges and files: the first request names %d block ranges and %d files, from %v to %v", len(first.RequestBlocks), len(first.RequestFiles), first.RequestBlocks[0], first.RequestBlocks[len(first.RequestBlocks)-1])
	}
	for n, request := range server.requests {
		if protocol.PacketLengthMin+35+len(request.RequestBlocks)*16+len(request.RequestFiles)*32 > 1232 {
			t.Errorf("block ranges and files: request %d exceeds a packet of 1232 bytes", n)
		}
	}

	// The same with answers of a smaller size, as a relay leaves room for.
	payloadMax = protocol.SwarmPayloadMaxRelay
	run("block ranges and files, smaller answers", blocks, files, expectedBlocks, entries)

	// Answers with room for three block ranges, or for one file entry with three byte ranges.
	payloadMax = 44 + 3*16 + 2
	if count := run("answers of three block ranges", testRanges(0, 100, 5000, 3), files[:4], slices.Concat(model.blocks[:50], testRanges(5000, 3)), entries[:4]); count != 17+4 {
		t.Errorf("answers of three block ranges: %d requests, expected 17 for the 51 block ranges and 4 for the files", count)
	}
}

// TestSwarmRequestStoredAnswers checks the answers that end a request for stored data with an error, and the ones that are dropped.
func TestSwarmRequestStoredAnswers(t *testing.T) {
	backend, network := testBackendLoopback(t)
	server := testSwarmServerNew(t, backend, network)
	other, _, _ := testPeerSocket(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _, _ := ed25519.GenerateKey(rand.Reader)

	previous := swarmRequestTimeout
	swarmRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { swarmRequestTimeout = previous })

	files := testHashesCore(3)
	whole := []protocol.ByteRange{{Offset: 0, Size: 10}}

	// stored returns the payload of an answer.
	stored := func(blockchain ed25519.PublicKey, version uint64, more bool, blocks []protocol.BlockRange, entries ...[]protocol.ByteRange) []byte {
		payload, _, _, err := protocol.EncodeSwarmStored(blockchain, &protocol.SwarmStored{Version: version, More: more, Blocks: blocks, Files: entries}, protocol.SwarmPayloadMax)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	notAvailable, _ := protocol.EncodeSwarmNotAvailable(key)

	requested := testRanges(10, 10, 30, 10)

	for _, test := range []struct {
		name     string
		answers  [][]byte // The answer to each request. A request above the last one is not answered.
		expected error
		requests int
	}{
		{"complete", [][]byte{stored(key, 1, false, testRanges(10, 2, 35, 5), whole, nil, whole)}, nil, 1},
		{"nothing stored of the request", [][]byte{stored(key, 1, false, nil, nil, nil, nil)}, nil, 1},
		{"Not available", [][]byte{notAvailable}, ErrSwarmNotAvailable, 1},
		{"no answer", nil, ErrSwarmNoAnswer, 1},
		{"MORE after a block, then complete", [][]byte{stored(key, 1, true, testRanges(10, 2)), stored(key, 1, false, testRanges(35, 5), whole, nil, whole)}, nil, 2},
		{"MORE after a file, then complete", [][]byte{stored(key, 1, true, testRanges(10, 2), whole), stored(key, 1, false, nil, nil, whole)}, nil, 2},
		{"MORE, then no answer", [][]byte{stored(key, 1, true, testRanges(10, 2))}, ErrSwarmNoAnswer, 2},
		{"MORE, then Not available", [][]byte{stored(key, 1, true, testRanges(10, 2)), notAvailable}, ErrSwarmNotAvailable, 2},
		{"MORE, then another version", [][]byte{stored(key, 1, true, testRanges(10, 2)), stored(key, 2, false, nil, nil, nil, nil)}, ErrSwarmVersion, 2},
		{"MORE without a block or a file", [][]byte{stored(key, 1, true, nil)}, ErrSwarmAnswer, 1},
		{"MORE with all file entries", [][]byte{stored(key, 1, true, testRanges(10, 2), whole, nil, whole)}, nil, 1},
		{"other blockchain", [][]byte{stored(otherKey, 1, false, testRanges(10, 2), whole, nil, whole)}, ErrSwarmAnswer, 1},
		{"block below the request", [][]byte{stored(key, 1, false, testRanges(9, 2), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block above the request", [][]byte{stored(key, 1, false, testRanges(39, 2), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block between the ranges of the request", [][]byte{stored(key, 1, false, testRanges(18, 4), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block range across two ranges of the request", [][]byte{stored(key, 1, false, testRanges(10, 30), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block range without a block", [][]byte{stored(key, 1, false, testRanges(12, 0), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"blocks in descending order", [][]byte{stored(key, 1, false, testRanges(30, 2, 10, 2), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block twice", [][]byte{stored(key, 1, false, testRanges(10, 2, 11, 2), nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"block ranges that touch", [][]byte{stored(key, 1, false, testRanges(10, 2, 12, 2), nil, nil, nil)}, nil, 1},
		{"one file entry less", [][]byte{stored(key, 1, false, nil, whole, nil)}, ErrSwarmAnswer, 1},
		{"one file entry more", [][]byte{stored(key, 1, false, nil, whole, nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"one file entry more with MORE", [][]byte{stored(key, 1, true, nil, whole, nil, nil, nil)}, ErrSwarmAnswer, 1},
		{"MORE, then a block of the first answer", [][]byte{stored(key, 1, true, testRanges(10, 5)), stored(key, 1, false, testRanges(14, 1), nil, nil, nil)}, ErrSwarmAnswer, 2},
	} {
		server.answer = func(number int, request *protocol.MessageSwarm) []byte {
			if number < len(test.answers) {
				return test.answers[number]
			}
			return nil
		}

		server.Lock()
		server.requests = nil
		server.Unlock()

		var err error
		var blocksStored []protocol.BlockRange
		var filesStored [][]protocol.ByteRange
		testWait(t, test.name, 10*time.Second, func() {
			_, blocksStored, filesStored, err = server.peer.SwarmRequestStored(key, requested, files)
		})

		server.Lock()
		count := len(server.requests)
		server.Unlock()

		if err != test.expected || count != test.requests {
			t.Errorf("%s: %v after %d requests, expected %v after %d", test.name, err, count, test.expected, test.requests)
		}
		if err != nil && (blocksStored != nil || filesStored != nil) {
			t.Errorf("%s: blocks %v and files %v returned with the error", test.name, blocksStored, filesStored)
		}
		if err == nil && len(filesStored) != 3 {
			t.Errorf("%s: %d file entries, expected 3", test.name, len(filesStored))
		}
	}

	// The second request of "MORE after a block" names the blocks after the last one listed, and all files; the one of "MORE after a file" no blocks and the files without an entry.
	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		return [][]byte{stored(key, 1, true, testRanges(10, 2)), stored(key, 1, true, testRanges(35, 5), whole), stored(key, 1, false, nil, nil, whole)}[number]
	}
	server.requests = nil

	_, blocksStored, filesStored, err := server.peer.SwarmRequestStored(key, requested, files)
	if err != nil || !slices.Equal(blocksStored, testRanges(10, 2, 35, 5)) || !testFilesEqual(filesStored, [][]protocol.ByteRange{whole, nil, whole}) {
		t.Fatalf("three answers: blocks %v and files %v: %v", blocksStored, filesStored, err)
	}
	if len(server.requests) != 3 || !slices.Equal(server.requests[1].RequestBlocks, testRanges(12, 8, 30, 10)) || len(server.requests[1].RequestFiles) != 3 {
		t.Fatalf("three answers: the second request names the blocks %v and %d files", server.requests[1].RequestBlocks, len(server.requests[1].RequestFiles))
	}
	if len(server.requests[2].RequestBlocks) != 0 || len(server.requests[2].RequestFiles) != 2 || !bytes.Equal(server.requests[2].RequestFiles[0], files[1]) {
		t.Fatalf("three answers: the third request names the blocks %v and %d files", server.requests[2].RequestBlocks, len(server.requests[2].RequestFiles))
	}

	// An answer with another sequence, one of another peer, and a second one with the sequence of the request are dropped. None of them blocks the worker that handles it.
	complete := stored(key, 7, false, nil, nil, nil, nil)
	handled := make(chan struct{})
	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		sequence := request.Sequence

		go func() {
			defer close(handled)

			server.send(stored(key, 8, false, nil, nil, nil, nil), sequence+1)
			server.send(stored(key, 8, false, nil, nil, nil, nil), sequence-1)
			(&testSwarmServer{peer: other}).send(stored(key, 8, false, nil, nil, nil, nil), sequence)
			server.send(complete, sequence)
			server.send(stored(key, 8, false, nil, nil, nil, nil), sequence)
			server.send(notAvailable, sequence)
		}()

		return nil
	}

	if version, _, _, err := server.peer.SwarmRequestStored(key, requested, files); err != nil || version != 7 {
		t.Errorf("answers with other sequences: version %d, expected 7: %v", version, err)
	}
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatalf("answers with other sequences: the answers were not all handled within 5 seconds")
	}

	// A peer that lists one block per answer and sets MORE: the request ends after the max count of requests.
	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		return stored(key, 1, true, testRanges(request.RequestBlocks[0].Offset, 1))
	}
	server.requests = nil

	if _, _, _, err := server.peer.SwarmRequestStored(key, testRanges(0, 1<<30), nil); err != ErrSwarmRequests || len(server.requests) != swarmRequestsMax || swarmRequestsMax != 256 {
		t.Errorf("one block per answer: %v after %d requests, expected %v after 256", err, len(server.requests), ErrSwarmRequests)
	}

	// The request is not sent to a peer without a connection.
	unconnected := &PeerInfo{Backend: backend, PublicKey: otherKey}
	if _, _, _, err := unconnected.SwarmRequestStored(key, requested, nil); err == nil || err == ErrSwarmNoAnswer {
		t.Errorf("peer without a connection: %v", err)
	}
	if _, _, _, err := server.peer.SwarmRequestStored(key, nil, [][]byte{files[0][:31]}); err == nil {
		t.Errorf("file hash of 31 bytes: no error")
	}
}

// testHashesCore returns the given count of random file hashes.
func testHashesCore(count int) (hashes [][]byte) {
	for n := 0; n < count; n++ {
		hash := make([]byte, protocol.HashSize)
		rand.Read(hash)
		hashes = append(hashes, hash)
	}
	return hashes
}

// TestSwarmRequestStoredVirtual checks two requests for stored data that run at the same time to a peer that is reached via a relay, sent through two virtual peers of it:
// their sequences differ, and each request receives its own answer.
func TestSwarmRequestStoredVirtual(t *testing.T) {
	backend, network := testBackendLoopback(t)
	server := testSwarmServerNew(t, backend, network)
	relay := server.peer
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	target, _, _ := ed25519.GenerateKey(rand.Reader)

	virtual1 := &PeerInfo{Backend: backend, PublicKey: target, isVirtual: true, relayPeer: relay}
	virtual2 := &PeerInfo{Backend: backend, PublicKey: target, isVirtual: true, relayPeer: relay}
	server.peer = virtual1

	// Both requests are answered once the second one arrived, the first one first. The version of an answer is the block number that its request names.
	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		if number == 0 {
			return nil
		}

		server.Lock()
		first := server.requests[0]
		server.Unlock()

		go func() {
			for _, request := range []*protocol.MessageSwarm{first, request} {
				payload, _, _, _ := protocol.EncodeSwarmStored(key, &protocol.SwarmStored{Version: request.RequestBlocks[0].Offset, Blocks: request.RequestBlocks}, protocol.SwarmPayloadMaxRelay)
				server.send(payload, request.Sequence)
			}
		}()

		return nil
	}

	var wait sync.WaitGroup
	for n, virtual := range []*PeerInfo{virtual1, virtual2} {
		wait.Add(1)

		go func() {
			defer wait.Done()

			block := uint64(100 + n)
			version, blocksStored, _, err := virtual.SwarmRequestStored(key, testRanges(block, 1), nil)
			if err != nil || version != block || !slices.Equal(blocksStored, testRanges(block, 1)) {
				t.Errorf("request for block %d: version %d with the blocks %v: %v", block, version, blocksStored, err)
			}
		}()
	}

	testWait(t, "two requests", 20*time.Second, wait.Wait)

	if len(server.requests) != 2 || server.requests[0].Sequence == server.requests[1].Sequence {
		t.Errorf("%d requests, or both with the sequence %d", len(server.requests), server.requests[0].Sequence)
	}
}

// TestSwarmAnswerSequence checks that an answer is handed to a request once, and only while the sequence of the request is valid:
// a second answer with the same sequence is dropped and does not hold up the handling of messages, and so is an answer that arrives after the sequence expired.
func TestSwarmAnswerSequence(t *testing.T) {
	backend, network := testBackendLoopback(t)
	server := testSwarmServerNew(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	previous := swarmRequestTimeout
	swarmRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { swarmRequestTimeout = previous })

	first, _, _, err := protocol.EncodeSwarmStored(key, &protocol.SwarmStored{Version: 1, Blocks: testRanges(10, 2)}, protocol.SwarmPayloadMax)
	if err != nil {
		t.Fatal(err)
	}
	second, _, _, err := protocol.EncodeSwarmStored(key, &protocol.SwarmStored{Version: 2, Blocks: testRanges(12, 1)}, protocol.SwarmPayloadMax)
	if err != nil {
		t.Fatal(err)
	}

	// Two answers with the sequence of the request are handled before the request reads one. The result is the first one.
	handled := make(chan struct{}, 1)
	backend.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		server.send(first, packet.Sequence)
		server.send(second, packet.Sequence)
		handled <- struct{}{}
	}

	var version uint64
	var blocks []protocol.BlockRange

	testWait(t, "two answers", 5*time.Second, func() {
		version, blocks, _, err = server.peer.SwarmRequestStored(key, testRanges(10, 10), nil)
	})
	if err != nil || version != 1 || !slices.Equal(blocks, testRanges(10, 2)) {
		t.Fatalf("two answers: version %d with the blocks %v, expected those of the first answer: %v", version, blocks, err)
	}

	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatalf("two answers: the second answer was not handled within 5 seconds")
	}

	// The sequence of a request expires at once: its answer is dropped.
	backend.networks.Sequences.ReplyTimeout = 0
	backend.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {
		server.send(first, packet.Sequence)
	}

	testWait(t, "expired sequence", 5*time.Second, func() {
		_, _, _, err = server.peer.SwarmRequestStored(key, testRanges(10, 10), nil)
	})
	if err != ErrSwarmNoAnswer {
		t.Fatalf("expired sequence: the request returned the error %v, expected %v", err, ErrSwarmNoAnswer)
	}
}
