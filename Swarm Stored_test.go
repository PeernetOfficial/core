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

	"github.com/PeernetOfficial/core/hashtree"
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

	if hash, _, err = backend.UserWarehouse.CreateFile(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}

	return hash
}

// testFileRangesOf returns the file ranges of the first bytes of the files with the hashes, of the given size.
func testFileRangesOf(size uint64, hashes ...[]byte) (files []protocol.FileRange) {
	for _, hash := range hashes {
		files = append(files, protocol.FileRange{Hash: hash, Offset: 0, Size: size})
	}
	return files
}

// testWholeFiles returns the file ranges of the whole files with the hashes.
func testWholeFiles(hashes ...[]byte) (files []protocol.FileRange) {
	return testFileRangesOf(math.MaxUint64, hashes...)
}

// testByteRanges returns byte ranges from pairs of an offset and a size.
func testByteRanges(numbers ...uint64) (ranges []protocol.ByteRange) {
	for n := 0; n < len(numbers); n += 2 {
		ranges = append(ranges, protocol.ByteRange{Offset: numbers[n], Size: numbers[n+1]})
	}
	return ranges
}

// testFilesEqual compares file entries: an entry without byte ranges is equal whether it is nil or empty.
func testFilesEqual(a, b [][]protocol.ByteRange) bool {
	return slices.EqualFunc(a, b, func(x, y []protocol.ByteRange) bool { return slices.Equal(x, y) })
}

// TestByteRanges checks the bytes of byte ranges that lie within a byte range, and which byte ranges are a file entry of an answer to a file range.
func TestByteRanges(t *testing.T) {
	const max = math.MaxUint64

	for _, test := range []struct{ offset, size, end uint64 }{{0, 0, 0}, {5, 0, 5}, {5, 10, 15}, {0, max, max}, {1, max - 1, max}, {1, max, max}, {max, 1, max}, {max, max, max}, {max - 5, 5, max}, {max - 5, 6, max}} {
		if end := byteRangeEnd(test.offset, test.size); end != test.end {
			t.Errorf("byte range of %d bytes from %d on ends at %d, expected %d", test.size, test.offset, end, test.end)
		}
	}

	stored := testByteRanges(10, 10, 30, 10, 40, 5, 100, 1)

	for _, test := range []struct {
		name         string
		ranges       []protocol.ByteRange
		offset, size uint64
		expected     []protocol.ByteRange
	}{
		{"whole file", stored, 0, max, stored},
		{"exactly the byte ranges", stored, 10, 91, stored},
		{"no byte range", nil, 0, max, nil},
		{"size 0", stored, 10, 0, nil},
		{"before the first byte range", stored, 0, 10, nil},
		{"up to the first byte", stored, 0, 11, testByteRanges(10, 1)},
		{"between byte ranges", stored, 20, 10, nil},
		{"after the last byte range", stored, 101, max, nil},
		{"last byte", stored, 100, max, testByteRanges(100, 1)},
		{"within a byte range", stored, 12, 3, testByteRanges(12, 3)},
		{"across byte ranges", stored, 15, 20, testByteRanges(15, 5, 30, 5)},
		{"across byte ranges that touch", stored, 39, 2, testByteRanges(39, 1, 40, 1)},
		{"from within a byte range to the end", stored, 44, max, testByteRanges(44, 1, 100, 1)},
		{"end of a byte range", stored, 19, 1, testByteRanges(19, 1)},
		{"behind the end of a byte range", stored, 20, 1, nil},
		{"byte range up to the highest offset", testByteRanges(max-10, 10), max - 4, max, testByteRanges(max-4, 4)},
		{"byte range beyond the highest offset", testByteRanges(max-10, 50), 0, max, testByteRanges(max-10, 10)},
	} {
		if within := byteRangesWithin(test.ranges, test.offset, test.size); !slices.Equal(within, test.expected) {
			t.Errorf("%s: %v, expected %v", test.name, within, test.expected)
		}
	}

	for _, test := range []struct {
		name         string
		ranges       []protocol.ByteRange
		offset, size uint64
		valid        bool
	}{
		{"no byte range", nil, 0, 0, true},
		{"the file range", testByteRanges(10, 20), 10, 20, true},
		{"within the file range", testByteRanges(11, 5, 20, 10), 10, 20, true},
		{"byte ranges that touch", testByteRanges(11, 5, 16, 5), 10, 20, true},
		{"first byte before the file range", testByteRanges(9, 5), 10, 20, false},
		{"last byte after the file range", testByteRanges(25, 6), 10, 20, false},
		{"after the file range", testByteRanges(30, 1), 10, 20, false},
		{"second byte range after the file range", testByteRanges(10, 1, 29, 2), 10, 20, false},
		{"byte range without a byte", testByteRanges(15, 0), 10, 20, false},
		{"byte range without a byte after one", testByteRanges(10, 5, 15, 0), 10, 20, false},
		{"descending order", testByteRanges(20, 5, 10, 5), 10, 20, false},
		{"byte twice", testByteRanges(10, 5, 14, 5), 10, 20, false},
		{"byte range twice", testByteRanges(10, 5, 10, 5), 10, 20, false},
		{"file range without a byte", testByteRanges(10, 1), 10, 0, false},
		{"whole file", testByteRanges(0, 5, max-1, 1), 0, max, true},
		{"file range up to the highest offset", testByteRanges(max-3, 3), max - 5, max, true},
		{"byte range beyond the highest offset", testByteRanges(max-3, 4), 0, max, false},
		{"byte range that wraps into the file range", testByteRanges(max, 12), 10, 20, false},
		{"byte range that wraps after one", testByteRanges(10, 1, max-1, 15), 10, max, false},
	} {
		if valid := byteRangesValid(test.ranges, protocol.FileRange{Offset: test.offset, Size: test.size}); valid != test.valid {
			t.Errorf("%s: valid %t, expected %t", test.name, valid, test.valid)
		}
	}
}

// TestSwarmStored checks what a peer answers to a request for stored data: the version it stores, the blocks of the requested block ranges that it stores,
// in the order of the request, and for each file range the byte ranges that it stores within it. It has no answer if it stores no block of the blockchain and no data of the files.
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

	// A file of which the peer stores the first and the third fragment.
	const fragment = hashtree.FragmentSize
	fragments := make([]byte, 3*fragment+10)
	rand.Read(fragments)
	file3 := testFragments(t, backend.UserWarehouse, fragments, 0, 2)

	// ranges returns file ranges from an offset and a size for each of the hashes.
	ranges := func(hashes [][]byte, numbers ...uint64) (files []protocol.FileRange) {
		for n, hash := range hashes {
			files = append(files, protocol.FileRange{Hash: hash, Offset: numbers[2*n], Size: numbers[2*n+1]})
		}
		return files
	}

	for _, test := range []struct {
		name      string
		key       ed25519.PublicKey
		blocks    []protocol.BlockRange
		files     []protocol.FileRange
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
		{"files", self, nil, testWholeFiles(file1, unknown, file2, empty, file1), true, nil, [][]protocol.ByteRange{whole(700), nil, whole(1), nil, whole(700)}},
		{"blocks and files", self, testRanges(5, 5), testWholeFiles(unknown, file2), true, testRanges(5, 1), [][]protocol.ByteRange{nil, whole(1)}},
		{"file hash of 31 bytes", self, nil, testWholeFiles(file1[:31]), true, nil, [][]protocol.ByteRange{nil}},
		{"byte ranges of a file", self, nil, ranges([][]byte{file1, file1, file1, file1, file1}, 0, 700, 100, 50, 699, 1, 650, math.MaxUint64, 0, 701), true, nil, [][]protocol.ByteRange{whole(700), testByteRanges(100, 50), testByteRanges(699, 1), testByteRanges(650, 50), whole(700)}},
		{"byte ranges after the end of a file", self, nil, ranges([][]byte{file1, file1, file2}, 700, 10, math.MaxUint64, math.MaxUint64, 1, 1), true, nil, [][]protocol.ByteRange{nil, nil, nil}},
		{"byte range of no byte", self, nil, ranges([][]byte{file1, file2}, 0, 0, 0, 1), true, nil, [][]protocol.ByteRange{nil, whole(1)}},
		{"file with fragments", self, nil, testWholeFiles(file3), true, nil, [][]protocol.ByteRange{testByteRanges(0, fragment, 2*fragment, fragment)}},
		{"file with fragments, byte ranges", self, nil, ranges([][]byte{file3, file3, file3, file3}, fragment-5, fragment+10, fragment, fragment, 2*fragment+7, math.MaxUint64, 3*fragment, 10), true, nil, [][]protocol.ByteRange{testByteRanges(fragment-5, 5, 2*fragment, 5), nil, testByteRanges(2*fragment+7, fragment-7), nil}},
		{"other blockchain, byte range that is not stored of a file", other, nil, ranges([][]byte{file3, file1}, fragment, fragment, 700, 1), true, nil, [][]protocol.ByteRange{nil, nil}},
		{"other blockchain, blocks", other, testRanges(0, 10), nil, false, nil, nil},
		{"other blockchain, nothing requested", other, nil, nil, false, nil, nil},
		{"other blockchain, files not stored", other, testRanges(0, 10), testWholeFiles(unknown, empty), false, nil, [][]protocol.ByteRange{nil, nil}},
		{"other blockchain, file stored", other, testRanges(0, 10), testWholeFiles(unknown, file1), true, nil, [][]protocol.ByteRange{nil, whole(700)}},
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
	if stored, available := backend.swarmStored(other, nil, testWholeFiles(file1)); available || !testFilesEqual(stored.Files, [][]protocol.ByteRange{nil}) {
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
	request := func(name string, key ed25519.PublicKey, blocks []protocol.BlockRange, files []protocol.FileRange, control uint8) (version uint64, blocksStored []protocol.BlockRange, filesStored [][]protocol.ByteRange, err error) {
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

	version, blocks, files, err := request("blocks and files", backendB.peerPublicKey, testRanges(3, 100, 0, 1), testWholeFiles(unknown, file), protocol.SwarmControlStored)
	if err != nil {
		t.Fatalf("blocks and files: %v", err)
	}
	if version != 0 || !slices.Equal(blocks, testRanges(0, 1, 3, 2)) || !testFilesEqual(files, [][]protocol.ByteRange{nil, {{Offset: 0, Size: 3000}}}) {
		t.Fatalf("blocks and files: version %d, blocks %v, files %v", version, blocks, files)
	}

	// A blockchain the peer stores no block of: the answer states the file it stores.
	version, blocks, files, err = request("other blockchain, file stored", other, testRanges(0, 5), testWholeFiles(file), protocol.SwarmControlStored)
	if err != nil || version != 0 || len(blocks) != 0 || !testFilesEqual(files, [][]protocol.ByteRange{{{Offset: 0, Size: 3000}}}) {
		t.Fatalf("other blockchain, file stored: version %d, blocks %v, files %v: %v", version, blocks, files, err)
	}

	// No data of the blockchain: Not available.
	if _, blocks, files, err = request("other blockchain", other, testRanges(0, 5), testWholeFiles(unknown), protocol.SwarmControlNotAvailable); err != ErrSwarmNotAvailable || blocks != nil || files != nil {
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
	for _, file := range request.RequestFiles {
		stored.Files = append(stored.Files, byteRangesWithin(model.files[string(file.Hash)], file.Offset, file.Size))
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
			version, blocksStored, filesStored, err = server.peer.SwarmRequestStored(key, blocks, testWholeFiles(hashes...))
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

	// 300 files: a request names 23 file ranges, and an answer lists the entries that fit into its 1120 bytes: 2 bytes each, and 48 bytes for the three byte ranges
	// of a file that is stored. A file entry that does not fit is cut. Each further request starts behind the last byte range of the last file entry, or at the first file without an entry.
	count := run("files", nil, files, nil, entries)
	position := 0
	for n, request := range server.requests {
		// position is the first file without a complete entry. The request names it from behind the byte ranges that the answer before listed of it.
		first := request.RequestFiles[0]
		if len(request.RequestFiles) != min(23, 300-position) || !bytes.Equal(first.Hash, files[position]) || len(request.RequestBlocks) != 0 {
			t.Fatalf("files: request %d names %d files, expected %d from file %d on", n, len(request.RequestFiles), min(23, 300-position), position)
		}

		space := protocol.SwarmPayloadMax - 44
		for named := 0; named < len(request.RequestFiles); named++ {
			entry := byteRangesWithin(entries[position], request.RequestFiles[named].Offset, request.RequestFiles[named].Size)
			if size := 2 + len(entry)*16; size <= space {
				space -= size
				position++
				continue
			}

			// The entry is cut if a byte range of it fits. The file is then named again, from behind the last byte range listed.
			if listed := (space - 2) / 16; listed >= 1 {
				if next := server.requests[n+1].RequestFiles[0]; !bytes.Equal(next.Hash, files[position]) || next.Offset != entry[listed-1].Offset+entry[listed-1].Size || next.Size != math.MaxUint64-next.Offset {
					t.Fatalf("files: request %d names file %d from %d on, expected from behind the byte range %v", n+1, position, next.Offset, entry[listed-1])
				}
			}
			break
		}
	}
	if position != 300 || count < 300/23 {
		t.Errorf("files: the %d requests end at file %d, expected 300", count, position)
	}

	// A file of 500 byte ranges and a file of three: an answer lists 69 byte ranges, so the eighth answer lists the last 17 and the entry of the other file.
	// Each further request names the file from behind the last byte range of the answer before.
	big := testHashesCore(1)[0]
	for n := uint64(0); n < 500; n++ {
		model.files[string(big)] = append(model.files[string(big)], protocol.ByteRange{Offset: n * 100, Size: 60})
	}

	if count := run("file of 500 byte ranges", nil, [][]byte{big, files[0]}, nil, [][]protocol.ByteRange{model.files[string(big)], entries[0]}); count != 8 {
		t.Errorf("file of 500 byte ranges: %d requests, expected 8", count)
	}
	for n, request := range server.requests {
		offset := uint64(n) * 69 * 100
		if n > 0 {
			offset -= 40
		}
		if len(request.RequestFiles) != 2 || !bytes.Equal(request.RequestFiles[0].Hash, big) || request.RequestFiles[0].Offset != offset || request.RequestFiles[0].Size != math.MaxUint64-offset || !bytes.Equal(request.RequestFiles[1].Hash, files[0]) {
			t.Errorf("file of 500 byte ranges: request %d names %d files, the first from %d on, expected from %d on", n, len(request.RequestFiles), request.RequestFiles[0].Offset, offset)
		}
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
		if protocol.PacketLengthMin+35+len(request.RequestBlocks)*16+len(request.RequestFiles)*48 > 1232 {
			t.Errorf("block ranges and files: request %d exceeds a packet of 1232 bytes", n)
		}
	}

	// The same with answers of a smaller size, as a relay leaves room for.
	payloadMax = protocol.SwarmPayloadMaxRelay
	run("block ranges and files, smaller answers", blocks, files, expectedBlocks, entries)

	// Answers with room for three block ranges, or for one file entry with three byte ranges. The entries of the 4 files take 3 answers:
	// the three byte ranges of the first file; no further one of it, none of the second file and two byte ranges of the third; its last byte range and none of the fourth file.
	payloadMax = 44 + 3*16 + 2
	if count := run("answers of three block ranges", testRanges(0, 100, 5000, 3), files[:4], slices.Concat(model.blocks[:50], testRanges(5000, 3)), entries[:4]); count != 17+3 {
		t.Errorf("answers of three block ranges: %d requests, expected 17 for the 51 block ranges and 3 for the files", count)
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

	// The request names the first 10 bytes of three files.
	hashes := testHashesCore(3)
	files := testFileRangesOf(10, hashes...)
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
	if len(server.requests[2].RequestBlocks) != 0 || len(server.requests[2].RequestFiles) != 2 || !bytes.Equal(server.requests[2].RequestFiles[0].Hash, hashes[1]) {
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
	if _, _, _, err := server.peer.SwarmRequestStored(key, nil, testWholeFiles(hashes[0][:31])); err == nil {
		t.Errorf("file hash of 31 bytes: no error")
	}
}

// TestSwarmRequestStoredFiles checks the file entries of the answers to a request for stored data. Each file entry lists byte ranges within its file range, in ascending order; another answer is an error.
// An answer with MORE is complete, in its last file entry, up to the end of the last byte range: the next request names the remainder of that file range first, and the byte ranges of its answer
// are returned in the same entry. A last file entry without byte ranges, and one whose last byte range ends with the file range, is complete.
func TestSwarmRequestStoredFiles(t *testing.T) {
	backend, network := testBackendLoopback(t)
	server := testSwarmServerNew(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	previous := swarmRequestTimeout
	swarmRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { swarmRequestTimeout = previous })

	// The request names the bytes 100 to 199 of the first file, the whole second file, and the bytes from 50 on of the third file.
	const max = math.MaxUint64
	hashes := testHashesCore(3)
	files := []protocol.FileRange{{Hash: hashes[0], Offset: 100, Size: 100}, {Hash: hashes[1], Offset: 0, Size: max}, {Hash: hashes[2], Offset: 50, Size: max}}

	// stored returns the payload of an answer with the file entries.
	stored := func(more bool, entries ...[]protocol.ByteRange) []byte {
		payload, _, _, err := protocol.EncodeSwarmStored(key, &protocol.SwarmStored{Version: 1, More: more, Files: entries}, protocol.SwarmPayloadMax)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	// file returns a file range of the file with the number.
	file := func(number int, offset, size uint64) protocol.FileRange {
		return protocol.FileRange{Hash: hashes[number], Offset: offset, Size: size}
	}
	r := testByteRanges

	for _, test := range []struct {
		name     string
		answers  [][]byte               // The answer to each request. A request above the last one is not answered.
		expected error                  // The error that the request returns
		requests [][]protocol.FileRange // The file ranges that each request names
		entries  [][]protocol.ByteRange // The file entries returned
	}{
		{"complete", [][]byte{stored(false, r(100, 10, 150, 50), nil, r(50, 1, max-1, 1))}, nil, [][]protocol.FileRange{files}, [][]protocol.ByteRange{r(100, 10, 150, 50), nil, r(50, 1, max-1, 1)}},
		{"byte range before the file range", [][]byte{stored(false, r(99, 2), nil, nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte range after the file range", [][]byte{stored(false, r(199, 2), nil, nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte range before the file range, third file", [][]byte{stored(false, nil, nil, r(49, 1))}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte range beyond the highest offset", [][]byte{stored(false, nil, r(max-1, 2), nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte range without a byte", [][]byte{stored(false, nil, r(5, 0), nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte ranges in descending order", [][]byte{stored(false, nil, r(20, 5, 10, 5), nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte twice", [][]byte{stored(false, nil, r(10, 5, 14, 5), nil)}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},
		{"byte range that is not valid, with MORE", [][]byte{stored(true, r(99, 2))}, ErrSwarmAnswer, [][]protocol.FileRange{files}, nil},

		{"MORE within the first file", [][]byte{stored(true, r(100, 10, 120, 5)), stored(false, r(150, 50), r(7, 1), nil)}, nil,
			[][]protocol.FileRange{files, {file(0, 125, 75), files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10, 120, 5, 150, 50), r(7, 1), nil}},
		{"MORE within the first file, nothing more of it", [][]byte{stored(true, r(100, 10)), stored(false, nil, r(7, 1), nil)}, nil,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10), r(7, 1), nil}},
		{"MORE at the end of the first file range", [][]byte{stored(true, r(100, 10, 190, 10)), stored(false, r(7, 1), nil)}, nil,
			[][]protocol.FileRange{files, {files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10, 190, 10), r(7, 1), nil}},
		{"MORE after a file entry without byte ranges", [][]byte{stored(true, r(100, 10), nil), stored(false, r(60, 1))}, nil,
			[][]protocol.FileRange{files, {files[2]}}, [][]protocol.ByteRange{r(100, 10), nil, r(60, 1)}},
		{"MORE within the second file", [][]byte{stored(true, nil, r(0, 5, 10, 5)), stored(false, r(20, 1), r(50, 1))}, nil,
			[][]protocol.FileRange{files, {file(1, 15, max-15), files[2]}}, [][]protocol.ByteRange{nil, r(0, 5, 10, 5, 20, 1), r(50, 1)}},
		{"MORE within the last file", [][]byte{stored(true, nil, nil, r(50, 10)), stored(false, r(60, 5))}, nil,
			[][]protocol.FileRange{files, {file(2, 60, max-60)}}, [][]protocol.ByteRange{nil, nil, r(50, 10, 60, 5)}},
		{"MORE at the end of the last file range", [][]byte{stored(true, nil, nil, r(max-1, 1))}, nil,
			[][]protocol.FileRange{files}, [][]protocol.ByteRange{nil, nil, r(max-1, 1)}},
		{"MORE after the last file entry without byte ranges", [][]byte{stored(true, r(100, 1), nil, nil)}, nil,
			[][]protocol.FileRange{files}, [][]protocol.ByteRange{r(100, 1), nil, nil}},
		{"MORE three times within a file", [][]byte{stored(true, r(100, 10)), stored(true, r(120, 10)), stored(true, r(130, 10)), stored(false, nil, nil, nil)}, nil,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}, {file(0, 130, 70), files[1], files[2]}, {file(0, 140, 60), files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10, 120, 10, 130, 10), nil, nil}},
		{"MORE within a file, then within the next", [][]byte{stored(true, r(100, 10)), stored(true, r(150, 1), r(3, 3)), stored(false, nil, r(50, 5))}, nil,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}, {file(1, 6, max-6), files[2]}}, [][]protocol.ByteRange{r(100, 10, 150, 1), r(3, 3), r(50, 5)}},
		{"MORE within a file, then MORE after nothing more of it", [][]byte{stored(true, r(100, 10)), stored(true, nil), stored(false, r(7, 1), nil)}, nil,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}, {files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10), r(7, 1), nil}},
		{"MORE within a file, then MORE at the end of its file range", [][]byte{stored(true, r(100, 10)), stored(true, r(190, 10)), stored(false, r(7, 1), nil)}, nil,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}, {files[1], files[2]}}, [][]protocol.ByteRange{r(100, 10, 190, 10), r(7, 1), nil}},
		{"MORE within a file, then a byte range of the first answer", [][]byte{stored(true, r(100, 10)), stored(false, r(109, 5), nil, nil)}, ErrSwarmAnswer,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}}, nil},
		{"MORE within a file, then no answer", [][]byte{stored(true, r(100, 10))}, ErrSwarmNoAnswer,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}}, nil},
		{"MORE within a file, then one file entry less", [][]byte{stored(true, r(100, 10)), stored(false, nil, nil)}, ErrSwarmAnswer,
			[][]protocol.FileRange{files, {file(0, 110, 90), files[1], files[2]}}, nil},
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
		var filesStored [][]protocol.ByteRange
		testWait(t, test.name, 10*time.Second, func() {
			_, _, filesStored, err = server.peer.SwarmRequestStored(key, nil, files)
		})

		if err != test.expected {
			t.Errorf("%s: %v, expected %v", test.name, err, test.expected)
		}
		if !testFilesEqual(filesStored, test.entries) {
			t.Errorf("%s: file entries %v, expected %v", test.name, filesStored, test.entries)
		}

		server.Lock()
		if len(server.requests) != len(test.requests) {
			t.Errorf("%s: %d requests, expected %d", test.name, len(server.requests), len(test.requests))
		}
		for n, request := range server.requests {
			if n < len(test.requests) && !slices.EqualFunc(request.RequestFiles, test.requests[n], func(x, y protocol.FileRange) bool {
				return bytes.Equal(x.Hash, y.Hash) && x.Offset == y.Offset && x.Size == y.Size
			}) {
				t.Errorf("%s: request %d names the file ranges %v, expected %v", test.name, n, request.RequestFiles, test.requests[n])
			}
		}
		server.Unlock()
	}

	// The file ranges of the caller are not changed.
	if files[0].Offset != 100 || files[0].Size != 100 || files[1].Offset != 0 || files[2].Offset != 50 {
		t.Errorf("the file ranges of the caller changed: %v", files)
	}

	// 30 file ranges, of which a request names 23. The first answer sets MORE within the first file; the second one lists the remainder of it and the 22 files after it, without MORE.
	// The third request names the 7 files that did not fit, and each of its file entries is one of its own.
	many := testFileRangesOf(1000, testHashesCore(30)...)
	one := func(count int) (entries [][]protocol.ByteRange) {
		for n := 0; n < count; n++ {
			entries = append(entries, r(uint64(n), 1))
		}
		return entries
	}

	server.answer = func(number int, request *protocol.MessageSwarm) []byte {
		switch number {
		case 0:
			return stored(true, r(500, 10))
		case 1:
			return stored(false, append([][]protocol.ByteRange{r(900, 1)}, one(22)...)...)
		default:
			return stored(false, one(len(request.RequestFiles))...)
		}
	}
	server.Lock()
	server.requests = nil
	server.Unlock()

	_, _, filesStored, err := server.peer.SwarmRequestStored(key, nil, many)
	if err != nil || !testFilesEqual(filesStored, slices.Concat([][]protocol.ByteRange{r(500, 10, 900, 1)}, one(22), one(7))) {
		t.Fatalf("30 file ranges: %d file entries: %v", len(filesStored), err)
	}

	server.Lock()
	defer server.Unlock()
	if len(server.requests) != 3 || len(server.requests[0].RequestFiles) != 23 || len(server.requests[1].RequestFiles) != 23 || len(server.requests[2].RequestFiles) != 7 {
		t.Fatalf("30 file ranges: %d requests", len(server.requests))
	}
	if second, third := server.requests[1].RequestFiles, server.requests[2].RequestFiles; !bytes.Equal(second[0].Hash, many[0].Hash) || second[0].Offset != 510 || second[0].Size != 490 || !bytes.Equal(second[22].Hash, many[22].Hash) || !bytes.Equal(third[0].Hash, many[23].Hash) || third[0].Offset != 0 || third[0].Size != 1000 {
		t.Errorf("30 file ranges: the second request names the first file from %d on, the third one %d files from %x on", second[0].Offset, len(third), third[0].Hash)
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
