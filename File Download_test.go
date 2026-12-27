/*
File Name:  File Download_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testDownloadRequest is a Transfer request that the peer that downloads sent: for the hash tree of the file, or for file data.
type testDownloadRequest struct {
	tree          bool
	offset, limit uint64
}

// testDownload is a peer A that downloads a file, and the peers that store data of the file. All are on the loopback address and process packets until the test ends.
// Each peer is in the peer list of A, and A is in its peer list. The blockchain of the file record is one that no peer stores a block of: the lookup of a download reports no peer.
type testDownload struct {
	t        *testing.T
	backendA *Backend
	networkA *Network
	whA      *warehouse.Warehouse
	file     []byte
	hash     []byte
	tree     []byte
	size     uint64
	key      ed25519.PublicKey // Peer ID of the blockchain of the file record
	peers    []*PeerInfo       // The peers in the peer list of A

	// onRequest is called with each Transfer request before A sends it on the connection, if it is set.
	onRequest func(msg *protocol.MessageTransfer, connection *Connection)

	sync.Mutex
	requests map[string][]testDownloadRequest // Transfer requests that A sent, by the Peer ID of the receiver
	sequence []testDownloadRequest            // Transfer requests that A sent, in the order sent
}

const testFragment = hashtree.FragmentSize

// testDownloadNew returns a peer A that stores nothing, and a file of random data of the size.
func testDownloadNew(t *testing.T, size int) (download *testDownload) {
	t.Helper()
	testRootPeers(t)

	download = &testDownload{t: t, file: make([]byte, size), size: uint64(size), requests: make(map[string][]testDownloadRequest)}
	download.backendA, download.networkA = testBackendLive(t, 0)
	download.backendA.initKademlia()
	download.backendA.swarms.wake = make(chan struct{}, 1)

	var err error
	if download.whA, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	download.backendA.UserWarehouse = download.whA

	rand.Read(download.file)
	download.hash, download.tree = testHashTree(t, download.file)
	download.key, _, _ = ed25519.GenerateKey(rand.Reader)

	download.backendA.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		if packet.Command != protocol.CommandTransfer {
			return
		}

		msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: *packet})
		if err != nil {
			t.Errorf("Transfer message sent: %v", err)
		} else if msg.Control == protocol.TransferControlRequestStart || msg.Control == protocol.TransferControlRequestHashTree {
			request := testDownloadRequest{tree: msg.Control == protocol.TransferControlRequestHashTree, offset: msg.Offset, limit: msg.Limit}

			download.Lock()
			download.requests[string(receiverPublicKey)] = append(download.requests[string(receiverPublicKey)], request)
			download.sequence = append(download.sequence, request)
			download.Unlock()

			if download.onRequest != nil {
				download.onRequest(msg, connection)
			}
		}
	}

	return download
}

// storing returns a new peer that stores the file whole, or with numbers the hash tree of the file and its fragments with the numbers. peer is the peer in the peer list of A.
func (download *testDownload) storing(whole bool, numbers ...int) (backend *Backend, peer *PeerInfo) {
	download.t.Helper()

	backend, network := testBackendLive(download.t, 0)

	var err error
	if backend.UserWarehouse, err = warehouse.Init(download.t.TempDir()); err != nil {
		download.t.Fatal(err)
	}

	if whole {
		if _, status, err := backend.UserWarehouse.CreateFile(bytes.NewReader(download.file)); status != warehouse.StatusOK {
			download.t.Fatalf("storing the file: status %d: %v", status, err)
		}
	} else {
		testFragments(download.t, backend.UserWarehouse, download.file, numbers...)
	}

	peer = testConnect(download.backendA, download.networkA, backend, network)
	testConnect(backend, network, download.backendA, download.networkA)
	download.peers = append(download.peers, peer)

	return backend, peer
}

// run downloads the file with the size of the file record. It fails the test if the download does not return within a minute.
func (download *testDownload) run(fileSize uint64, peers []*PeerInfo, transfers int, stop <-chan struct{}) (err error) {
	download.t.Helper()

	select {
	case err = <-download.start(fileSize, peers, transfers, stop):
	case <-time.After(time.Minute):
		download.t.Fatalf("the download did not return within a minute")
	}

	return err
}

// start starts the download of the file with the size of the file record. The channel returns its result.
func (download *testDownload) start(fileSize uint64, peers []*PeerInfo, transfers int, stop <-chan struct{}) (result chan error) {
	result = make(chan error, 1)

	go func() {
		result <- download.backendA.FileDownload(testDownloadRecord(download.key, download.hash, fileSize), testDownloadVersion, testDownloadBlock, peers, transfers, stop)
	}()

	return result
}

// sent returns the Transfer requests that A sent to the peer.
func (download *testDownload) sent(peer *PeerInfo) (requests []testDownloadRequest) {
	download.Lock()
	defer download.Unlock()

	return slices.Clone(download.requests[string(peer.PublicKey)])
}

// sentAll returns the Transfer requests that A sent, in the order sent.
func (download *testDownload) sentAll() (requests []testDownloadRequest) {
	download.Lock()
	defer download.Unlock()

	return slices.Clone(download.sequence)
}

// fragmentRanges returns the byte ranges of the fragments with the numbers, which are in ascending order.
func (download *testDownload) fragmentRanges(numbers ...int) (ranges []warehouse.Range) {
	for _, number := range numbers {
		offset := uint64(number) * testFragment
		size := min(testFragment, download.size-offset)

		if last := len(ranges) - 1; last >= 0 && ranges[last].Offset+ranges[last].Size == offset {
			ranges[last].Size += size
		} else {
			ranges = append(ranges, warehouse.Range{Offset: offset, Size: size})
		}
	}

	return ranges
}

// expectStored checks that A stores the fragments with the numbers of the file with the size, and no other.
func (download *testDownload) expectStored(name string, fileSize uint64, numbers ...int) {
	download.t.Helper()

	fileSizeStored, ranges, found := download.whA.StoredRanges(download.hash)
	if !found || fileSizeStored != fileSize || !slices.Equal(ranges, download.fragmentRanges(numbers...)) {
		download.t.Fatalf("%s: found %t, file size %d, byte ranges stored %v, expected the size %d and %v", name, found, fileSizeStored, ranges, fileSize, download.fragmentRanges(numbers...))
	}
}

// expectWhole checks that A stores the file whole, with its hash tree.
func (download *testDownload) expectWhole(name string) {
	download.t.Helper()

	if _, fileSize, status, err := download.whA.FileExists(download.hash); status != warehouse.StatusOK || fileSize != download.size {
		download.t.Fatalf("%s: file stored with the status %d, size %d: %v", name, status, fileSize, err)
	}

	var buffer bytes.Buffer
	if status, _, err := download.whA.ReadFile(download.hash, 0, 0, &buffer); status != warehouse.StatusOK || !bytes.Equal(buffer.Bytes(), download.file) {
		download.t.Fatalf("%s: the file stored is not the file: status %d, %d bytes: %v", name, status, buffer.Len(), err)
	}

	// A file of one fragment has no hash tree.
	testExpectHashTree(download.t, name, download.whA, download.hash, download.size, download.tree, len(download.tree) > 0)
}

// wait waits until the condition holds. It fails the test after 20 seconds.
func (download *testDownload) wait(name string, condition func() bool) {
	download.t.Helper()

	for deadline := time.Now().Add(20 * time.Second); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			download.t.Fatalf("%s: not within 20 seconds", name)
		}
	}
}

// running starts to sample the count of transfers of A that run at the same time. The function returned ends it and returns the highest count.
func (download *testDownload) running() (highest func() int32) {
	stop, ended := make(chan struct{}), make(chan int32)

	go func() {
		var most int32

		for {
			var count int32
			for _, peer := range download.peers {
				count += atomic.LoadInt32(&peer.transfers)
			}
			most = max(most, count)

			select {
			case <-stop:
				ended <- most
				return
			default:
				runtime.Gosched()
			}
		}
	}()

	return func() int32 {
		close(stop)
		return <-ended
	}
}

// testHold holds each packet that the backend receives and that matches, with the worker that handles it, until release is called. held reports each packet that is held.
func testHold(t *testing.T, backend *Backend, match func(packet *protocol.PacketRaw) bool) (held chan struct{}, release func()) {
	held = make(chan struct{}, 100)
	released := make(chan struct{})

	var once sync.Once
	release = func() { once.Do(func() { close(released) }) }
	t.Cleanup(release)

	backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
		if match(packet) {
			held <- struct{}{}
			<-released
		}
	}

	return held, release
}

// testIsSwarm returns whether the packet is a Swarm message.
func testIsSwarm(packet *protocol.PacketRaw) bool {
	return packet.Command == protocol.CommandSwarm
}

// testIsTransfer returns the Transfer message of the packet, or nil if it is another message.
func testIsTransfer(packet *protocol.PacketRaw) (msg *protocol.MessageTransfer) {
	if packet.Command != protocol.CommandTransfer {
		return nil
	}

	msg, _ = protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: *packet})
	return msg
}

// testIsFirstFragments returns whether the packet is a Transfer request for file data from the start of the file on.
func testIsFirstFragments(packet *protocol.PacketRaw) bool {
	msg := testIsTransfer(packet)
	return msg != nil && msg.Control == protocol.TransferControlRequestStart && msg.Offset == 0
}

// testFlipByte flips a bit of the byte at the offset of the file at the path.
func testFlipByte(t *testing.T, path string, offset int64) {
	t.Helper()

	file, err := os.OpenFile(path, os.O_RDWR, 0666)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	var data [1]byte
	if _, err = file.ReadAt(data[:], offset); err != nil {
		t.Fatal(err)
	}
	data[0] ^= 0x10
	if _, err = file.WriteAt(data[:], offset); err != nil {
		t.Fatal(err)
	}
}

// testStoredPath returns the path of the file that the backend stores whole.
func (download *testDownload) storedPath(backend *Backend) (path string) {
	download.t.Helper()

	path, _, status, err := backend.UserWarehouse.FileExists(download.hash)
	if status != warehouse.StatusOK {
		download.t.Fatalf("file of the peer: status %d: %v", status, err)
	}

	return path
}

// testNumbers returns the numbers from first to last.
func testNumbers(first, last int) (numbers []int) {
	for number := first; number <= last; number++ {
		numbers = append(numbers, number)
	}
	return numbers
}

// TestFileDownload downloads a file of 41 fragments from three peers that store it whole, with one transfer and with three transfers at the same time. The hash tree is requested first, then the last fragment.
// The file stored is the file, with its hash tree, and no more transfers run at the same time than the count given.
// testDownloadVersion and testDownloadBlock are the version of the blockchain and the number of the block that the tests download a file with.
const testDownloadVersion, testDownloadBlock = 3, 17

// testDownloadID returns the File ID that the tests download a file of a blockchain with: it is taken from the Peer ID of the blockchain and the hash of the file.
func testDownloadID(key ed25519.PublicKey, hash []byte) (id uuid.UUID) {
	for n := 0; n < len(id) && n < len(key) && n < len(hash); n++ {
		id[n] = key[n] ^ hash[n]
	}

	return id
}

// testDownloadRecord returns the file record of the blockchain that the tests download the file with.
func testDownloadRecord(key ed25519.PublicKey, hash []byte, size uint64) blockchain.BlockRecordFile {
	return blockchain.BlockRecordFile{Hash: hash, ID: testDownloadID(key, hash), Size: size, OwnerPublicKey: key}
}

func TestFileDownload(t *testing.T) {
	for _, transfers := range []int{1, 3} {
		download := testDownloadNew(t, 40*testFragment+123)

		// The peers answer the first Transfer request once each one has answered the request for stored data: the three peers then wait for a transfer.
		var answers int32
		download.backendA.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
			if _, isSwarm := message.(*protocol.MessageSwarm); isSwarm {
				atomic.AddInt32(&answers, 1)
			}
		}

		var releases []func()
		for n := 0; n < 3; n++ {
			backend, _ := download.storing(true)
			_, release := testHold(t, backend, func(packet *protocol.PacketRaw) bool { return testIsTransfer(packet) != nil })
			releases = append(releases, release)
		}

		highest := download.running()
		result := download.start(download.size, download.peers, transfers, nil)

		download.wait("answers to the requests for stored data", func() bool { return atomic.LoadInt32(&answers) == 3 })
		time.Sleep(50 * time.Millisecond)
		for _, release := range releases {
			release()
		}

		var err error
		select {
		case err = <-result:
		case <-time.After(time.Minute):
			t.Fatalf("%d transfers: the download did not return within a minute", transfers)
		}
		most := highest()

		if err != nil {
			t.Fatalf("%d transfers: %v", transfers, err)
		}
		download.expectWhole("file downloaded")

		if most > int32(transfers) {
			t.Fatalf("%d transfers: %d transfers ran at the same time", transfers, most)
		}

		// The hash tree, then the last fragment. With one transfer at a time, the other fragments are then requested in one transfer.
		expected := []testDownloadRequest{{tree: true, offset: 0, limit: 40 * hashtree.NodeSize}, {offset: 40 * testFragment, limit: 123}, {offset: 0, limit: 40 * testFragment}}
		if requests := download.sentAll(); len(requests) < 3 || !slices.Equal(requests[:2], expected[:2]) || transfers == 1 && !slices.Equal(requests, expected) {
			t.Fatalf("%d transfers: requests %v, expected first %v", transfers, requests, expected)
		}

		// With three transfers, each peer is requested. The second transfer for fragments starts at the middle of the fragments that follow the first one, the third one at the middle of those that follow the second one.
		if transfers == 3 {
			for n, peer := range download.peers {
				if len(download.sent(peer)) == 0 {
					t.Fatalf("three transfers: no request to the peer %d", n)
				}
			}

			expected := []testDownloadRequest{{offset: 0, limit: 40 * testFragment}, {offset: 20 * testFragment, limit: 20 * testFragment}, {offset: 30 * testFragment, limit: 10 * testFragment}}
			requests := download.sentAll()
			if len(requests) >= 5 {
				slices.SortFunc(requests[2:5], func(a, b testDownloadRequest) int { return cmp.Compare(a.offset, b.offset) })
			}
			if len(requests) < 5 || !slices.Equal(requests[2:5], expected) {
				t.Fatalf("three transfers: requests %v, expected %v after the first two", requests, expected)
			}
		}

		// A further call returns without a request.
		count := len(download.sentAll())
		if err = download.run(download.size, download.peers, transfers, nil); err != nil || len(download.sentAll()) != count {
			t.Fatalf("download of a file that is stored: %d requests: %v", len(download.sentAll())-count, err)
		}
	}
}

// TestFileDownloadParts downloads a file from peers that store different fragments of it. A fragment that no peer stores is missing: the download ends with ErrFileDownloadIncomplete and the other fragments are stored.
// A further call requests the fragment that is missing, and nothing else.
func TestFileDownloadParts(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The last fragment is stored by one peer, which answers the request for stored data after the others. The fragment 12 is stored by none.
	backendLast, _ := download.storing(false, append(testNumbers(0, 9), 20)...)
	_, release := testHold(t, backendLast, testIsSwarm)
	download.storing(false, 8, 9, 10, 11, 13, 14, 15)
	download.storing(false, testNumbers(14, 19)...)

	result := download.start(download.size, download.peers, 3, nil)

	// The hash tree is requested from a peer that waits. The last fragment is requested from a peer that stores it: until one answers, no further request is sent.
	download.wait("request for the hash tree", func() bool { return len(download.sentAll()) > 0 })
	time.Sleep(100 * time.Millisecond)
	if requests := download.sentAll(); len(requests) != 1 || !requests[0].tree {
		t.Fatalf("requests before a peer stores the last fragment: %v", requests)
	}
	release()

	select {
	case err := <-result:
		if err != ErrFileDownloadIncomplete {
			t.Fatalf("download with a fragment that no peer stores: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectStored("fragment that no peer stores", download.size, append(testNumbers(0, 11), testNumbers(13, 20)...)...)

	// A further call with the same peers requests nothing.
	count := len(download.sentAll())
	if err := download.run(download.size, download.peers, 3, nil); err != ErrFileDownloadIncomplete || len(download.sentAll()) != count {
		t.Fatalf("second download with a fragment that no peer stores: %d requests: %v", len(download.sentAll())-count, err)
	}

	_, whole := download.storing(true)
	if err := download.run(download.size, []*PeerInfo{whole}, 3, nil); err != nil {
		t.Fatalf("download of the fragment that was missing: %v", err)
	}
	download.expectWhole("file downloaded from peers that store fragments")

	if requests := download.sent(whole); !slices.Equal(requests, []testDownloadRequest{{offset: 12 * testFragment, limit: testFragment}}) {
		t.Fatalf("requests for the fragment that was missing: %v", requests)
	}
}

// TestFileDownloadInvalidFragment downloads from a peer that sends a fragment that is not valid: the fragments before it are stored, the transfer ends, and the peer is not requested again.
// The fragment is then downloaded from another peer.
func TestFileDownloadInvalidFragment(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The fragment 3 of the first peer has a bit flipped. The second peer answers the request for stored data once the transfer of the first one ended.
	backendBad, bad := download.storing(true)
	testFlipByte(t, download.storedPath(backendBad), 3*testFragment+100)

	backendGood, good := download.storing(true)
	_, release := testHold(t, backendGood, testIsSwarm)

	result := download.start(download.size, download.peers, 2, nil)

	download.wait("fragments before the one that is not valid", func() bool {
		_, ranges, _ := download.whA.StoredRanges(download.hash)
		return slices.Equal(ranges, download.fragmentRanges(0, 1, 2, 20)) && atomic.LoadInt32(&bad.transfers) == 0
	})
	time.Sleep(50 * time.Millisecond)

	expected := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}, {offset: 0, limit: 20 * testFragment}}
	if requests := download.sent(bad); !slices.Equal(requests, expected) {
		t.Fatalf("requests to the peer with the fragment that is not valid: %v, expected %v", requests, expected)
	}

	release()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download with a peer that sends a fragment that is not valid: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded with a peer that sends a fragment that is not valid")

	if requests := download.sent(bad); !slices.Equal(requests, expected) {
		t.Fatalf("the peer with the fragment that is not valid was requested again: %v", requests)
	}
	if requests := download.sent(good); !slices.Equal(requests, []testDownloadRequest{{offset: 3 * testFragment, limit: 17 * testFragment}}) {
		t.Fatalf("requests to the second peer: %v", requests)
	}
}

// TestFileDownloadInvalidProof downloads from peers that send a hash tree or a last fragment that is not valid: the download ends with ErrFileDownloadRecord, and no fragment is stored.
// The valid nodes of the hash tree are stored, and a further call continues after them with another peer.
func TestFileDownloadInvalidProof(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The node 5 of the hash tree of the first peer has a bit flipped.
	backendTree, badTree := download.storing(true)
	testFlipByte(t, download.storedPath(backendTree)+".tree", 5*hashtree.NodeSize+7)

	if err := download.run(download.size, []*PeerInfo{badTree}, 3, nil); err != ErrFileDownloadRecord {
		t.Fatalf("download from a peer with a hash tree that is not valid: %v", err)
	}
	testExpectHashTree(t, "hash tree that is not valid", download.whA, download.hash, download.size, download.tree[:5*hashtree.NodeSize], false)
	download.expectStored("hash tree that is not valid", download.size)

	if requests := download.sent(badTree); !slices.Equal(requests, []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}}) {
		t.Fatalf("requests to the peer with the hash tree that is not valid: %v", requests)
	}

	// The last fragment of the second peer has a bit flipped. It sends the rest of the hash tree.
	backendLast, badLast := download.storing(true)
	testFlipByte(t, download.storedPath(backendLast), 20*testFragment+4000)

	if err := download.run(download.size, []*PeerInfo{badLast}, 3, nil); err != ErrFileDownloadRecord {
		t.Fatalf("download from a peer with a last fragment that is not valid: %v", err)
	}
	testExpectHashTree(t, "last fragment that is not valid", download.whA, download.hash, download.size, download.tree, true)
	download.expectStored("last fragment that is not valid", download.size)

	expected := []testDownloadRequest{{tree: true, offset: 5 * hashtree.NodeSize, limit: 15 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}}
	if requests := download.sent(badLast); !slices.Equal(requests, expected) {
		t.Fatalf("requests to the peer with the last fragment that is not valid: %v, expected %v", requests, expected)
	}

	// A third peer sends the last fragment and the others.
	_, good := download.storing(true)
	if err := download.run(download.size, []*PeerInfo{good}, 3, nil); err != nil {
		t.Fatalf("download from a peer with the file: %v", err)
	}
	download.expectWhole("file downloaded after peers with data that is not valid")

	expected = []testDownloadRequest{{offset: 20 * testFragment, limit: 5000}, {offset: 0, limit: 20 * testFragment}}
	if requests := download.sent(good); !slices.Equal(requests, expected) {
		t.Fatalf("requests to the peer with the file: %v, expected %v", requests, expected)
	}
}

// TestFileDownloadSilent downloads from a peer that reports the file and does not answer a Transfer request, and from a peer that does not answer the request for stored data.
// The first one is requested once. The download does not wait for the second one while another peer sends the file.
func TestFileDownloadSilent(t *testing.T) {
	previous, previousSwarm := transferTimeoutFirst, swarmRequestTimeout
	transferTimeoutFirst, swarmRequestTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { transferTimeoutFirst, swarmRequestTimeout = previous, previousSwarm })

	download := testDownloadNew(t, 20*testFragment+5000)
	download.backendA.nodesDHT.TimeoutIR = 300 * time.Millisecond

	backendSilent, silent := download.storing(true)
	testHold(t, backendSilent, func(packet *protocol.PacketRaw) bool { return testIsTransfer(packet) != nil })

	if err := download.run(download.size, []*PeerInfo{silent}, 3, nil); err != ErrFileDownloadRecord {
		t.Fatalf("download from a peer that does not answer a Transfer request: %v", err)
	}
	if requests := download.sent(silent); len(requests) != 1 || !requests[0].tree {
		t.Fatalf("requests to the peer that does not answer a Transfer request: %v", requests)
	}

	backendMute, mute := download.storing(true)
	testHold(t, backendMute, testIsSwarm)

	if err := download.run(download.size, []*PeerInfo{mute}, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("download from a peer that does not answer the request for stored data: %v", err)
	}
	if requests := download.sent(mute); len(requests) != 0 {
		t.Fatalf("requests to the peer that does not answer the request for stored data: %v", requests)
	}

	// With a peer that sends the file, the download returns before the wait for the answer of the other peer ends.
	swarmRequestTimeout = 20 * time.Second
	download.storing(true)

	started := time.Now()
	if err := download.run(download.size, download.peers, 3, nil); err != nil {
		t.Fatalf("download with peers that do not answer: %v", err)
	} else if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("download with peers that do not answer: returned after %s", elapsed)
	}
	download.expectWhole("file downloaded with peers that do not answer")

	if requests := download.sent(silent); len(requests) > 2 {
		t.Fatalf("the peer that does not answer a Transfer request was requested again: %v", requests)
	}
}

// TestFileDownloadStop stops a download while a transfer of it waits for file data: the transfer ends, the download returns ErrFileDownloadStopped, and what is stored of the file stays.
// While the download runs, a second download of the file returns ErrFileDownloadRunning. A further call continues, with another peer: it requests neither the hash tree nor the last fragment, which are stored.
func TestFileDownloadStop(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The peer stores the first ten fragments and the last one. It handles the request for the first fragments once the packets of A to it are sent to a socket that no peer reads:
	// without an acknowledgment packet it sends the first packets of the file data only, and the transfer of A waits for the rest of the first fragment.
	backend, peer := download.storing(false, append(testNumbers(0, 9), 20)...)
	held, release := testHold(t, backend, testIsFirstFragments)

	stop := make(chan struct{})
	result := download.start(download.size, download.peers, 3, stop)

	select {
	case <-held:
	case <-time.After(20 * time.Second):
		t.Fatalf("the request for the fragments was not sent")
	}

	_, unread := testSocket(t)
	peer.connectionLatest.Address = unread
	release()

	if err := download.run(download.size, download.peers, 3, nil); err != ErrFileDownloadRunning {
		t.Fatalf("second download of the file while one runs: %v", err)
	}

	select {
	case err := <-result:
		t.Fatalf("the download returned while its transfer waits for file data: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if count := atomic.LoadInt32(&peer.transfers); count != 1 {
		t.Fatalf("%d transfers run while the download waits for file data", count)
	}

	close(stop)

	select {
	case err := <-result:
		if err != ErrFileDownloadStopped {
			t.Fatalf("download that is stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the download did not return within 5 seconds after it was stopped")
	}

	if count := atomic.LoadInt32(&peer.transfers); count != 0 {
		t.Fatalf("%d transfers run after the download returned", count)
	}
	download.expectStored("download that is stopped", download.size, 20)
	testExpectHashTree(t, "download that is stopped", download.whA, download.hash, download.size, download.tree, true)

	_, second := download.storing(true)
	if err := download.run(download.size, []*PeerInfo{second}, 3, nil); err != nil {
		t.Fatalf("download that continues: %v", err)
	}
	download.expectWhole("file downloaded in two calls")

	if requests := download.sent(second); !slices.Equal(requests, []testDownloadRequest{{offset: 0, limit: 20 * testFragment}}) {
		t.Fatalf("requests of the download that continues: %v", requests)
	}
}

// TestFileDownloadWarehouse downloads a file while what the warehouse stores of it is deleted: the warehouse refuses the fragment that follows, and the download ends with its error.
func TestFileDownloadWarehouse(t *testing.T) {
	download := testDownloadNew(t, 5*testFragment+5000)

	backend, _ := download.storing(true)
	held, release := testHold(t, backend, testIsFirstFragments)

	result := download.start(download.size, download.peers, 3, nil)

	select {
	case <-held:
	case <-time.After(20 * time.Second):
		t.Fatalf("the request for the fragments was not sent")
	}

	if status, err := download.whA.DeleteFragments(download.hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the fragments: status %d: %v", status, err)
	}
	release()

	select {
	case err := <-result:
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("download of a file whose hash tree is deleted: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the download did not return")
	}

	if _, _, found := download.whA.StoredRanges(download.hash); found {
		t.Fatalf("fragment stored without the hash tree")
	}

	// The warehouse cannot store a node of the hash tree: the folder of the fragments is a file.
	download = testDownloadNew(t, 5*testFragment+5000)
	_, peer := download.storing(true)

	if err := os.WriteFile(filepath.Join(download.whA.Directory, "_Fragments"), nil, 0666); err != nil {
		t.Fatal(err)
	}

	err := download.run(download.size, download.peers, 3, nil)
	if err == nil || slices.Contains([]error{ErrFileDownloadNoPeer, ErrFileDownloadRecord, ErrFileDownloadSize, ErrFileDownloadIncomplete, ErrFileDownloadStopped, ErrFileDownloadRunning}, err) {
		t.Fatalf("download with a warehouse that cannot store the hash tree: %v", err)
	}
	if requests := download.sent(peer); !slices.Equal(requests, []testDownloadRequest{{tree: true, offset: 0, limit: 5 * hashtree.NodeSize}}) {
		t.Fatalf("download with a warehouse that cannot store the hash tree: requests %v", requests)
	}
}

// TestFileDownloadReported downloads from a peer as another peer reports it, without a connection: it is looked up first, and it takes part if the lookup finds it.
func TestFileDownloadReported(t *testing.T) {
	previous := swarmRequestTimeout
	swarmRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { swarmRequestTimeout = previous })

	download := testDownloadNew(t, 3*testFragment+5000)
	download.backendA.nodesDHT.TimeoutSearch, download.backendA.nodesDHT.TimeoutIR = 2*time.Second, 300*time.Millisecond
	_, peer := download.storing(true)

	// A peer that the lookup for it does not find.
	unknown, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := download.run(download.size, []*PeerInfo{{Backend: download.backendA, PublicKey: unknown, isVirtual: true}}, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("download from a peer that is reported and not found: %v", err)
	}

	// The peer that stores the file, as reported. It is in the peer list.
	if err := download.run(download.size, []*PeerInfo{{Backend: download.backendA, PublicKey: peer.PublicKey, isVirtual: true}}, 3, nil); err != nil {
		t.Fatalf("download from a peer that is reported: %v", err)
	}
	download.expectWhole("file downloaded from a peer that is reported")

	if requests := download.sent(peer); len(requests) != 3 {
		t.Fatalf("requests to the peer that is reported: %v", requests)
	}
}

// TestFileDownloadRecord downloads a file with a file record that states another file size, from a peer that stores the file. The download ends with ErrFileDownloadRecord and stores no fragment.
// What it stored of the hash tree is deleted by the next call, which states another file size. The call with the file size of the file downloads it.
func TestFileDownloadRecord(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)
	download.storing(true)

	for _, fileSize := range []uint64{download.size - 1, download.size + 1, download.size - 5000, download.size - 5001, download.size + testFragment, 16 * testFragment, 2*testFragment + 1, 5000, 1} {
		if err := download.run(fileSize, download.peers, 3, nil); err != ErrFileDownloadRecord {
			t.Fatalf("download with the file size %d of a file of %d bytes: %v", fileSize, download.size, err)
		}

		// No fragment is stored. Nodes of the hash tree may be, with the file size of the call.
		if fileSizeStored, ranges, found := download.whA.StoredRanges(download.hash); len(ranges) != 0 || found && fileSizeStored != fileSize {
			t.Fatalf("download with the file size %d: byte ranges %v stored with the file size %d", fileSize, ranges, fileSizeStored)
		}
		if _, _, status, _ := download.whA.FileExists(download.hash); status != warehouse.StatusFileNotFound {
			t.Fatalf("download with the file size %d: file stored with the status %d", fileSize, status)
		}
	}

	if err := download.run(download.size, download.peers, 3, nil); err != nil {
		t.Fatalf("download with the file size of the file: %v", err)
	}
	download.expectWhole("file downloaded after calls with other file sizes")
}

// TestFileDownloadSize downloads a file of which the warehouse stores data with another file size. If it stores the file whole or its last fragment, that size is proven:
// the download ends with ErrFileDownloadSize and nothing is deleted. Otherwise what is stored is deleted.
func TestFileDownloadSize(t *testing.T) {
	// The file is stored whole.
	download := testDownloadNew(t, 3*testFragment+5000)
	if _, status, err := download.whA.CreateFile(bytes.NewReader(download.file)); status != warehouse.StatusOK {
		t.Fatalf("storing the file: status %d: %v", status, err)
	}

	for _, fileSize := range []uint64{download.size - 1, download.size + 1, 0} {
		if err := download.run(fileSize, nil, 3, nil); err != ErrFileDownloadSize {
			t.Fatalf("file stored whole, download with the file size %d: %v", fileSize, err)
		}
		download.expectWhole("file stored whole")
	}
	if err := download.run(download.size, nil, 3, nil); err != nil {
		t.Fatalf("file stored whole, download with its file size: %v", err)
	}

	// The last fragment is stored.
	download = testDownloadNew(t, 3*testFragment+5000)
	testFragments(t, download.whA, download.file, 0, 3)

	for _, fileSize := range []uint64{download.size - 1, download.size + 1, 0} {
		if err := download.run(fileSize, nil, 3, nil); err != ErrFileDownloadSize {
			t.Fatalf("last fragment stored, download with the file size %d: %v", fileSize, err)
		}
		download.expectStored("last fragment stored", download.size, 0, 3)
	}

	// Fragments are stored, without the last one: they are deleted.
	download = testDownloadNew(t, 3*testFragment+5000)
	testFragments(t, download.whA, download.file, 0, 1)

	if err := download.run(download.size-1, nil, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("fragments stored without the last one, download with another file size: %v", err)
	}
	if _, _, found := download.whA.StoredRanges(download.hash); found {
		t.Fatalf("fragments stored after a download with another file size")
	}
	if _, treeSize, _ := download.whA.HashTreeStored(download.hash); treeSize != 0 {
		t.Fatalf("hash tree of %d bytes stored after a download with another file size", treeSize)
	}

	// The fragments stored end at the file size of the call: they are those of another file size, and are deleted as well.
	download = testDownloadNew(t, 3*testFragment+5000)
	testFragments(t, download.whA, download.file, 0, 1)

	if err := download.run(2*testFragment, nil, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("fragments stored that end at the file size of the call: %v", err)
	}
	if _, _, found := download.whA.StoredRanges(download.hash); found {
		t.Fatalf("fragments stored after a download with the file size at which they end")
	}

	// Fragments are stored with the file size of the call, without the last one: they stay.
	download = testDownloadNew(t, 3*testFragment+5000)
	testFragments(t, download.whA, download.file, 0, 1)

	if err := download.run(download.size, nil, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("fragments stored without the last one, download without a peer: %v", err)
	}
	download.expectStored("download without a peer", download.size, 0, 1)

	// The last fragment is stored with the file size of the call: the download ends as one whose file size is proven.
	testFragments(t, download.whA, download.file, 3)
	if err := download.run(download.size, nil, 3, nil); err != ErrFileDownloadIncomplete {
		t.Fatalf("last fragment stored, download without a peer: %v", err)
	}
	download.expectStored("download without a peer", download.size, 0, 1, 3)
}

// TestFileDownloadOne downloads files of one fragment, which have no hash tree: the file is its last fragment. A file without data is stored without a peer.
func TestFileDownloadOne(t *testing.T) {
	for _, size := range []int{1, 1000, testFragment} {
		download := testDownloadNew(t, size)
		_, peer := download.storing(true)

		if err := download.run(download.size, download.peers, 3, nil); err != nil {
			t.Fatalf("file of %d bytes: %v", size, err)
		}
		download.expectWhole("file of one fragment")

		if requests := download.sent(peer); !slices.Equal(requests, []testDownloadRequest{{offset: 0, limit: uint64(size)}}) {
			t.Fatalf("file of %d bytes: requests %v", size, requests)
		}
	}

	download := testDownloadNew(t, 0)
	if err := download.run(0, nil, 3, nil); err != nil {
		t.Fatalf("file without data: %v", err)
	}
	if _, fileSize, status, err := download.whA.FileExists(download.hash); status != warehouse.StatusOK || fileSize != 0 {
		t.Fatalf("file without data: status %d, size %d: %v", status, fileSize, err)
	}

	// A file record that states no data for the hash of a file with data.
	download = testDownloadNew(t, 1000)
	if err := download.run(0, nil, 3, nil); err != ErrFileDownloadRecord {
		t.Fatalf("file size 0 for a file with data: %v", err)
	}
	if _, _, status, _ := download.whA.FileExists(download.hash); status != warehouse.StatusFileNotFound {
		t.Fatalf("file size 0 for a file with data: file stored with the status %d", status)
	}
}

// TestFileDownloadLookup downloads a file without a peer given: the peer that stores it is the owner of the blockchain of the file record, and the lookup for the blockchain reports it.
func TestFileDownloadLookup(t *testing.T) {
	download := testDownloadNew(t, 5*testFragment+5000)

	backend, network := testBackendLive(t, 1)

	var err error
	if backend.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	peer := testConnect(download.backendA, download.networkA, backend, network)
	testConnect(backend, network, download.backendA, download.networkA)

	// The lookup for a blockchain that no peer stores reports no peer.
	if err = download.run(download.size, nil, 3, nil); err != ErrFileDownloadNoPeer {
		t.Fatalf("download with the blockchain of no peer: %v", err)
	}

	// The lookup reports the peer, which stores a block of its blockchain and no data of the file: it takes no part.
	download.key = backend.peerPublicKey
	if err = download.run(download.size, nil, 3, nil); err != ErrFileDownloadNoPeer || len(download.sent(peer)) != 0 {
		t.Fatalf("download from a peer that stores no data of the file: requests %v: %v", download.sent(peer), err)
	}

	if _, status, err := backend.UserWarehouse.CreateFile(bytes.NewReader(download.file)); status != warehouse.StatusOK {
		t.Fatalf("storing the file: status %d: %v", status, err)
	}

	if err = download.run(download.size, nil, 3, nil); err != nil {
		t.Fatalf("download from the peer that the lookup reports: %v", err)
	}
	download.expectWhole("file downloaded from the peer that the lookup reports")
}

// TestFileDownloadComplete downloads a file while the data of its fragments is open for reading. Where a file that is open is not moved, the download tries again until the file is stored whole.
func TestFileDownloadComplete(t *testing.T) {
	previous := fileCompleteRetry
	fileCompleteRetry = 20 * time.Millisecond
	t.Cleanup(func() { fileCompleteRetry = previous })

	download := testDownloadNew(t, 5*testFragment+5000)

	// The peer answers the request for the fragments from the first one on once the data of the fragments is open.
	backend, _ := download.storing(true)
	held, release := testHold(t, backend, testIsFirstFragments)

	result := download.start(download.size, download.peers, 3, nil)

	select {
	case <-held:
	case <-time.After(20 * time.Second):
		t.Fatalf("the request for the fragments was not sent")
	}

	file, err := os.Open(filepath.Join(download.whA.Directory, "_Fragments", hex.EncodeToString(download.hash)))
	if err != nil {
		t.Fatal(err)
	}
	release()

	if runtime.GOOS == "windows" {
		download.wait("fragments that cover the file", func() bool {
			_, ranges, _ := download.whA.StoredRanges(download.hash)
			return slices.Equal(ranges, []warehouse.Range{{Offset: 0, Size: download.size}})
		})

		select {
		case err := <-result:
			t.Fatalf("the download returned while the data of the fragments is open: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
	}

	file.Close()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download while the data of the fragments is open: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded while the data of the fragments is open")
}

// TestFileDownloadArguments checks the arguments that a download refuses.
func TestFileDownloadArguments(t *testing.T) {
	download := testDownloadNew(t, 1000)
	backend := download.backendA

	if err := backend.FileDownload(testDownloadRecord(download.key, download.hash[:31], download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil); err == nil {
		t.Fatalf("hash of 31 bytes accepted")
	}
	if err := backend.FileDownload(testDownloadRecord(download.key[:31], download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil); err == nil {
		t.Fatalf("Peer ID of 31 bytes accepted")
	}
	if err := backend.FileDownload(testDownloadRecord(download.key, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 0, nil); err == nil {
		t.Fatalf("count of 0 transfers accepted")
	}

	backend.UserWarehouse = nil
	if err := backend.FileDownload(testDownloadRecord(download.key, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil); err == nil {
		t.Fatalf("download without a warehouse accepted")
	}
}

// TestNextFragments checks the fragments that a transfer requests next: those of the longest row of fragments that are missing and that the peer stores, of the last one of that length,
// and the second half of the row if a transfer reads the fragment before it.
func TestNextFragments(t *testing.T) {
	const m, r, s = fragmentMissing, fragmentReading, fragmentStored
	const size = 9*testFragment + 100 // 10 fragments

	whole := []protocol.ByteRange{{Offset: 0, Size: size}}

	tests := []struct {
		name         string
		fragments    []uint8
		stored       []protocol.ByteRange
		first, count uint64
	}{
		{"all missing", []uint8{m, m, m, m, m, m, m, m, m, m}, whole, 0, 10},
		{"all stored", []uint8{s, s, s, s, s, s, s, s, s, s}, whole, 0, 0},
		{"all stored or read", []uint8{s, r, s, s, r, s, s, s, s, s}, whole, 0, 0},
		{"last stored", []uint8{m, m, m, m, m, m, m, m, m, s}, whole, 0, 9},
		{"first read by a transfer", []uint8{r, m, m, m, m, m, m, m, m, s}, whole, 5, 4},
		{"two rows of the same length", []uint8{r, m, m, m, m, r, m, m, m, m}, whole, 8, 2},
		{"longest row first", []uint8{m, m, m, m, s, m, m, m, s, m}, whole, 0, 4},
		{"longest row last", []uint8{m, m, s, m, m, m, s, m, m, m}, whole, 7, 3},
		{"longest row in the middle, after a fragment that is read", []uint8{m, r, m, m, m, m, m, s, m, m}, whole, 4, 3},
		{"row of one fragment after a fragment that is read", []uint8{s, r, m, s, s, s, s, s, s, s}, whole, 2, 1},
		{"row of two fragments after a fragment that is read", []uint8{s, r, m, m, s, s, s, s, s, s}, whole, 3, 1},
		{"row of three fragments after a fragment that is read", []uint8{s, r, m, m, m, s, s, s, s, s}, whole, 3, 2},
		{"row at the start, before a fragment that is read", []uint8{m, m, m, r, s, s, s, s, s, s}, whole, 0, 3},
		{"last fragment missing", []uint8{s, s, s, s, s, s, s, s, s, m}, whole, 9, 1},

		{"peer stores nothing", []uint8{m, m, m, m, m, m, m, m, m, m}, nil, 0, 0},
		{"peer stores the fragments 2 to 4", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 2, 3},
		{"peer stores the fragments 2 to 4, after a fragment that is read", []uint8{m, r, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 3, 2},
		{"peer stores fragments that are stored", []uint8{m, m, s, s, s, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 0, 0},
		{"peer stores two byte ranges", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 5 * testFragment, Size: 3 * testFragment}}, 5, 3},
		{"peer stores two byte ranges, the second with one fragment missing", []uint8{m, m, m, m, m, s, s, m, m, m}, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 5 * testFragment, Size: 3 * testFragment}}, 0, 2},
		{"peer stores the last fragment", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 100}}, 8, 2},
		{"peer stores a byte range that starts and ends within a fragment", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: 3*testFragment - 2}}, 3, 1},
		{"peer stores a byte range within one fragment", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: testFragment - 2}}, 0, 0},
		{"peer stores a byte range that ends a byte before the file", []uint8{m, m, m, m, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 99}}, 8, 1},
	}

	for _, test := range tests {
		if first, count := nextFragments(test.fragments, test.stored, size); count != test.count || count > 0 && first != test.first {
			t.Errorf("%s: %d fragments from %d on, expected %d from %d on", test.name, count, first, test.count, test.first)
		}
	}
}

// testCloseReader is a reader whose Read waits until it is closed.
type testCloseReader struct {
	closed chan struct{}
	count  int32
}

func (reader *testCloseReader) Read(data []byte) (n int, err error) {
	<-reader.closed
	return 0, io.ErrClosedPipe
}

func (reader *testCloseReader) Close() (err error) {
	atomic.AddInt32(&reader.count, 1)
	close(reader.closed)
	return nil
}

// TestCloseOnCancel checks the reader of a transfer of a download: it is closed when the download returns, which ends a Read that waits, and once if the caller closes it as well.
func TestCloseOnCancel(t *testing.T) {
	cancel := make(chan struct{})
	inner := &testCloseReader{closed: make(chan struct{})}
	reader := closeOnCancel(inner, cancel)

	done := make(chan error, 1)
	go func() {
		_, err := reader.Read(make([]byte, 1))
		done <- err
	}()

	select {
	case <-done:
		t.Fatalf("Read returned before the reader was closed")
	case <-time.After(50 * time.Millisecond):
	}

	close(cancel)

	select {
	case err := <-done:
		if err != io.ErrClosedPipe {
			t.Fatalf("Read after the cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("Read did not return after the cancel")
	}

	reader.Close()
	reader.Close()
	if count := atomic.LoadInt32(&inner.count); count != 1 {
		t.Fatalf("reader closed %d times", count)
	}

	// A reader that the caller closes is closed once, and a cancel after it closes nothing.
	cancel = make(chan struct{})
	inner = &testCloseReader{closed: make(chan struct{})}
	reader = closeOnCancel(inner, cancel)

	reader.Close()
	close(cancel)
	time.Sleep(20 * time.Millisecond)

	if count := atomic.LoadInt32(&inner.count); count != 1 {
		t.Fatalf("reader closed %d times", count)
	}
}

// TestFileDownloadPeers downloads with a peer that is given twice, and with the own peer given: a peer takes part once, and the own peer is not asked.
func TestFileDownloadPeers(t *testing.T) {
	download := testDownloadNew(t, 3*testFragment+5000)

	// The peer handles the first Transfer request once it has answered each request for stored data that is sent to it.
	var answers, findSelf int32
	download.backendA.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if _, isSwarm := message.(*protocol.MessageSwarm); isSwarm {
			atomic.AddInt32(&answers, 1)
		}
	}
	download.backendA.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		if requests != nil && requests.FindSelf > 0 {
			atomic.AddInt32(&findSelf, 1)
		}
	}

	backend, peer := download.storing(true)
	_, release := testHold(t, backend, func(packet *protocol.PacketRaw) bool { return testIsTransfer(packet) != nil })

	own := &PeerInfo{Backend: download.backendA, PublicKey: download.backendA.peerPublicKey, isVirtual: true}
	result := download.start(download.size, []*PeerInfo{own, peer, peer}, 3, nil)

	download.wait("answer to the request for stored data", func() bool { return atomic.LoadInt32(&answers) > 0 })
	time.Sleep(100 * time.Millisecond)
	release()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download with a peer given twice: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded with a peer given twice")

	// One transfer runs with the peer at a time: the hash tree, the last fragment, and the other fragments in one transfer.
	expected := []testDownloadRequest{{tree: true, offset: 0, limit: 3 * hashtree.NodeSize}, {offset: 3 * testFragment, limit: 5000}, {offset: 0, limit: 3 * testFragment}}
	if requests := download.sent(peer); !slices.Equal(requests, expected) || atomic.LoadInt32(&answers) != 1 {
		t.Fatalf("requests to a peer given twice: %v, %d answers to requests for stored data", requests, atomic.LoadInt32(&answers))
	}
	if count := atomic.LoadInt32(&findSelf); count != 0 {
		t.Fatalf("the own peer was looked up: %d requests", count)
	}
}

// TestFileDownloadInvalidTree downloads from a peer that sends a node of the hash tree that is not valid, and from a second peer: the nodes before it are stored, the first peer is not requested again,
// and the second peer sends the nodes that follow.
func TestFileDownloadInvalidTree(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The node 5 of the hash tree of the first peer has a bit flipped. The second peer answers the request for stored data once the transfer of the first one ended.
	backendBad, bad := download.storing(true)
	testFlipByte(t, download.storedPath(backendBad)+".tree", 5*hashtree.NodeSize+7)

	backendGood, good := download.storing(true)
	_, release := testHold(t, backendGood, testIsSwarm)

	result := download.start(download.size, download.peers, 3, nil)

	download.wait("nodes before the one that is not valid", func() bool {
		_, treeSize, _ := download.whA.HashTreeStored(download.hash)
		return treeSize == 5*hashtree.NodeSize && len(download.sent(bad)) == 1 && atomic.LoadInt32(&bad.transfers) == 0
	})
	time.Sleep(50 * time.Millisecond)
	release()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download with a peer that sends a node that is not valid: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded with a peer that sends a node that is not valid")

	if requests := download.sent(bad); !slices.Equal(requests, []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}}) {
		t.Fatalf("requests to the peer with the node that is not valid: %v", requests)
	}
	expected := []testDownloadRequest{{tree: true, offset: 5 * hashtree.NodeSize, limit: 15 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}, {offset: 0, limit: 20 * testFragment}}
	if requests := download.sent(good); !slices.Equal(requests, expected) {
		t.Fatalf("requests to the second peer: %v, expected %v", requests, expected)
	}
}

// TestFileDownloadNotAvailable downloads from a peer that no longer stores the fragments when they are requested: the peer is not requested again, and the fragments are requested from another peer.
func TestFileDownloadNotAvailable(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The first peer deletes its fragments before it handles the request for the first ones. The second peer answers the request for stored data once that transfer ended.
	backendFirst, first := download.storing(false, append(testNumbers(0, 9), 20)...)
	held, releaseFirst := testHold(t, backendFirst, testIsFirstFragments)

	backendSecond, second := download.storing(true)
	_, releaseSecond := testHold(t, backendSecond, testIsSwarm)

	result := download.start(download.size, download.peers, 3, nil)

	select {
	case <-held:
	case <-time.After(20 * time.Second):
		t.Fatalf("the request for the fragments was not sent")
	}

	if status, err := backendFirst.UserWarehouse.DeleteFragments(download.hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the fragments of the peer: status %d: %v", status, err)
	}
	releaseFirst()

	download.wait("end of the transfer that is not available", func() bool { return atomic.LoadInt32(&first.transfers) == 0 })
	time.Sleep(50 * time.Millisecond)
	releaseSecond()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download with a peer that no longer stores the fragments: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded with a peer that no longer stores the fragments")

	expected := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}, {offset: 0, limit: 10 * testFragment}}
	if requests := download.sent(first); !slices.Equal(requests, expected) {
		t.Fatalf("requests to the peer that no longer stores the fragments: %v, expected %v", requests, expected)
	}
	if requests := download.sent(second); !slices.Equal(requests, []testDownloadRequest{{offset: 0, limit: 20 * testFragment}}) {
		t.Fatalf("requests to the second peer: %v", requests)
	}
}

// TestFileDownloadHashTree downloads a hash tree whose transfer ends before it is complete. A download that is stopped ends the transfer of the hash tree, and the nodes received are stored.
// A peer whose transfer ended after nodes of it were stored is requested again: for the nodes that follow.
func TestFileDownloadHashTree(t *testing.T) {
	previous := hashTreeWriteSize
	hashTreeWriteSize = 16 * hashtree.NodeSize
	t.Cleanup(func() { hashTreeWriteSize = previous })

	// A file of 220 fragments: a peer sends less than its hash tree of 14,016 bytes before the first acknowledgment packet. The peer stores the hash tree and the last fragment.
	download := testDownloadNew(t, 219*testFragment+5000)
	backend, peer := download.storing(false, 219)

	// The peer handles a request for the hash tree, while hold is set, once the test lets it proceed.
	var hold int32 = 1
	arrived, proceed := make(chan struct{}, 10), make(chan struct{})
	t.Cleanup(func() {
		atomic.StoreInt32(&hold, 0)
		close(proceed)
	})
	backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
		if msg := testIsTransfer(packet); msg != nil && msg.Control == protocol.TransferControlRequestHashTree && atomic.LoadInt32(&hold) == 1 {
			arrived <- struct{}{}
			<-proceed
		}
	}

	// stall lets the peer handle the request for the hash tree after the packets of A to it are sent to a socket that no peer reads:
	// without an acknowledgment packet the peer sends the first packets of the hash tree only. It returns once nodes of that transfer are stored.
	address := peer.connectionLatest.Address
	_, unread := testSocket(t)

	stall := func(name string) (treeSize uint64) {
		t.Helper()

		select {
		case <-arrived:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the request for the hash tree was not sent", name)
		}

		_, before, _ := download.whA.HashTreeStored(download.hash)
		peer.connectionLatest.Address = unread
		proceed <- struct{}{}

		download.wait(name, func() bool {
			_, treeSize, _ = download.whA.HashTreeStored(download.hash)
			return treeSize > before
		})
		time.Sleep(100 * time.Millisecond)

		_, treeSize, complete := download.whA.HashTreeStored(download.hash)
		if complete || treeSize >= uint64(len(download.tree)) || atomic.LoadInt32(&peer.transfers) != 1 {
			t.Fatalf("%s: hash tree stored of %d bytes, complete %t, %d transfers", name, treeSize, complete, atomic.LoadInt32(&peer.transfers))
		}

		return treeSize
	}

	// The download is stopped while the transfer of the hash tree waits for nodes.
	stop := make(chan struct{})
	result := download.start(download.size, download.peers, 3, stop)
	first := stall("first transfer of the hash tree")

	close(stop)

	select {
	case err := <-result:
		if err != ErrFileDownloadStopped {
			t.Fatalf("download that is stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the download did not return within 5 seconds after it was stopped")
	}
	if count := atomic.LoadInt32(&peer.transfers); count != 0 {
		t.Fatalf("%d transfers run after the download returned", count)
	}
	testExpectHashTree(t, "download that is stopped", download.whA, download.hash, download.size, download.tree[:first], false)

	// A second download starts with the first node. Its transfer of the hash tree ends after nodes of it were stored: the peer is requested for the nodes that follow.
	// That request for the hash tree is sent to the address of the peer.
	if status, err := download.whA.DeleteFragments(download.hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the nodes stored: status %d: %v", status, err)
	}
	peer.connectionLatest.Address = address

	var restore int32
	var liteID atomic.Value
	download.onRequest = func(msg *protocol.MessageTransfer, connection *Connection) {
		if msg.Control != protocol.TransferControlRequestHashTree {
			return
		}
		liteID.Store(msg.LiteID)
		if atomic.LoadInt32(&restore) == 1 {
			connection.Address = address
		}
	}

	result = download.start(download.size, download.peers, 3, nil)
	second := stall("second transfer of the hash tree")

	atomic.StoreInt32(&hold, 0)
	atomic.StoreInt32(&restore, 1)

	transfer := peer.liteTransfer(liteID.Load().(protocol.LiteID))
	if transfer == nil {
		t.Fatalf("no transfer of the hash tree")
	}
	transfer.Terminate(TransferEndTerminate)

	// The peer stores the last fragment and no other: the download ends with the file size proven.
	select {
	case err := <-result:
		if err != ErrFileDownloadIncomplete {
			t.Fatalf("download with a transfer of the hash tree that ended: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the download did not return")
	}
	testExpectHashTree(t, "hash tree in two transfers", download.whA, download.hash, download.size, download.tree, true)
	download.expectStored("hash tree in two transfers", download.size, 219)

	treeSize := uint64(len(download.tree))
	expected := []testDownloadRequest{{tree: true, offset: 0, limit: treeSize}, {tree: true, offset: 0, limit: treeSize}, {tree: true, offset: second, limit: treeSize - second}, {offset: 219 * testFragment, limit: 5000}}
	if requests := download.sent(peer); !slices.Equal(requests, expected) || first == 0 || second == 0 {
		t.Fatalf("requests %v, expected %v", requests, expected)
	}
}

// TestHashTreeDownloadStatus checks the status that a download of a hash tree returns with its error.
func TestHashTreeDownloadStatus(t *testing.T) {
	network := testFilePeers(t, 5*testFragment+123, 0)
	size := uint64(len(network.file))

	whA, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	network.backendA.UserWarehouse = whA

	for n := 0; n < 2; n++ {
		if status, err := network.peerB.hashTreeDownload(network.hash, size, nil, nil); status != warehouse.StatusOK || err != nil {
			t.Fatalf("download %d of the hash tree: status %d: %v", n, status, err)
		}
	}
	if status, err := network.peerB.hashTreeDownload(network.hash, size-1, nil, nil); status != warehouse.StatusErrorFileSize || err != ErrHashTreeFileSize {
		t.Fatalf("download of the hash tree with another file size: status %d: %v", status, err)
	}
	if status, err := network.peerB.hashTreeDownload(network.hash[:31], size, nil, nil); status != warehouse.StatusOK || err == nil {
		t.Fatalf("download of the hash tree with a hash of 31 bytes: status %d: %v", status, err)
	}

	// A file of one fragment has no hash tree.
	if status, err := network.peerB.hashTreeDownload(protocol.HashData([]byte{1}), 1, nil, nil); status != warehouse.StatusOK || err != nil {
		t.Fatalf("download of the hash tree of a file of one fragment: status %d: %v", status, err)
	}
}

// TestByteRangesStore checks whether byte ranges include bytes.
func TestByteRangesStore(t *testing.T) {
	ranges := []protocol.ByteRange{{Offset: 100, Size: 50}, {Offset: 200, Size: 10}}

	tests := []struct {
		offset, size uint64
		expected     bool
	}{
		{100, 50, true}, {100, 1, true}, {149, 1, true}, {120, 30, true}, {200, 10, true}, {209, 1, true},
		{99, 1, false}, {99, 2, false}, {150, 1, false}, {100, 51, false}, {149, 2, false}, {120, 90, false}, {199, 1, false}, {210, 1, false}, {0, 1, false}, {300, 1, false},
	}

	for _, test := range tests {
		if stored := byteRangesStore(ranges, test.offset, test.size); stored != test.expected {
			t.Errorf("%d bytes at %d: %t, expected %t", test.size, test.offset, stored, test.expected)
		}
	}

	if byteRangesStore(nil, 0, 1) {
		t.Errorf("bytes stored without a byte range")
	}
}

// testJoins records the Joins of A that the backend receives.
func testJoins(backend *Backend, sender ed25519.PublicKey) (joins chan *protocol.MessageSwarm) {
	joins = make(chan *protocol.MessageSwarm, 10)

	backend.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if msg, isSwarm := message.(*protocol.MessageSwarm); isSwarm && msg.Control == protocol.SwarmControlJoin && peer.PublicKey.Equal(sender) {
			joins <- msg
		}
	}

	return joins
}

// participants returns the Peer IDs of the peers that A noted as participants of the swarm of the blockchain, in ascending order.
// stored is whether the warehouse of A stores the blockchain as one that the file was downloaded for.
func (download *testDownload) participants(blockchainPublicKey ed25519.PublicKey) (keys []string, stored bool) {
	download.backendA.swarms.Lock()
	defer download.backendA.swarms.Unlock()

	for key := range download.backendA.swarms.participants[publicKey2Array(blockchainPublicKey)] {
		keys = append(keys, string(key[:]))
	}
	slices.Sort(keys)

	return keys, slices.ContainsFunc(download.whA.FileBlockchains(download.hash), func(key []byte) bool {
		return bytes.Equal(key, blockchainPublicKey)
	})
}

// TestFileDownloadJoin checks that a download stores the blockchain of the file record for the file once a fragment is stored, and that its swarm is joined: the Join goes to the peers
// that answer the lookup for the blockchain, and to the peers that sent a fragment that is stored. The blockchain cache keeps the blocks of the blockchain for the file.
// A download that stores no fragment stores no blockchain and joins no swarm, and a download of a file of the own blockchain stores none.
func TestFileDownloadJoin(t *testing.T) {
	download := testDownloadNew(t, 3*testFragment+5000)
	keyA := download.backendA.peerPublicKey
	cache := testBlockchainCache(t, download.backendA)

	// The first peer stores the file. The second peer stores no data of the file and answers the lookup. The third peer is not in the routing table of A: the lookup of A does not ask it.
	backendFile, peerFile := download.storing(true)
	backendClosest, _ := download.storing(false)
	backendOther, peerOther := download.storing(false)
	download.backendA.nodesDHT.RemoveNode(peerOther.PublicKey)

	joinsFile, joinsClosest, joinsOther := testJoins(backendFile, keyA), testJoins(backendClosest, keyA), testJoins(backendOther, keyA)

	if _, stored := download.participants(download.key); stored {
		t.Fatalf("blockchain stored for the file before the download")
	}

	if err := download.run(download.size, []*PeerInfo{peerFile}, 3, nil); err != nil {
		t.Fatalf("download: %v", err)
	}
	download.expectWhole("file downloaded")

	if keys, stored := download.participants(download.key); !stored || !slices.Equal(keys, []string{string(peerFile.PublicKey)}) {
		t.Fatalf("blockchain stored %t with %d participants, expected the peer that sent the fragments", stored, len(keys))
	}
	if reasons := testCacheReasons(t, cache, download.key); len(reasons) != 1 || reasons[cacheReasonFile].Since.IsZero() || reasons[cacheReasonFile].Copy {
		t.Fatalf("reasons of the blockchain in the blockchain cache: %v, expected the reason File", reasons)
	}

	// The blockchain that is stored ends the wait for the next check of the swarms, which sends the Join.
	now := time.Now()
	if !download.backendA.swarmsWait(5 * time.Second) {
		t.Fatalf("the download did not end the wait for the next check of the swarms")
	}
	download.backendA.swarmsDue(now)

	for name, joins := range map[string]chan *protocol.MessageSwarm{"the peer that sent the fragments": joinsFile, "the peer that answers the lookup": joinsClosest} {
		select {
		case msg := <-joins:
			if !msg.BlockchainPublicKey.Equal(download.key) || msg.Record.Count != 0 || msg.Record.Flags != 0 || !protocol.BlockchainRecordValid(keyA, &msg.Record, now) {
				t.Fatalf("Join received by %s for blockchain %x, count %d, flags %#x", name, msg.BlockchainPublicKey, msg.Record.Count, msg.Record.Flags)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no Join received by %s", name)
		}
	}

	select {
	case <-joinsOther:
		t.Fatalf("Join received by a peer that sent no fragment and does not answer the lookup")
	case <-time.After(200 * time.Millisecond):
	}

	// A peer whose last fragment is not valid: no fragment is stored, and no swarm is joined.
	download = testDownloadNew(t, 3*testFragment+5000)
	cache = testBlockchainCache(t, download.backendA)
	backendBad, bad := download.storing(true)
	testFlipByte(t, download.storedPath(backendBad), 3*testFragment+100)

	if err := download.run(download.size, []*PeerInfo{bad}, 3, nil); err != ErrFileDownloadRecord {
		t.Fatalf("download from a peer with a last fragment that is not valid: %v", err)
	}
	if keys, stored := download.participants(download.key); stored || len(keys) != 0 || download.backendA.swarmsWait(100*time.Millisecond) || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("blockchain stored by a download that stored no fragment")
	}

	// A peer that stores the last fragment, and a peer that stores the first two: the download ends before the file is whole, and the swarm is joined with both as participants.
	// A peer whose fragments are not valid is no participant.
	download = testDownloadNew(t, 3*testFragment+5000)
	_, last := download.storing(false, 3)
	_, first := download.storing(false, 0, 1)
	backendBad, bad = download.storing(true)
	for number := int64(0); number < 4; number++ {
		testFlipByte(t, download.storedPath(backendBad), number*testFragment+100)
	}

	if err := download.run(download.size, download.peers, 3, nil); err != ErrFileDownloadIncomplete {
		t.Fatalf("download from peers that store three fragments: %v", err)
	}
	download.expectStored("download from peers that store three fragments", download.size, 0, 1, 3)

	expected := []string{string(last.PublicKey), string(first.PublicKey)}
	slices.Sort(expected)
	if keys, stored := download.participants(download.key); !stored || !slices.Equal(keys, expected) {
		t.Fatalf("blockchain stored %t with %d participants, expected the two peers that sent the fragments", stored, len(keys))
	}

	// A file of one fragment: the peer that sent it is a participant.
	download = testDownloadNew(t, 1000)
	_, one := download.storing(true)

	if err := download.run(download.size, download.peers, 3, nil); err != nil {
		t.Fatalf("download of a file of one fragment: %v", err)
	}
	if keys, stored := download.participants(download.key); !stored || !slices.Equal(keys, []string{string(one.PublicKey)}) {
		t.Fatalf("file of one fragment: blockchain stored %t with %d participants", stored, len(keys))
	}

	// A file of the own blockchain: no blockchain is stored for it.
	download = testDownloadNew(t, 3*testFragment+5000)
	cache = testBlockchainCache(t, download.backendA)
	_, peer := download.storing(true)
	download.key = download.backendA.peerPublicKey

	if err := download.run(download.size, []*PeerInfo{peer}, 3, nil); err != nil {
		t.Fatalf("download of a file of the own blockchain: %v", err)
	}
	if keys, stored := download.participants(download.key); stored || len(keys) != 0 || download.backendA.swarmsWait(100*time.Millisecond) || len(cache.Store.PublicKeys()) != 0 {
		t.Fatalf("own blockchain stored for the file")
	}
}

// TestFileDownloadDeleted deletes what the warehouse stores of the file while the download runs, and stores the hash tree again: the fragments that follow are stored, and the download returns
// ErrFileDownloadIncomplete once it has requested each fragment, as the fragments stored do not cover the file. A further call requests the fragments that are missing.
// The blockchain of the file is removed with the fragments, and is stored again with the first fragment that follows.
func TestFileDownloadDeleted(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	// The first peer stores the first ten fragments and the last one. The second peer stores the file, and answers the request for stored data once the fragments of the first peer are deleted.
	numbers := append(testNumbers(0, 9), 20)
	_, first := download.storing(false, numbers...)
	backendSecond, second := download.storing(true)
	_, release := testHold(t, backendSecond, testIsSwarm)

	result := download.start(download.size, download.peers, 3, nil)

	download.wait("fragments of the first peer", func() bool {
		_, ranges, _ := download.whA.StoredRanges(download.hash)
		return slices.Equal(ranges, download.fragmentRanges(numbers...)) && atomic.LoadInt32(&first.transfers) == 0
	})
	time.Sleep(50 * time.Millisecond)

	if _, stored := download.participants(download.key); !stored {
		t.Fatalf("no blockchain stored for the file with the fragments of the first peer")
	}
	if status, err := download.whA.DeleteFragments(download.hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the fragments: status %d: %v", status, err)
	}
	if _, stored := download.participants(download.key); stored {
		t.Fatalf("blockchain stored for the file after its fragments were deleted")
	}
	if _, status, err := download.whA.WriteHashTree(download.hash, download.size, 0, download.tree); status != warehouse.StatusOK {
		t.Fatalf("writing the hash tree: status %d: %v", status, err)
	}
	release()

	select {
	case err := <-result:
		if err != ErrFileDownloadIncomplete {
			t.Fatalf("download with fragments that were deleted: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectStored("download with fragments that were deleted", download.size, testNumbers(10, 19)...)
	if keys, stored := download.participants(download.key); !stored || len(keys) != 2 {
		t.Fatalf("download with fragments that were deleted: blockchain stored %t with %d participants, expected both peers", stored, len(keys))
	}

	if requests := download.sent(second); !slices.Equal(requests, []testDownloadRequest{{offset: 10 * testFragment, limit: 10 * testFragment}}) {
		t.Fatalf("requests to the second peer: %v", requests)
	}

	// The further call starts from the fragments stored: it requests the last fragment and fragments of the first ten, and the hash tree from no peer.
	before := len(download.sentAll())

	if err := download.run(download.size, download.peers, 3, nil); err != nil {
		t.Fatalf("further download: %v", err)
	}
	download.expectWhole("further download")

	requests := download.sentAll()[before:]
	if len(requests) < 2 || requests[0] != (testDownloadRequest{offset: 20 * testFragment, limit: 5000}) {
		t.Fatalf("requests of the further download: %v, expected the last fragment first", requests)
	}
	for _, request := range requests[1:] {
		if request.tree || request.offset+request.limit > 10*testFragment {
			t.Fatalf("requests of the further download: %v, expected fragments of the first ten", requests)
		}
	}
}

// TestFileDownloadBlockchains checks the blockchain that a download stores for the file, see warehouse.AddBlockchain: for a file that the warehouse stores whole or a fragment of when the download is called,
// also if no peer sends data, and each blockchain that the file is downloaded for. A blockchain that is new ends the wait for the next check of the swarms.
// A download returns the error if the blockchain is not written.
func TestFileDownloadBlockchains(t *testing.T) {
	download := testDownloadNew(t, 3*testFragment+5000)
	backendA := download.backendA
	key2, _, _ := ed25519.GenerateKey(rand.Reader)
	key3, _, _ := ed25519.GenerateKey(rand.Reader)

	// expect fails the test unless the download returned the error, the warehouse stores the blockchains for the file, and the wait for the next check of the swarms was ended or not.
	expect := func(name string, err, expected error, hash []byte, woken bool, keys ...ed25519.PublicKey) {
		t.Helper()

		if err != expected {
			t.Fatalf("%s: %v, expected %v", name, err, expected)
		}
		if blockchains := download.whA.FileBlockchains(hash); !slices.EqualFunc(blockchains, keys, func(a []byte, b ed25519.PublicKey) bool { return bytes.Equal(a, b) }) {
			t.Fatalf("%s: the file with the blockchains %x, expected %x", name, blockchains, keys)
		}

		// The file record of each blockchain is stored with its File ID, and with the version and the block that the download was called with.
		records, _, _ := download.whA.FileRecords(hash)
		if !slices.EqualFunc(records, keys, func(record warehouse.FileRecord, key ed25519.PublicKey) bool {
			return bytes.Equal(record.Blockchain, key) && record.FileID == testDownloadID(key, hash) && record.Version == testDownloadVersion && record.Block == testDownloadBlock
		}) {
			t.Fatalf("%s: the file with the file records %v", name, records)
		}
		if backendA.swarmsWait(50*time.Millisecond) != woken {
			t.Fatalf("%s: the wait for the next check of the swarms ended %t, expected %t", name, !woken, woken)
		}
	}

	// The warehouse stores the hash tree of the file alone: no blockchain is stored.
	testFragments(t, download.whA, download.file)
	expect("hash tree alone", download.run(download.size, nil, 3, nil), ErrFileDownloadNoPeer, download.hash, false)

	// The warehouse stores the first and the last fragment, and no peer sends a further one: the blockchain is stored. A further call adds none.
	testFragments(t, download.whA, download.file, 0, 3)
	expect("fragments stored", download.run(download.size, nil, 3, nil), ErrFileDownloadIncomplete, download.hash, true, download.key)
	expect("fragments stored, second call", download.run(download.size, nil, 3, nil), ErrFileDownloadIncomplete, download.hash, false, download.key)

	// A file record with another size: the size of the fragments is proven, and no blockchain is stored.
	expect("fragments stored, other size", backendA.FileDownload(testDownloadRecord(key3, download.hash, download.size+1), testDownloadVersion, testDownloadBlock, nil, 3, nil), ErrFileDownloadSize, download.hash, false, download.key)

	// The warehouse stores the file whole. It is downloaded for a second blockchain, for the same one again, with another size, and for the own blockchain.
	testFragments(t, download.whA, download.file, 1, 2)
	download.expectWhole("fragments written")

	expect("stored whole, second blockchain", backendA.FileDownload(testDownloadRecord(key2, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil), nil, download.hash, true, download.key, key2)
	expect("stored whole, same blockchain", backendA.FileDownload(testDownloadRecord(key2, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil), nil, download.hash, false, download.key, key2)
	expect("stored whole, other size", backendA.FileDownload(testDownloadRecord(key3, download.hash, download.size+1), testDownloadVersion, testDownloadBlock, nil, 3, nil), ErrFileDownloadSize, download.hash, false, download.key, key2)
	expect("stored whole, own blockchain", backendA.FileDownload(testDownloadRecord(backendA.peerPublicKey, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil), nil, download.hash, false, download.key, key2)

	// A file without data is stored without a peer, with its blockchain.
	empty := protocol.HashData(nil)
	expect("file without data", backendA.FileDownload(testDownloadRecord(key2, empty, 0), testDownloadVersion, testDownloadBlock, nil, 3, nil), nil, empty, true, key2)
	expect("file without data, second blockchain", backendA.FileDownload(testDownloadRecord(key3, empty, 0), testDownloadVersion, testDownloadBlock, nil, 3, nil), nil, empty, true, key2, key3)

	// The blockchain is not written: a directory has the name of the new file. The download returns the error, for a file that is stored and with the first fragment that is stored.
	blocked := func(wh *warehouse.Warehouse) {
		t.Helper()

		if err := os.Mkdir(filepath.Join(wh.Directory, "swarm.json.new"), 0777); err != nil {
			t.Fatal(err)
		}
	}

	blocked(download.whA)
	if err := backendA.FileDownload(testDownloadRecord(key3, download.hash, download.size), testDownloadVersion, testDownloadBlock, nil, 3, nil); err == nil || strings.HasPrefix(err.Error(), "file download:") {
		t.Fatalf("stored whole, blockchain not written: %v", err)
	}
	expect("stored whole, blockchain not written", nil, nil, download.hash, false, download.key, key2)

	download = testDownloadNew(t, 3*testFragment+5000)
	testFragments(t, download.whA, download.file, 0, 3)
	blocked(download.whA)

	if err := download.run(download.size, nil, 3, nil); err == nil || strings.HasPrefix(err.Error(), "file download:") {
		t.Fatalf("fragments stored, blockchain not written: %v", err)
	}
	if blockchains := download.whA.FileBlockchains(download.hash); blockchains != nil {
		t.Fatalf("fragments stored, blockchain not written: the file with the blockchains %x", blockchains)
	}

	download = testDownloadNew(t, 3*testFragment+5000)
	_, peer := download.storing(true)
	blocked(download.whA)

	if err := download.run(download.size, []*PeerInfo{peer}, 3, nil); err == nil || strings.HasPrefix(err.Error(), "file download:") {
		t.Fatalf("download, blockchain not written: %v", err)
	}
	if blockchains := download.whA.FileBlockchains(download.hash); blockchains != nil || download.backendA.swarmsWait(50*time.Millisecond) {
		t.Fatalf("download, blockchain not written: the file with the blockchains %x, or the wait for the next check of the swarms ended", blockchains)
	}
	if count, _ := testSwarmParticipants(download.backendA, download.key); count != 0 {
		t.Fatalf("download, blockchain not written: %d participants noted", count)
	}

	// The fragments of a file are deleted while its download runs, and with them its blockchain. The blockchain is not written with the first fragment that follows: the download returns the error.
	// The first peer stores the first ten fragments and the last one. The second peer stores the file, and answers the request for stored data once the fragments of the first peer are deleted.
	download = testDownloadNew(t, 20*testFragment+5000)
	numbers := append(testNumbers(0, 9), 20)
	_, first := download.storing(false, numbers...)
	backendSecond, _ := download.storing(true)
	_, release := testHold(t, backendSecond, testIsSwarm)

	result := download.start(download.size, download.peers, 3, nil)

	download.wait("fragments of the first peer", func() bool {
		_, ranges, _ := download.whA.StoredRanges(download.hash)
		return slices.Equal(ranges, download.fragmentRanges(numbers...)) && atomic.LoadInt32(&first.transfers) == 0
	})
	time.Sleep(50 * time.Millisecond)

	if status, err := download.whA.DeleteFragments(download.hash); status != warehouse.StatusOK {
		t.Fatalf("deleting the fragments: status %d: %v", status, err)
	}
	if _, status, err := download.whA.WriteHashTree(download.hash, download.size, 0, download.tree); status != warehouse.StatusOK {
		t.Fatalf("writing the hash tree: status %d: %v", status, err)
	}
	blocked(download.whA)
	release()

	select {
	case err := <-result:
		if err == nil || strings.HasPrefix(err.Error(), "file download:") {
			t.Fatalf("fragment after fragments that were deleted, blockchain not written: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	if blockchains := download.whA.FileBlockchains(download.hash); blockchains != nil {
		t.Fatalf("fragment after fragments that were deleted, blockchain not written: the file with the blockchains %x", blockchains)
	}
}

// TestFileDownloadOrder downloads with one transfer at a time from a peer that sent the hash tree and waits, and from two peers that answer the request for stored data after it:
// a peer that was not requested yet is requested before a peer that finished a piece.
func TestFileDownloadOrder(t *testing.T) {
	download := testDownloadNew(t, 20*testFragment+5000)

	var answers int32
	download.backendA.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if _, isSwarm := message.(*protocol.MessageSwarm); isSwarm {
			atomic.AddInt32(&answers, 1)
		}
	}

	// The first peer stores the hash tree and every fragment but the last one.
	_, first := download.storing(false, testNumbers(0, 19)...)

	// The two other peers store the file. They answer the request for stored data once the hash tree is stored, and the request for the last fragment once both wait for a transfer.
	swarm, proof := make(chan struct{}), make(chan struct{})
	releaseSwarm, releaseProof := sync.OnceFunc(func() { close(swarm) }), sync.OnceFunc(func() { close(proof) })
	t.Cleanup(releaseSwarm)
	t.Cleanup(releaseProof)

	var others []*PeerInfo
	for n := 0; n < 2; n++ {
		backend, peer := download.storing(true)
		others = append(others, peer)

		backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
			if testIsSwarm(packet) {
				<-swarm
			} else if msg := testIsTransfer(packet); msg != nil && msg.Control == protocol.TransferControlRequestStart && msg.Offset == 20*testFragment {
				<-proof
			}
		}
	}

	result := download.start(download.size, download.peers, 1, nil)

	download.wait("hash tree from the first peer", func() bool {
		_, _, complete := download.whA.HashTreeStored(download.hash)
		return complete && atomic.LoadInt32(&first.transfers) == 0
	})
	time.Sleep(50 * time.Millisecond)

	tree := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}}
	if requests := download.sentAll(); !slices.Equal(requests, tree) {
		t.Fatalf("requests before a peer stores the last fragment: %v, expected %v", requests, tree)
	}

	releaseSwarm()
	download.wait("answers to the requests for stored data", func() bool { return atomic.LoadInt32(&answers) == 3 })
	time.Sleep(50 * time.Millisecond)
	releaseProof()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("download: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("the download did not return")
	}
	download.expectWhole("file downloaded with one transfer at a time")

	// The last fragment is requested from one of the two peers. The other fragments are then requested from the other one, which was not requested yet: the first peer and the peer of the last fragment finished a piece.
	if requests := download.sent(first); !slices.Equal(requests, tree) {
		t.Fatalf("requests to the peer that sent the hash tree: %v, expected %v", requests, tree)
	}

	last, rest := []testDownloadRequest{{offset: 20 * testFragment, limit: 5000}}, []testDownloadRequest{{offset: 0, limit: 20 * testFragment}}
	requests0, requests1 := download.sent(others[0]), download.sent(others[1])
	if !(slices.Equal(requests0, last) && slices.Equal(requests1, rest)) && !(slices.Equal(requests0, rest) && slices.Equal(requests1, last)) {
		t.Fatalf("requests to the two peers that store the file: %v and %v, expected %v and %v", requests0, requests1, last, rest)
	}
}

// TestFileSourceOrder checks the order in which the peers that wait are requested: the peers that were not requested yet, then the peers that finished a piece by the time of their last piece,
// then the peers that were requested and finished none. Peers that are equal by that stay in the order in which they started to wait.
func TestFileSourceOrder(t *testing.T) {
	download := &fileDownload{}

	sources := map[string]*fileSource{
		"new 1": {}, "new 2": {},
		"no time": {requested: true, finished: true}, "fast": {requested: true, finished: true, last: time.Millisecond}, "2 seconds, 1": {requested: true, finished: true, last: 2 * time.Second}, "2 seconds, 2": {requested: true, finished: true, last: 2 * time.Second}, "slow": {requested: true, finished: true, last: time.Minute},
		"none 1": {requested: true}, "none 2": {requested: true},
	}
	list := func(names ...string) (waiting []*fileSource) {
		for _, name := range names {
			waiting = append(waiting, sources[name])
		}
		return waiting
	}

	waiting := list("none 1", "slow", "new 1", "2 seconds, 1", "none 2", "fast", "2 seconds, 2", "no time", "new 2")
	download.order(waiting)

	if expected := list("new 1", "new 2", "no time", "fast", "2 seconds, 1", "2 seconds, 2", "slow", "none 1", "none 2"); !slices.Equal(waiting, expected) {
		var names []string
		for _, source := range waiting {
			for name, other := range sources {
				if other == source {
					names = append(names, name)
				}
			}
		}
		t.Fatalf("order of the peers that wait: %v", names)
	}

	// Random peers.
	seed := time.Now().UnixNano()
	random := mathrand.New(mathrand.NewSource(seed))

	rank := func(source *fileSource) int {
		if !source.requested {
			return 0
		} else if source.finished {
			return 1
		}
		return 2
	}

	for round := 0; round < 200; round++ {
		waiting := make([]*fileSource, random.Intn(30))
		position := make(map[*fileSource]int)

		for n := range waiting {
			switch waiting[n] = new(fileSource); random.Intn(3) {
			case 1:
				waiting[n].requested, waiting[n].finished, waiting[n].last = true, true, time.Duration(random.Intn(7))*time.Second
			case 2:
				waiting[n].requested = true
			}
			position[waiting[n]] = n
		}

		download.order(waiting)

		for n := 1; n < len(waiting); n++ {
			before, after := waiting[n-1], waiting[n]

			if rank(before) > rank(after) || rank(before) == rank(after) && (before.last > after.last || before.last == after.last && position[before] > position[after]) {
				t.Fatalf("seed %d, round %d: the peer %d, requested %t, finished %t with the time %s, is before the peer %d, requested %t, finished %t with the time %s", seed, round, position[before], before.requested, before.finished, before.last, position[after], after.requested, after.finished, after.last)
			}
		}
	}
}

// TestFileTransferPieces checks the time that is taken of the pieces of a transfer: the time of the last piece that a peer finished is the time from the end of the piece before it, or from the request.
// A piece is a fragment that is stored, each 262,144 bytes of the hash tree that are stored, and the end of the hash tree.
func TestFileTransferPieces(t *testing.T) {
	download := &fileDownload{fragments: make([]uint8, 3), missing: 3}
	start := time.Now()

	expect := func(name string, run *fileTransferRun, finished bool, last time.Duration, started time.Time) {
		t.Helper()

		if run.source.finished != finished || run.source.last != last || !run.started.Equal(started) {
			t.Fatalf("%s: the peer finished a piece %t, expected %t. The last piece took %s, expected %s. The piece that is read started %s after the request, expected %s", name, run.source.finished, finished, run.source.last, last, run.started.Sub(start), started.Sub(start))
		}
	}

	run := &fileTransferRun{source: &fileSource{requested: true}, started: start}
	expect("no piece", run, false, 0, start)
	download.pieceEnd(run, start.Add(3*time.Second))
	expect("first piece", run, true, 3*time.Second, start.Add(3*time.Second))
	download.pieceEnd(run, start.Add(4*time.Second))
	expect("second piece", run, true, time.Second, start.Add(4*time.Second))

	// A piece that ends at the time at which it started is finished: the clock advances in steps.
	run = &fileTransferRun{source: &fileSource{requested: true}, started: start}
	download.pieceEnd(run, start)
	expect("piece that took no time", run, true, 0, start)

	// A fragment that is stored is a piece. One that is not stored is none.
	run = &fileTransferRun{source: &fileSource{requested: true}, started: start.Add(-time.Minute)}
	download.fragments[1] = fragmentReading

	download.fragmentEnd(run, 1, false)
	expect("fragment that is not stored", run, false, 0, start.Add(-time.Minute))
	if download.fragments[1] != fragmentMissing || download.missing != 3 {
		t.Fatalf("fragment that is not stored: state %d, %d fragments missing", download.fragments[1], download.missing)
	}

	download.fragmentEnd(run, 1, true)
	if last := run.source.last; !run.source.finished || last < time.Minute || last > 2*time.Minute || run.started.Before(start) || download.fragments[1] != fragmentStored || download.missing != 2 {
		t.Fatalf("fragment that is stored: the peer finished a piece %t, the piece took %s and the next one started %s after the test, state %d, %d fragments missing", run.source.finished, last, run.started.Sub(start), download.fragments[1], download.missing)
	}

	// The hash tree in steps of 65,536 bytes: every fourth step ends a piece.
	run = &fileTransferRun{source: &fileSource{requested: true}, started: start}
	for step := 1; step <= 9; step++ {
		download.hashTreeStored(run, 65536, false, start.Add(time.Duration(step)*time.Second))

		if pieces := step / 4; pieces == 0 {
			expect("steps of the first piece of the hash tree", run, false, 0, start)
		} else {
			expect("steps of the hash tree", run, true, 4*time.Second, start.Add(time.Duration(pieces)*4*time.Second))
		}
	}

	// The end of the hash tree ends a piece.
	download.hashTreeStored(run, 6400, true, start.Add(11*time.Second))
	expect("end of the hash tree", run, true, 3*time.Second, start.Add(11*time.Second))

	// Steps of another size: a piece ends with the step that completes 262,144 bytes, and the bytes above them are of the next piece.
	run = &fileTransferRun{source: &fileSource{requested: true}, started: start}
	download.hashTreeStored(run, 200000, false, start.Add(time.Second))
	expect("step of 200,000 bytes", run, false, 0, start)
	download.hashTreeStored(run, 200000, false, start.Add(2*time.Second))
	expect("second step of 200,000 bytes", run, true, 2*time.Second, start.Add(2*time.Second))
	download.hashTreeStored(run, 124287, false, start.Add(3*time.Second))
	expect("step that ends a byte before the second piece", run, true, 2*time.Second, start.Add(2*time.Second))
	download.hashTreeStored(run, 1, false, start.Add(5*time.Second))
	expect("step that ends the second piece", run, true, 3*time.Second, start.Add(5*time.Second))

	// A hash tree that is shorter than a piece is one piece.
	run = &fileTransferRun{source: &fileSource{requested: true}, started: start}
	download.hashTreeStored(run, 1024, false, start.Add(time.Second))
	expect("step of a short hash tree", run, false, 0, start)
	download.hashTreeStored(run, 256, true, start.Add(2*time.Second))
	expect("end of a short hash tree", run, true, 2*time.Second, start.Add(2*time.Second))
}

// TestFileDownloadFastest downloads with one transfer at a time from two peers that each finished a piece: the hash tree from the first one, the last fragment from the second one.
// The other fragments are requested from the peer whose piece took the shorter time.
func TestFileDownloadFastest(t *testing.T) {
	for _, slowTree := range []bool{true, false} {
		download := testDownloadNew(t, 20*testFragment+5000)

		// The first peer stores the hash tree and every fragment but the last one. The second peer stores the file, and answers the request for stored data once the hash tree is stored.
		// One of the two handles its Transfer request a second after it arrived: the first peer the one for the hash tree, or the second peer the one for the last fragment.
		backendFirst, first := download.storing(false, testNumbers(0, 19)...)
		backendSecond, second := download.storing(true)

		swarm, arrived, delayed := make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
		releaseSwarm, releaseDelayed := sync.OnceFunc(func() { close(swarm) }), sync.OnceFunc(func() { close(delayed) })
		t.Cleanup(releaseSwarm)
		t.Cleanup(releaseDelayed)

		backendFirst.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
			if msg := testIsTransfer(packet); slowTree && msg != nil && msg.Control == protocol.TransferControlRequestHashTree {
				arrived <- struct{}{}
				<-delayed
			}
		}
		backendSecond.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
			if testIsSwarm(packet) {
				<-swarm
			} else if msg := testIsTransfer(packet); !slowTree && msg != nil && msg.Control == protocol.TransferControlRequestStart && msg.Offset == 20*testFragment {
				arrived <- struct{}{}
				<-delayed
			}
		}

		delay := func() {
			t.Helper()

			select {
			case <-arrived:
			case <-time.After(20 * time.Second):
				t.Fatalf("hash tree delayed %t: the Transfer request did not arrive", slowTree)
			}
			time.Sleep(time.Second)
			releaseDelayed()
		}

		result := download.start(download.size, download.peers, 1, nil)

		if slowTree {
			delay()
		}
		download.wait("hash tree from the first peer", func() bool {
			_, _, complete := download.whA.HashTreeStored(download.hash)
			return complete && atomic.LoadInt32(&first.transfers) == 0
		})
		time.Sleep(50 * time.Millisecond)

		releaseSwarm()
		if !slowTree {
			delay()
		}

		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("hash tree delayed %t: download: %v", slowTree, err)
			}
		case <-time.After(time.Minute):
			t.Fatalf("hash tree delayed %t: the download did not return", slowTree)
		}
		download.expectWhole("file downloaded from the peer that is faster")

		expectedFirst := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}}
		expectedSecond := []testDownloadRequest{{offset: 20 * testFragment, limit: 5000}}
		if rest := (testDownloadRequest{offset: 0, limit: 20 * testFragment}); slowTree {
			expectedSecond = append(expectedSecond, rest)
		} else {
			expectedFirst = append(expectedFirst, rest)
		}

		if requestsFirst, requestsSecond := download.sent(first), download.sent(second); !slices.Equal(requestsFirst, expectedFirst) || !slices.Equal(requestsSecond, expectedSecond) {
			t.Fatalf("hash tree delayed %t: requests to the first peer %v, expected %v, and to the second peer %v, expected %v", slowTree, requestsFirst, expectedFirst, requestsSecond, expectedSecond)
		}
	}
}

// TestHashTreeDownloadSteps checks what a download of a hash tree reports of each step in which nodes were stored: the count of their bytes, and whether the hash tree is complete with them.
func TestHashTreeDownloadSteps(t *testing.T) {
	previous := hashTreeWriteSize
	hashTreeWriteSize = 2 * hashtree.NodeSize
	t.Cleanup(func() { hashTreeWriteSize = previous })

	// A file of 6 fragments has a hash tree of 5 nodes.
	network := testFilePeers(t, 5*testFragment+123, 0)

	whA, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	network.backendA.UserWarehouse = whA

	type step struct {
		size     uint64
		complete bool
	}
	var steps []step

	status, err := network.peerB.hashTreeDownload(network.hash, uint64(len(network.file)), nil, func(size uint64, complete bool) {
		steps = append(steps, step{size, complete})
	})
	if status != warehouse.StatusOK || err != nil {
		t.Fatalf("download of the hash tree: status %d: %v", status, err)
	}

	if expected := []step{{2 * hashtree.NodeSize, false}, {2 * hashtree.NodeSize, false}, {hashtree.NodeSize, true}}; !slices.Equal(steps, expected) {
		t.Fatalf("steps of the download of the hash tree: %v, expected %v", steps, expected)
	}

	// A download of a hash tree that is stored has no step.
	steps = nil
	if status, err = network.peerB.hashTreeDownload(network.hash, uint64(len(network.file)), nil, func(size uint64, complete bool) {
		steps = append(steps, step{size, complete})
	}); status != warehouse.StatusOK || err != nil || len(steps) != 0 {
		t.Fatalf("download of a hash tree that is stored: status %d, steps %v: %v", status, steps, err)
	}
}

// TestFileTransferStart checks a transfer that is started: its peer is marked as requested, it reads the first fragment of the transfer, its first piece starts with the request, and it reports how it ended.
func TestFileTransferStart(t *testing.T) {
	test := testDownloadNew(t, 3*testFragment+5000)
	_, peer := test.storing(true)
	testFragments(t, test.whA, test.file)

	// A transfer for the fragment 2 of a download whose file size is proven.
	download := &fileDownload{backend: test.backendA, blockchainPublicKey: test.key, hash: test.hash, fileSize: test.size, total: 4, cancel: make(chan struct{}), proven: true, missing: 4}
	download.fragments = []uint8{fragmentMissing, fragmentMissing, fragmentReading, fragmentMissing}
	t.Cleanup(func() { close(download.cancel) })

	source := &fileSource{peer: peer, stored: []protocol.ByteRange{{Offset: 0, Size: test.size}}}
	transfer := fileTransfer{first: 2, count: 1}
	ended := make(chan fileTransferEnd, 1)

	before := time.Now()
	run := download.start(source, transfer, ended)

	if !source.requested || run.number != 2 || run.cancel == nil {
		t.Fatalf("transfer that is started: its peer is marked as requested %t, it reads the fragment %d, channel that ends it %v", source.requested, run.number, run.cancel)
	}

	var end fileTransferEnd
	select {
	case end = <-ended:
	case <-time.After(20 * time.Second):
		t.Fatalf("the transfer did not end")
	}

	if end.run != run || run.source != source || run.transfer != transfer || !end.stored || end.invalid || end.err != nil {
		t.Fatalf("transfer that ended: %+v of the transfer %+v", end, end.run)
	}
	test.expectStored("transfer that was started", test.size, 2)

	// The fragment is a piece that started with the request.
	if last, elapsed := source.last, time.Since(before); !source.finished || last < 0 || last > elapsed {
		t.Fatalf("the peer finished a piece %t, the fragment took %s, in a test of %s", source.finished, last, elapsed)
	}
}

// testGate holds packets that a peer receives until it is opened.
type testGate struct {
	arrived chan struct{} // Reports each packet that is held.
	opened  chan struct{}
	open    func() // Opens the gate.
}

// testGateNew returns a gate that is closed. It is opened when the test ends.
func testGateNew(t *testing.T) (gate *testGate) {
	gate = &testGate{arrived: make(chan struct{}, 100), opened: make(chan struct{})}
	gate.open = sync.OnceFunc(func() { close(gate.opened) })
	t.Cleanup(gate.open)

	return gate
}

// hold reports a packet as held, and returns once the gate is open.
func (gate *testGate) hold() {
	select {
	case <-gate.opened:
	default:
		gate.arrived <- struct{}{}
		<-gate.opened
	}
}

// wait waits until a packet is held at the gate.
func (gate *testGate) wait(t *testing.T, name string) {
	t.Helper()

	select {
	case <-gate.arrived:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the packet did not arrive", name)
	}
}

// testGates sets the gates of a peer that stores data of the file. The requests for stored data are held at swarm. At transfer the Transfer requests are held:
// those for the hash tree, or those for file data from the offset on. A gate that is nil holds nothing.
func testGates(backend *Backend, swarm, transfer *testGate, tree bool, offset uint64) {
	backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
		if testIsSwarm(packet) {
			if swarm != nil {
				swarm.hold()
			}
		} else if msg := testIsTransfer(packet); msg != nil && transfer != nil {
			if tree && msg.Control == protocol.TransferControlRequestHashTree || !tree && msg.Control == protocol.TransferControlRequestStart && msg.Offset == offset {
				transfer.hold()
			}
		}
	}
}

// stall waits for the Transfer request that is held at the gate of the peer, and lets the peer handle it once the packets of A to the peer are sent to a socket that no peer reads:
// without an acknowledgment packet the peer sends the first packets of the transfer only, and the transfer of A waits for the data that follows.
func (download *testDownload) stall(name string, peer *PeerInfo, gate *testGate) {
	download.t.Helper()

	gate.wait(download.t, name)

	_, unread := testSocket(download.t)
	peer.connectionLatest.Address = unread
	gate.open()
}

// answers counts the answers to requests for stored data that A receives.
func (download *testDownload) answers() (count *int32) {
	count = new(int32)

	download.backendA.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {
		if _, isSwarm := message.(*protocol.MessageSwarm); isSwarm {
			atomic.AddInt32(count, 1)
		}
	}

	return count
}

// returned waits for the result of a download that was started.
func (download *testDownload) returned(name string, result chan error) (err error) {
	download.t.Helper()

	select {
	case err = <-result:
	case <-time.After(20 * time.Second):
		download.t.Fatalf("%s: the download did not return within 20 seconds", name)
	}

	return err
}

// testTransferSlow sets the time after which a transfer of a download is slow, for the test.
func testTransferSlow(t *testing.T, slow time.Duration) {
	previous := fileTransferSlow
	fileTransferSlow = slow
	t.Cleanup(func() { fileTransferSlow = previous })
}

// TestFileDownloadSlow downloads with one transfer at a time from peers that send the first packets of a fragment only. A transfer that is slow continues while no peer waits.
// It is ended once a peer waits that was not requested yet, and that peer is requested for the fragment and those that follow it. The peer of the transfer that was ended waits again,
// and is not the better bet for the transfer of the second peer, which is slow as well: that one continues until a third peer waits.
func TestFileDownloadSlow(t *testing.T) {
	testTransferSlow(t, 300*time.Millisecond)

	download := testDownloadNew(t, 20*testFragment+5000)

	// The first two peers store the fragments 5 to 9 and the last one, the third peer the file. The first two send the first packets only of the transfer for the fragments from 5 on.
	// The second and the third one answer the request for stored data when the test lets them.
	gateFirst, gateSecond, swarmSecond, swarmThird := testGateNew(t), testGateNew(t), testGateNew(t), testGateNew(t)

	backendFirst, first := download.storing(false, append(testNumbers(5, 9), 20)...)
	testGates(backendFirst, nil, gateFirst, false, 5*testFragment)
	backendSecond, second := download.storing(false, append(testNumbers(5, 9), 20)...)
	testGates(backendSecond, swarmSecond, gateSecond, false, 5*testFragment)
	backendThird, third := download.storing(true)
	testGates(backendThird, swarmThird, nil, false, 0)

	result := download.start(download.size, download.peers, 1, nil)

	// No peer waits: the transfer with the first peer continues.
	download.stall("transfer with the first peer", first, gateFirst)
	time.Sleep(3 * fileTransferSlow)

	fragments := testDownloadRequest{offset: 5 * testFragment, limit: 5 * testFragment}
	expectedFirst := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}, fragments}

	if requests, count := download.sentAll(), atomic.LoadInt32(&first.transfers); !slices.Equal(requests, expectedFirst) || count != 1 {
		t.Fatalf("slow transfer while no peer waits: requests %v, expected %v, and %d transfers with the peer", requests, expectedFirst, count)
	}

	// The second peer waits and was not requested yet: the transfer with the first peer is ended, and the second peer is requested for its fragments.
	swarmSecond.open()
	download.stall("transfer with the second peer", second, gateSecond)
	download.wait("end of the transfer with the first peer", func() bool { return atomic.LoadInt32(&first.transfers) == 0 })

	// The first peer waits again. It has finished no fragment since its transfer was ended: the transfer with the second peer continues.
	time.Sleep(3 * fileTransferSlow)

	if requestsFirst, requestsSecond, count := download.sent(first), download.sent(second), atomic.LoadInt32(&second.transfers); !slices.Equal(requestsFirst, expectedFirst) || !slices.Equal(requestsSecond, []testDownloadRequest{fragments}) || count != 1 {
		t.Fatalf("slow transfer while a peer waits whose transfer was ended as slow: requests to the first peer %v and to the second peer %v, %d transfers with the second peer", requestsFirst, requestsSecond, count)
	}
	download.expectStored("slow transfers", download.size, 20)

	// The third peer waits: the transfer with the second peer is ended. The third peer is requested for the fragment of that transfer and those that follow it, which are not its longest row of fragments,
	// and then for the other fragments.
	swarmThird.open()

	if err := download.returned("download with two peers that are slow", result); err != nil {
		t.Fatalf("download with two peers that are slow: %v", err)
	}
	download.expectWhole("file downloaded with two peers that are slow")

	if requestsFirst, requestsSecond, requestsThird := download.sent(first), download.sent(second), download.sent(third); !slices.Equal(requestsFirst, expectedFirst) || !slices.Equal(requestsSecond, []testDownloadRequest{fragments}) || !slices.Equal(requestsThird, []testDownloadRequest{{offset: 5 * testFragment, limit: 15 * testFragment}, {offset: 0, limit: 5 * testFragment}}) {
		t.Fatalf("requests to the first peer %v, to the second peer %v and to the third peer %v", requestsFirst, requestsSecond, requestsThird)
	}
}

// TestFileDownloadSlowLast downloads with two transfers at a time from a peer that stores the first ten fragments and sends the first packets of the first one only, and from a peer that sends the file.
// The second peer is given a transfer of its own while fragments are missing that no transfer reads. Once the fragment of the slow transfer is the last one missing, the second peer waits:
// its last fragment took less than half of the time that the slow transfer has spent, so that transfer is ended and the fragment is requested from the second peer.
func TestFileDownloadSlowLast(t *testing.T) {
	testTransferSlow(t, 300*time.Millisecond)

	download := testDownloadNew(t, 20*testFragment+5000)

	gate, swarm := testGateNew(t), testGateNew(t)

	backendSlow, slow := download.storing(false, append(testNumbers(0, 9), 20)...)
	testGates(backendSlow, nil, gate, false, 0)
	backendFast, fast := download.storing(true)
	testGates(backendFast, swarm, nil, false, 0)

	result := download.start(download.size, download.peers, 2, nil)

	// The transfer is slow before the second peer answers the request for stored data.
	download.stall("transfer with the slow peer", slow, gate)
	time.Sleep(2 * fileTransferSlow)
	swarm.open()

	if err := download.returned("download with a slow peer", result); err != nil {
		t.Fatalf("download with a slow peer: %v", err)
	}
	download.expectWhole("file downloaded with a slow peer")

	expectedSlow := []testDownloadRequest{{tree: true, offset: 0, limit: 20 * hashtree.NodeSize}, {offset: 20 * testFragment, limit: 5000}, {offset: 0, limit: 10 * testFragment}}
	if requests := download.sent(slow); !slices.Equal(requests, expectedSlow) {
		t.Fatalf("requests to the slow peer: %v, expected %v", requests, expectedSlow)
	}

	// The second half of the fragments that follow the one of the slow transfer, again and again, then that fragment.
	expectedFast := []testDownloadRequest{{offset: 10 * testFragment, limit: 10 * testFragment}, {offset: 5 * testFragment, limit: 5 * testFragment}, {offset: 3 * testFragment, limit: 2 * testFragment},
		{offset: 2 * testFragment, limit: testFragment}, {offset: testFragment, limit: testFragment}, {offset: 0, limit: testFragment}}
	if requests := download.sent(fast); !slices.Equal(requests, expectedFast) {
		t.Fatalf("requests to the second peer: %v, expected %v", requests, expectedFast)
	}
}

// TestFileDownloadSlowTree downloads from a peer that sends the first packets of the hash tree only: its transfer is ended once a second peer waits, which is requested for the nodes that follow the ones stored.
// The first peer waits again, and is requested when no other peer that waits stores what is missing: for the last fragment, which the second peer does not store.
func TestFileDownloadSlowTree(t *testing.T) {
	testTransferSlow(t, 300*time.Millisecond)

	previous := hashTreeWriteSize
	hashTreeWriteSize = 16 * hashtree.NodeSize
	t.Cleanup(func() { hashTreeWriteSize = previous })

	// A file of 220 fragments: a peer sends less than its hash tree of 14,016 bytes before the first acknowledgment packet.
	// The first peer stores the hash tree and the last fragment, the second peer the hash tree and the first ten fragments.
	download := testDownloadNew(t, 219*testFragment+5000)
	treeSize := uint64(len(download.tree))

	gateSlow, swarm, gateFast := testGateNew(t), testGateNew(t), testGateNew(t)

	backendSlow, slow := download.storing(false, 219)
	testGates(backendSlow, nil, gateSlow, true, 0)
	backendFast, fast := download.storing(false, testNumbers(0, 9)...)
	testGates(backendFast, swarm, gateFast, true, 0)

	address := slow.connectionLatest.Address
	result := download.start(download.size, download.peers, 3, nil)

	download.stall("transfer of the hash tree with the slow peer", slow, gateSlow)
	download.wait("nodes of the slow transfer", func() bool {
		_, stored, _ := download.whA.HashTreeStored(download.hash)
		return stored > 0
	})

	// The second peer waits: the transfer of the hash tree is ended. The second peer handles its request once the packets of A to the first peer are sent to that peer again.
	swarm.open()
	gateFast.wait(t, "request for the hash tree to the second peer")
	download.wait("end of the transfer with the slow peer", func() bool { return atomic.LoadInt32(&slow.transfers) == 0 })

	_, stored, complete := download.whA.HashTreeStored(download.hash)
	if stored == 0 || stored >= treeSize || complete {
		t.Fatalf("hash tree stored of the slow transfer: %d bytes of %d, complete %t", stored, treeSize, complete)
	}

	slow.connectionLatest.Address = address
	gateFast.open()

	// The first peer stores the last fragment and no other, the second peer the first ten fragments: they are requested in one transfer.
	if err := download.returned("download with a slow transfer of the hash tree", result); err != ErrFileDownloadIncomplete {
		t.Fatalf("download with a slow transfer of the hash tree: %v", err)
	}
	testExpectHashTree(t, "slow transfer of the hash tree", download.whA, download.hash, download.size, download.tree, true)
	download.expectStored("slow transfer of the hash tree", download.size, append(testNumbers(0, 9), 219)...)

	expectedSlow := []testDownloadRequest{{tree: true, offset: 0, limit: treeSize}, {offset: 219 * testFragment, limit: 5000}}
	expectedFast := []testDownloadRequest{{tree: true, offset: stored, limit: treeSize - stored}, {offset: 0, limit: 10 * testFragment}}
	if requestsSlow, requestsFast := download.sent(slow), download.sent(fast); !slices.Equal(requestsSlow, expectedSlow) || !slices.Equal(requestsFast, expectedFast) {
		t.Fatalf("requests to the slow peer %v, expected %v, and to the second peer %v, expected %v", requestsSlow, expectedSlow, requestsFast, expectedFast)
	}
}

// TestFileDownloadSlowProof downloads from a peer that sends the first packets of the last fragment only. Its transfer continues while a peer waits that does not store the last fragment,
// and is ended once a peer waits that stores it.
func TestFileDownloadSlowProof(t *testing.T) {
	testTransferSlow(t, 300*time.Millisecond)

	// The last fragment has 100,000 bytes: a peer sends less before the first acknowledgment packet.
	download := testDownloadNew(t, 3*testFragment+100000)
	answers := download.answers()

	gate, swarmOther, swarmLast := testGateNew(t), testGateNew(t), testGateNew(t)

	// The first peer stores the last fragment, the second peer every fragment but the last one, the third peer the last fragment.
	backendSlow, slow := download.storing(false, 3)
	testGates(backendSlow, nil, gate, false, 3*testFragment)
	backendOther, other := download.storing(false, 0, 1, 2)
	testGates(backendOther, swarmOther, nil, false, 0)
	backendLast, last := download.storing(false, 3)
	testGates(backendLast, swarmLast, nil, false, 0)

	result := download.start(download.size, download.peers, 1, nil)

	download.stall("transfer of the last fragment with the slow peer", slow, gate)

	swarmOther.open()
	download.wait("answer of the second peer", func() bool { return atomic.LoadInt32(answers) == 2 })
	time.Sleep(3 * fileTransferSlow)

	expectedSlow := []testDownloadRequest{{tree: true, offset: 0, limit: 3 * hashtree.NodeSize}, {offset: 3 * testFragment, limit: 100000}}
	if requests, count := download.sentAll(), atomic.LoadInt32(&slow.transfers); !slices.Equal(requests, expectedSlow) || count != 1 {
		t.Fatalf("slow transfer while a peer waits that does not store the last fragment: requests %v, expected %v, and %d transfers with the slow peer", requests, expectedSlow, count)
	}

	swarmLast.open()

	if err := download.returned("download with a slow transfer of the last fragment", result); err != nil {
		t.Fatalf("download with a slow transfer of the last fragment: %v", err)
	}
	download.expectWhole("file downloaded with a slow transfer of the last fragment")

	expectedOther, expectedLast := []testDownloadRequest{{offset: 0, limit: 3 * testFragment}}, []testDownloadRequest{{offset: 3 * testFragment, limit: 100000}}
	if requestsSlow, requestsOther, requestsLast := download.sent(slow), download.sent(other), download.sent(last); !slices.Equal(requestsSlow, expectedSlow) || !slices.Equal(requestsOther, expectedOther) || !slices.Equal(requestsLast, expectedLast) {
		t.Fatalf("requests to the slow peer %v, to the second peer %v and to the third peer %v", requestsSlow, requestsOther, requestsLast)
	}
}

// TestFileDownloadSlowStop stops a download after a transfer of it was ended as slow, and before that transfer has ended: it waits for its first lite packet.
// The download returns once the transfer has ended, and the peer that waits is not requested.
func TestFileDownloadSlowStop(t *testing.T) {
	testTransferSlow(t, 300*time.Millisecond)

	previous := transferTimeoutFirst
	transferTimeoutFirst = 3 * time.Second
	t.Cleanup(func() { transferTimeoutFirst = previous })

	download := testDownloadNew(t, 3*testFragment+5000)
	answers := download.answers()

	// The first peer does not handle the request for the hash tree.
	gate, swarm := testGateNew(t), testGateNew(t)

	backendSilent, silent := download.storing(true)
	testGates(backendSilent, nil, gate, true, 0)
	backendOther, other := download.storing(true)
	testGates(backendOther, swarm, nil, false, 0)

	stop := make(chan struct{})
	result := download.start(download.size, download.peers, 3, stop)

	gate.wait(t, "request for the hash tree")
	started := time.Now()

	swarm.open()
	download.wait("answer of the second peer", func() bool { return atomic.LoadInt32(answers) == 2 })
	time.Sleep(3 * fileTransferSlow)

	if count := atomic.LoadInt32(&silent.transfers); count != 1 {
		t.Fatalf("%d transfers with the first peer before its wait for the first lite packet ended", count)
	}
	close(stop)

	if err := download.returned("download that is stopped", result); err != ErrFileDownloadStopped {
		t.Fatalf("download that is stopped after a transfer was ended as slow: %v", err)
	}
	if elapsed := time.Since(started); elapsed < 2500*time.Millisecond {
		t.Fatalf("the download returned %s after the request for the hash tree, before its transfer has ended", elapsed)
	}

	if requests, requestsOther, count := download.sent(silent), download.sent(other), atomic.LoadInt32(&silent.transfers); len(requests) != 1 || len(requestsOther) != 0 || count != 0 {
		t.Fatalf("requests to the first peer %v and to the second peer %v, %d transfers with the first peer", requests, requestsOther, count)
	}
}

// TestFileSlowTransfer checks which transfer is ended as slow, and which peer is requested in its place: a transfer whose piece has taken longer than 30 seconds,
// if a peer waits that stores the piece and that was not requested yet, or whose last piece took less than half of the time that the transfer has spent on its piece.
// Without such a transfer it checks the time at which there may be one.
func TestFileSlowTransfer(t *testing.T) {
	const size = 9*testFragment + 100 // 10 fragments
	now := time.Now()

	whole := []protocol.ByteRange{{Offset: 0, Size: size}}
	fragments := func(first, count uint64) []protocol.ByteRange {
		return []protocol.ByteRange{{Offset: first * testFragment, Size: min(count*testFragment, size-first*testFragment)}}
	}

	// A transfer for fragments that reads the fragment with the number since the time, and a peer that waits: one that was not requested yet,
	// one that finished a piece with the time of its last piece, and one that was requested and finished none.
	reading := func(number uint64, spent time.Duration) *fileTransferRun {
		return &fileTransferRun{source: &fileSource{requested: true, finished: true, last: 7 * time.Second}, transfer: fileTransfer{first: 0, count: 10}, number: number, started: now.Add(-spent)}
	}
	fresh := func(stored []protocol.ByteRange) *fileSource { return &fileSource{stored: stored} }
	finished := func(stored []protocol.ByteRange, last time.Duration) *fileSource {
		return &fileSource{stored: stored, requested: true, finished: true, last: last}
	}
	requested := func(stored []protocol.ByteRange) *fileSource { return &fileSource{stored: stored, requested: true} }

	tree, proof := reading(0, 31*time.Second), reading(9, 31*time.Second)
	tree.transfer, proof.transfer = fileTransfer{tree: true}, fileTransfer{proof: true, first: 9, count: 1}
	ended := reading(3, 50*time.Second)
	ended.slow = true

	const none = -1
	second := time.Second

	tests := []struct {
		name    string
		running []*fileTransferRun
		waiting []*fileSource
		slow    int           // Number of the transfer that is ended, or none.
		source  int           // Number of the peer that is requested in its place.
		check   time.Duration // Without a transfer that is ended: time from now on at which there may be one. With never there is no such time.
		never   bool
	}{
		{name: "no transfer", waiting: []*fileSource{fresh(whole)}, slow: none, never: true},
		{name: "no transfer and no peer", slow: none, never: true},

		// The time after which a transfer is slow.
		{name: "29 seconds, a peer waits that was not requested", running: []*fileTransferRun{reading(3, 29*second)}, waiting: []*fileSource{fresh(whole)}, slow: none, check: second},
		{name: "30 seconds, a peer waits that was not requested", running: []*fileTransferRun{reading(3, 30*second)}, waiting: []*fileSource{fresh(whole)}, slow: none, check: 0},
		{name: "a nanosecond above 30 seconds, a peer waits that was not requested", running: []*fileTransferRun{reading(3, 30*second+1)}, waiting: []*fileSource{fresh(whole)}, slow: 0, source: 0},
		{name: "10 seconds, no peer waits", running: []*fileTransferRun{reading(3, 10*second)}, slow: none, check: 20 * second},
		{name: "31 seconds, no peer waits", running: []*fileTransferRun{reading(3, 31*second)}, slow: none, never: true},
		{name: "an hour, no peer waits", running: []*fileTransferRun{reading(3, 3600*second)}, slow: none, never: true},

		// A peer that waits stores the fragment.
		{name: "peer stores the fragment only", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh(fragments(3, 1))}, slow: 0, source: 0},
		{name: "peer stores the first fragment of the transfer only", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh(fragments(0, 1))}, slow: none, never: true},
		{name: "peer stores the fragments before and after", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh([]protocol.ByteRange{{Offset: 0, Size: 3 * testFragment}, {Offset: 4 * testFragment, Size: 2 * testFragment}})}, slow: none, never: true},
		{name: "peer stores the fragment without its first byte", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh([]protocol.ByteRange{{Offset: 3*testFragment + 1, Size: 4 * testFragment}})}, slow: none, never: true},
		{name: "peer stores the fragment without its last byte", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh([]protocol.ByteRange{{Offset: 0, Size: 4*testFragment - 1}})}, slow: none, never: true},
		{name: "last fragment of the file, peer stores it", running: []*fileTransferRun{reading(9, 31*second)}, waiting: []*fileSource{fresh(fragments(9, 1))}, slow: 0, source: 0},
		{name: "last fragment of the file, peer stores it without its last byte", running: []*fileTransferRun{reading(9, 31*second)}, waiting: []*fileSource{fresh([]protocol.ByteRange{{Offset: 9 * testFragment, Size: 99}})}, slow: none, never: true},
		{name: "peer stores nothing", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh(nil)}, slow: none, never: true},

		// A peer that waits was requested: the time of its last piece against the time that the transfer has spent.
		{name: "last piece of the peer 10 seconds, transfer 31 seconds", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(whole, 10*second)}, slow: 0, source: 0},
		{name: "last piece of the peer 15 seconds, transfer a nanosecond above 30 seconds", running: []*fileTransferRun{reading(3, 30*second+1)}, waiting: []*fileSource{finished(whole, 15*second)}, slow: 0, source: 0},
		{name: "last piece of the peer 15.5 seconds, transfer 31 seconds", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(whole, 15500*time.Millisecond)}, slow: none, check: 0},
		{name: "last piece of the peer 15.5 seconds, transfer a nanosecond above 31 seconds", running: []*fileTransferRun{reading(3, 31*second+1)}, waiting: []*fileSource{finished(whole, 15500*time.Millisecond)}, slow: 0, source: 0},
		{name: "last piece of the peer 20 seconds, transfer 31 seconds", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(whole, 20*second)}, slow: none, check: 9 * second},
		{name: "last piece of the peer 20 seconds, transfer 41 seconds", running: []*fileTransferRun{reading(3, 41*second)}, waiting: []*fileSource{finished(whole, 20*second)}, slow: 0, source: 0},
		{name: "last piece of the peer a minute, transfer 31 seconds", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(whole, 60*second)}, slow: none, check: 89 * second},
		{name: "last piece of the peer 2 seconds, transfer 29 seconds", running: []*fileTransferRun{reading(3, 29*second)}, waiting: []*fileSource{finished(whole, 2*second)}, slow: none, check: second},
		{name: "last piece of the peer 10 seconds, peer does not store the fragment", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(fragments(4, 6), 10*second)}, slow: none, never: true},
		{name: "peer was requested and finished no piece", running: []*fileTransferRun{reading(3, 3600*second)}, waiting: []*fileSource{requested(whole)}, slow: none, never: true},
		{name: "last piece of the peer took no time, transfer 30 seconds", running: []*fileTransferRun{reading(3, 30*second)}, waiting: []*fileSource{finished(whole, 0)}, slow: none, check: 0},
		{name: "last piece of the peer took no time, transfer a nanosecond above 30 seconds", running: []*fileTransferRun{reading(3, 30*second+1)}, waiting: []*fileSource{finished(whole, 0)}, slow: 0, source: 0},

		// Several peers wait: the first one that stores the fragment and is the better bet.
		{name: "second peer is the better bet", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{requested(whole), fresh(whole), fresh(whole)}, slow: 0, source: 1},
		{name: "second peer finished a piece that took no time", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{requested(whole), finished(whole, 0)}, slow: 0, source: 1},
		{name: "third peer stores the fragment", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{fresh(fragments(0, 3)), finished(fragments(4, 2), second), finished(whole, 3*second), fresh(whole)}, slow: 0, source: 2},
		{name: "two peers that are not the better bet yet", running: []*fileTransferRun{reading(3, 31*second)}, waiting: []*fileSource{finished(whole, 40*second), finished(whole, 18*second), requested(whole)}, slow: none, check: 5 * second},

		// The hash tree is stored by each peer, the last fragment by the peers that store the end of the file.
		{name: "hash tree, peer stores one fragment", running: []*fileTransferRun{tree}, waiting: []*fileSource{fresh(fragments(5, 1))}, slow: 0, source: 0},
		{name: "hash tree, peer finished a piece in 20 seconds", running: []*fileTransferRun{tree}, waiting: []*fileSource{finished(fragments(5, 1), 20*second)}, slow: none, check: 9 * second},
		{name: "last fragment, peer stores the other fragments", running: []*fileTransferRun{proof}, waiting: []*fileSource{fresh(fragments(0, 9))}, slow: none, never: true},
		{name: "last fragment, second peer stores it", running: []*fileTransferRun{proof}, waiting: []*fileSource{fresh(fragments(0, 9)), fresh(fragments(9, 1))}, slow: 0, source: 1},

		// Several transfers.
		{name: "transfer that was ended as slow", running: []*fileTransferRun{ended}, waiting: []*fileSource{fresh(whole)}, slow: none, never: true},
		{name: "second transfer is slow", running: []*fileTransferRun{ended, reading(1, 25*second), reading(5, 31*second)}, waiting: []*fileSource{fresh(whole)}, slow: 2, source: 0},
		{name: "first transfer is slow, the peer stores the fragment of the second one", running: []*fileTransferRun{reading(1, 31*second), reading(5, 32*second)}, waiting: []*fileSource{fresh(fragments(5, 1))}, slow: 1, source: 0},
		{name: "two transfers, the earliest time", running: []*fileTransferRun{reading(1, 10*second), reading(5, 35*second)}, waiting: []*fileSource{finished(whole, 20*second)}, slow: none, check: 5 * second},
		{name: "two transfers, the second one becomes slow first", running: []*fileTransferRun{reading(1, 10*second), reading(5, 28*second)}, slow: none, check: 2 * second},
	}

	for _, test := range tests {
		download := &fileDownload{fileSize: size, total: 10, fragments: make([]uint8, 10)}

		var before []time.Duration
		for _, run := range test.running {
			before = append(before, run.source.last)
		}

		slow, source, check := download.slowTransfer(now, test.running, test.waiting)

		number := slices.Index(test.running, slow)
		if number != test.slow || number != none && source != test.source {
			t.Errorf("%s: transfer %d is ended and the peer %d is requested, expected the transfer %d and the peer %d", test.name, number, source, test.slow, test.source)
		}
		// With a transfer that is ended the next check is now.
		if number != none && !check.Equal(now) || number == none && (test.never != check.IsZero() || !test.never && check.Sub(now) != test.check) {
			t.Errorf("%s: next check at %v, %s from now on, expected %s, never %t", test.name, check, check.Sub(now), test.check, test.never)
		}

		// The transfer that is ended is marked, and its peer has finished no piece and has no time of a last piece from then on. The other ones are as before.
		for n, run := range test.running {
			if expected := run == ended || n == test.slow; run.slow != expected || run.source.finished == (n == test.slow) || n == test.slow && run.source.last != 0 || n != test.slow && run.source.last != before[n] {
				t.Errorf("%s: transfer %d is marked as ended %t, expected %t. Its peer finished a piece %t, the last piece took %s, before %s", test.name, n, run.slow, expected, run.source.finished, run.source.last, before[n])
			}
			if n == test.slow {
				run.slow, run.source.finished, run.source.last = false, true, before[n]
			}
		}
	}
}

// TestFragmentsFrom checks the count of fragments from one on that are missing and that a peer stores.
func TestFragmentsFrom(t *testing.T) {
	const m, r, s = fragmentMissing, fragmentReading, fragmentStored
	const size = 9*testFragment + 100 // 10 fragments

	whole := []protocol.ByteRange{{Offset: 0, Size: size}}
	missing := []uint8{m, m, m, m, m, m, m, m, m, m}

	tests := []struct {
		name      string
		fragments []uint8
		stored    []protocol.ByteRange
		number    uint64
		count     uint64
	}{
		{"all missing, from the first one", missing, whole, 0, 10},
		{"all missing, from the fragment 4", missing, whole, 4, 6},
		{"all missing, from the last one", missing, whole, 9, 1},
		{"fragment is stored", []uint8{m, m, s, m, m, m, m, m, m, m}, whole, 2, 0},
		{"fragment is read by a transfer", []uint8{m, m, r, m, m, m, m, m, m, m}, whole, 2, 0},
		{"up to a fragment that is stored", []uint8{m, m, m, s, m, m, m, m, m, m}, whole, 0, 3},
		{"up to a fragment that is read by a transfer", []uint8{m, m, m, m, m, r, m, m, m, m}, whole, 1, 4},
		{"fragment before one that is stored", []uint8{m, m, m, s, m, m, m, m, m, m}, whole, 2, 1},
		{"last fragment stored", []uint8{m, m, m, m, m, m, m, m, m, s}, whole, 7, 2},

		{"peer stores nothing", missing, nil, 0, 0},
		{"peer stores the fragments 2 to 4, from the fragment 2", missing, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 2, 3},
		{"peer stores the fragments 2 to 4, from the fragment 3", missing, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 3, 2},
		{"peer stores the fragments 2 to 4, from the fragment 4", missing, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 4, 1},
		{"peer stores the fragments 2 to 4, from the fragment 1", missing, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 1, 0},
		{"peer stores the fragments 2 to 4, from the fragment 5", missing, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 5, 0},
		{"peer stores the fragments 2 to 4, the fragment 3 is stored", []uint8{m, m, m, s, m, m, m, m, m, m}, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, 2, 1},
		{"peer stores two byte ranges, from a fragment of the second one", missing, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 5 * testFragment, Size: 3 * testFragment}}, 6, 2},
		{"peer stores two byte ranges, from a fragment of the first one", missing, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 5 * testFragment, Size: 3 * testFragment}}, 0, 2},
		{"peer stores two byte ranges, from a fragment between them", missing, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 5 * testFragment, Size: 3 * testFragment}}, 3, 0},
		{"peer stores two byte ranges that touch, from the first fragment of the second one", missing, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 2 * testFragment, Size: 3 * testFragment}}, 2, 3},
		{"peer stores two byte ranges that touch, from the last fragment of the first one", missing, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}, {Offset: 2 * testFragment, Size: 3 * testFragment}}, 1, 1},
		{"peer stores a byte range that starts and ends within a fragment, from the first whole fragment", missing, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: 3*testFragment - 2}}, 3, 1},
		{"peer stores a byte range that starts within the fragment", missing, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: 3*testFragment - 2}}, 2, 0},
		{"peer stores a byte range that ends within the fragment", missing, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: 3*testFragment - 2}}, 4, 0},
		{"peer stores a byte range within the fragment", missing, []protocol.ByteRange{{Offset: 2*testFragment + 1, Size: testFragment - 2}}, 2, 0},
		{"peer stores the end of the file, from the fragment 8", missing, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 100}}, 8, 2},
		{"peer stores the end of the file, from the last fragment", missing, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 100}}, 9, 1},
		{"peer stores a byte range that ends a byte before the file, from the fragment 8", missing, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 99}}, 8, 1},
		{"peer stores a byte range that ends a byte before the file, from the last fragment", missing, []protocol.ByteRange{{Offset: 8 * testFragment, Size: testFragment + 99}}, 9, 0},
	}

	for _, test := range tests {
		if count := fragmentsFrom(test.fragments, test.stored, size, test.number); count != test.count {
			t.Errorf("%s: %d fragments, expected %d", test.name, count, test.count)
		}
	}
}

// TestFileNextInstead checks the transfer that is requested from a peer in place of a transfer that was ended as slow: for the fragment that the transfer read and those that follow it,
// or the transfer that is requested next from the peer if that fragment is stored, read by another transfer, or not stored by the peer. In place of a transfer for the hash tree or for the last fragment it is the latter.
func TestFileNextInstead(t *testing.T) {
	const m, r, s = fragmentMissing, fragmentReading, fragmentStored
	const size = 9*testFragment + 100 // 10 fragments

	whole := []protocol.ByteRange{{Offset: 0, Size: size}}
	slow := &fileTransferRun{transfer: fileTransfer{first: 1, count: 8}, number: 3}

	tests := []struct {
		name         string
		fragments    []uint8
		stored       []protocol.ByteRange
		found        bool
		first, count uint64
	}{
		{"fragment and those that follow it", []uint8{s, s, s, m, m, m, r, m, m, s}, whole, true, 3, 3},
		{"fragment, the next one is stored", []uint8{s, s, s, m, s, m, m, m, m, s}, whole, true, 3, 1},
		{"fragment and those that follow it, a longer row before it", []uint8{m, m, m, m, m, s, s, s, s, s}, whole, true, 3, 2},
		{"fragment and those that the peer stores", []uint8{s, s, s, m, m, m, m, m, m, s}, []protocol.ByteRange{{Offset: 2 * testFragment, Size: 3 * testFragment}}, true, 3, 2},
		{"fragment is stored: the longest row of the peer", []uint8{s, s, s, s, m, m, s, m, m, s}, whole, true, 7, 2},
		{"fragment is read by another transfer: the second half of the row after it", []uint8{s, s, s, r, m, m, m, m, s, s}, whole, true, 6, 2},
		{"peer does not store the fragment: the longest row of the peer", []uint8{s, s, s, m, m, m, m, m, m, s}, []protocol.ByteRange{{Offset: 6 * testFragment, Size: 2 * testFragment}}, true, 6, 2},
		{"fragment is stored and no other is missing", []uint8{s, s, s, s, s, s, r, s, s, s}, whole, false, 0, 0},
		{"peer stores no fragment that is missing", []uint8{s, s, s, m, m, m, m, m, m, s}, []protocol.ByteRange{{Offset: 0, Size: 2 * testFragment}}, false, 0, 0},
	}

	for _, test := range tests {
		download := &fileDownload{fileSize: size, total: 10, proven: true, treeStored: true, fragments: slices.Clone(test.fragments), missing: 5}

		transfer, found := download.nextInstead(&fileSource{stored: test.stored}, slow)
		if found != test.found || found && (transfer != fileTransfer{first: test.first, count: test.count}) {
			t.Errorf("%s: found %t, %d fragments from %d on, expected %t, %d from %d on", test.name, found, transfer.count, transfer.first, test.found, test.count, test.first)
		}

		// The first fragment of the transfer is marked as read by a transfer, and no other state changed.
		expected := slices.Clone(test.fragments)
		if found {
			expected[test.first] = r
		}
		if !slices.Equal(download.fragments, expected) {
			t.Errorf("%s: state of the fragments %v, expected %v", test.name, download.fragments, expected)
		}
	}

	// In place of a transfer for the hash tree: the hash tree, or the last fragment if the hash tree is stored by now and the peer stores the last fragment.
	last := []protocol.ByteRange{{Offset: 9 * testFragment, Size: 100}}
	proof := fileTransfer{proof: true, first: 9, count: 1}
	slowTree, slowProof := &fileTransferRun{transfer: fileTransfer{tree: true}}, &fileTransferRun{transfer: proof, number: 9}

	download := &fileDownload{fileSize: size, total: 10}
	if transfer, found := download.nextInstead(&fileSource{stored: whole}, slowTree); !found || (transfer != fileTransfer{tree: true}) || !download.proving {
		t.Errorf("in place of a transfer for the hash tree: found %t, %+v, a transfer for it running %t", found, transfer, download.proving)
	}

	download = &fileDownload{fileSize: size, total: 10, treeStored: true}
	if transfer, found := download.nextInstead(&fileSource{stored: last}, slowTree); !found || transfer != proof || !download.proving {
		t.Errorf("in place of a transfer for the hash tree that is stored by now: found %t, %+v, a transfer for the last fragment running %t", found, transfer, download.proving)
	}

	download = &fileDownload{fileSize: size, total: 10, treeStored: true}
	if transfer, found := download.nextInstead(&fileSource{stored: []protocol.ByteRange{{Offset: 0, Size: 9 * testFragment}}}, slowTree); found || download.proving {
		t.Errorf("in place of a transfer for the hash tree that is stored by now, peer without the last fragment: found %t, %+v", found, transfer)
	}

	// In place of a transfer for the last fragment: the last fragment, or the longest row of the peer if the last fragment is stored by now.
	download = &fileDownload{fileSize: size, total: 10, treeStored: true}
	if transfer, found := download.nextInstead(&fileSource{stored: last}, slowProof); !found || transfer != proof || !download.proving {
		t.Errorf("in place of a transfer for the last fragment: found %t, %+v, a transfer for it running %t", found, transfer, download.proving)
	}

	download = &fileDownload{fileSize: size, total: 10, treeStored: true, proven: true, fragments: []uint8{m, s, m, m, m, m, m, m, m, s}, missing: 8}
	if transfer, found := download.nextInstead(&fileSource{stored: whole}, slowProof); !found || (transfer != fileTransfer{first: 2, count: 7}) || download.fragments[2] != r {
		t.Errorf("in place of a transfer for the last fragment that is stored by now: found %t, %+v", found, transfer)
	}
}

// TestFileWaitAfter checks the peers that wait once a transfer has ended: its peer if data of the transfer was stored and all of it was valid, and if the transfer was ended as slow,
// and the peer that was to be requested in place of a transfer that was ended as slow, if there is no transfer for it.
func TestFileWaitAfter(t *testing.T) {
	const m, r, s = fragmentMissing, fragmentReading, fragmentStored
	const size = 9*testFragment + 100 // 10 fragments

	// A peer that waits when the transfer ends. The transfer read the fragment 3.
	other := &fileSource{requested: true}
	ended := func(stored, invalid, slow bool, replacement *fileSource) fileTransferEnd {
		run := &fileTransferRun{source: &fileSource{requested: true}, transfer: fileTransfer{first: 1, count: 8}, number: 3, slow: slow, replacement: replacement}
		return fileTransferEnd{run: run, stored: stored, invalid: invalid}
	}

	tests := []struct {
		name                  string
		stored, invalid, slow bool
		waits                 bool
	}{
		{"data stored", true, false, false, true},
		{"no data stored", false, false, false, false},
		{"data stored, then a fragment that is not valid", true, true, false, false},
		{"a fragment that is not valid", false, true, false, false},
		{"ended as slow, no data stored", false, false, true, true},
		{"ended as slow, data stored", true, false, true, true},
		{"ended as slow, data stored, then a fragment that is not valid", true, true, true, false},
	}

	for _, test := range tests {
		download := &fileDownload{fileSize: size, total: 10, proven: true, treeStored: true, fragments: []uint8{s, s, s, m, m, m, r, m, m, s}, missing: 5}
		end := ended(test.stored, test.invalid, test.slow, nil)

		expected := []*fileSource{other}
		if test.waits {
			expected = append(expected, end.run.source)
		}

		if waiting, _, instead := download.waitAfter(end, []*fileSource{other}); !slices.Equal(waiting, expected) || instead {
			t.Errorf("%s: %d peers wait, expected %d. A transfer in place of the one that ended: %t", test.name, len(waiting), len(expected), instead)
		}
	}

	// The peer that is requested in place of a transfer that was ended as slow does not wait.
	download := &fileDownload{fileSize: size, total: 10, proven: true, treeStored: true, fragments: []uint8{s, s, s, m, m, m, r, m, m, s}, missing: 5}
	better := &fileSource{stored: []protocol.ByteRange{{Offset: 0, Size: size}}}
	end := ended(false, false, true, better)

	if waiting, transfer, instead := download.waitAfter(end, []*fileSource{other}); !slices.Equal(waiting, []*fileSource{other, end.run.source}) || !instead || (transfer != fileTransfer{first: 3, count: 3}) {
		t.Errorf("peer that is requested in place of the transfer: %d peers wait, transfer in its place %t, %+v", len(waiting), instead, transfer)
	}

	// No fragment is missing that the peer stores and that no transfer reads: the peer waits again, after the peer of the transfer.
	download = &fileDownload{fileSize: size, total: 10, proven: true, treeStored: true, fragments: []uint8{s, s, s, s, s, s, r, s, s, s}, missing: 1}
	end = ended(true, false, true, better)

	if waiting, _, instead := download.waitAfter(end, []*fileSource{other}); !slices.Equal(waiting, []*fileSource{other, end.run.source, better}) || instead {
		t.Errorf("peer without a transfer in place of the one that ended: %d peers wait, transfer in its place %t", len(waiting), instead)
	}

	// A transfer that was ended as slow after a fragment that is not valid: its peer does not wait, the other peer does.
	end = ended(true, true, true, better)

	if waiting, _, instead := download.waitAfter(end, []*fileSource{other}); !slices.Equal(waiting, []*fileSource{other, better}) || instead {
		t.Errorf("transfer that was ended as slow with a fragment that is not valid: %d peers wait, transfer in its place %t", len(waiting), instead)
	}
}

// TestFragmentClaim checks that a fragment that is missing is marked as read by the transfer, which reads it from then on.
func TestFragmentClaim(t *testing.T) {
	const m, r, s = fragmentMissing, fragmentReading, fragmentStored

	download := &fileDownload{fragments: []uint8{s, r, m, m, s, r}, missing: 4}
	run := &fileTransferRun{number: 1}

	for _, number := range []uint64{4, 5} {
		if download.fragmentClaim(run, number) || run.number != 1 {
			t.Fatalf("fragment %d, which is stored or read by a transfer: the transfer reads the fragment %d", number, run.number)
		}
	}

	if !download.fragmentClaim(run, 2) || run.number != 2 || !slices.Equal(download.fragments, []uint8{s, r, r, m, s, r}) {
		t.Fatalf("fragment that is missing: the transfer reads the fragment %d, state of the fragments %v", run.number, download.fragments)
	}
}
