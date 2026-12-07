/*
File Name:  Transfer File_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// errTestOther stands for an error that a test does not name.
var errTestOther = errors.New("another error")

// testTransferWatch records the Transfer and the Get Block messages that a backend sends.
type testTransferWatch struct {
	sync.Mutex
	transfers []*protocol.MessageTransfer
	getBlocks []*protocol.MessageGetBlock
}

// testWatchTransfer records the Transfer and the Get Block messages that the backend sends from now on.
func testWatchTransfer(t *testing.T, backend *Backend) (watch *testTransferWatch) {
	watch = &testTransferWatch{}

	backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		watch.Lock()
		defer watch.Unlock()

		switch packet.Command {
		case protocol.CommandTransfer:
			if msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: *packet}); err != nil {
				t.Errorf("Transfer message sent: %v", err)
			} else {
				watch.transfers = append(watch.transfers, msg)
			}

		case protocol.CommandGetBlock:
			if msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *packet}); err != nil {
				t.Errorf("Get Block message sent: %v", err)
			} else {
				watch.getBlocks = append(watch.getBlocks, msg)
			}
		}
	}

	return watch
}

// take returns the Transfer and the Get Block messages sent since the last call.
func (watch *testTransferWatch) take() (transfers []*protocol.MessageTransfer, getBlocks []*protocol.MessageGetBlock) {
	watch.Lock()
	defer watch.Unlock()

	transfers, getBlocks = watch.transfers, watch.getBlocks
	watch.transfers, watch.getBlocks = nil, nil

	return transfers, getBlocks
}

// request waits for the next message sent and returns its Lite ID. It fails the test unless that is a request.
func (watch *testTransferWatch) request(t *testing.T, name string) (liteID protocol.LiteID) {
	t.Helper()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		transfers, getBlocks := watch.take()

		if len(transfers) == 1 && len(getBlocks) == 0 && transfers[0].Control == protocol.TransferControlRequestStart {
			return transfers[0].LiteID
		} else if len(transfers) == 0 && len(getBlocks) == 1 && getBlocks[0].Control == protocol.GetBlockControlRequestStart {
			return getBlocks[0].LiteID
		} else if len(transfers)+len(getBlocks) > 0 {
			t.Fatalf("%s: %d Transfer and %d Get Block messages sent, expected one request", name, len(transfers), len(getBlocks))
		}
	}

	t.Fatalf("%s: no request sent", name)
	return liteID
}

// expectTerminate fails the test unless the messages sent since the last call are count Terminate messages of the transfer: Transfer messages with the Lite ID and the hash if it is a file transfer,
// Get Block messages with the Lite ID and the public key of the blockchain otherwise. The count is 0 or 1. It waits up to a second for the one.
func (watch *testTransferWatch) expectTerminate(t *testing.T, name string, count int, v *VirtualPacketConn) {
	t.Helper()

	var transfers []*protocol.MessageTransfer
	var getBlocks []*protocol.MessageGetBlock

	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		transfersNew, getBlocksNew := watch.take()
		transfers, getBlocks = append(transfers, transfersNew...), append(getBlocks, getBlocksNew...)

		if len(transfers)+len(getBlocks) >= count || time.Now().After(deadline) {
			break
		}
	}

	if v.isFile {
		if len(transfers) != count || len(getBlocks) != 0 {
			t.Fatalf("%s: %d Transfer and %d Get Block messages sent, expected %d Transfer messages", name, len(transfers), len(getBlocks), count)
		} else if count == 1 && (transfers[0].Control != protocol.TransferControlTerminate || transfers[0].LiteID != v.liteID || !bytes.Equal(transfers[0].Hash, v.fileHash) || transfers[0].TransferProtocol != protocol.TransferProtocolPDT) {
			t.Fatalf("%s: Transfer message with control %d, Lite ID %s and hash %x sent. Expected Terminate with the Lite ID %s and the hash %x.", name, transfers[0].Control, transfers[0].LiteID, transfers[0].Hash, v.liteID, v.fileHash)
		}
	} else {
		if len(getBlocks) != count || len(transfers) != 0 {
			t.Fatalf("%s: %d Transfer and %d Get Block messages sent, expected %d Get Block messages", name, len(transfers), len(getBlocks), count)
		} else if count == 1 && (getBlocks[0].Control != protocol.GetBlockControlTerminate || getBlocks[0].LiteID != v.liteID || !getBlocks[0].BlockchainPublicKey.Equal(v.blockchainPublicKey) || getBlocks[0].TransferProtocol != protocol.TransferProtocolPDT) {
			t.Fatalf("%s: Get Block message with control %d, Lite ID %s and public key %x sent. Expected Terminate with the Lite ID %s and the public key %x.", name, getBlocks[0].Control, getBlocks[0].LiteID, getBlocks[0].BlockchainPublicKey, v.liteID, v.blockchainPublicKey)
		}
	}
}

// testTransferOf returns the transfer with the Lite ID at the backend. It waits up to 5 seconds for it.
func testTransferOf(t *testing.T, name string, backend *Backend, liteID protocol.LiteID) (v *VirtualPacketConn) {
	t.Helper()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if session := backend.networks.LiteRouter.LookupLiteID(liteID); session != nil {
			return session.Data.(*VirtualPacketConn)
		}
	}

	t.Fatalf("%s: no transfer with the Lite ID %s", name, liteID)
	return nil
}

// testTransferEnded fails the test unless the transfer ends within a second, with the reason. The transfer then does not count as running with its peer, and its Lite ID stays in use.
func testTransferEnded(t *testing.T, name string, v *VirtualPacketConn, reason int) {
	t.Helper()

	for deadline := time.Now().Add(time.Second); !v.IsTerminated(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the transfer did not end within a second", name)
		}
	}

	if v.GetTerminateReason() != reason {
		t.Fatalf("%s: the transfer ended with the reason %d, expected %d", name, v.GetTerminateReason(), reason)
	} else if count := atomic.LoadInt32(&v.Peer.transfers); count != 0 {
		t.Fatalf("%s: %d transfers are running with the peer after the transfer ended", name, count)
	} else if v.Peer.liteTransfer(v.liteID) != v {
		t.Fatalf("%s: the Lite ID is not in use after the transfer ended", name)
	}
}

// testFileNetwork is a peer A and a peer B on the loopback address, each in the peer list of the other and processing packets until the test ends. B stores a file of random data.
type testFileNetwork struct {
	backendA, backendB *Backend
	peerB              *PeerInfo // B in the peer list of A
	peerA              *PeerInfo // A in the peer list of B
	watchA, watchB     *testTransferWatch
	file, hash         []byte
}

// testFilePeers returns a peer A and a peer B that stores a file of the size. The blockchain of B has the height.
func testFilePeers(t *testing.T, size, height int) (network *testFileNetwork) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, height)

	network = &testFileNetwork{backendA: backendA, backendB: backendB, file: make([]byte, size)}
	network.peerB = testConnect(backendA, networkA, backendB, networkB)
	network.peerA = testConnect(backendB, networkB, backendA, networkA)
	network.watchA, network.watchB = testWatchTransfer(t, backendA), testWatchTransfer(t, backendB)

	var err error
	if backendB.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	rand.Read(network.file)
	if network.hash, _, err = backendB.UserWarehouse.CreateFile(bytes.NewReader(network.file)); err != nil {
		t.Fatal(err)
	}

	return network
}

// contact lets A request no bytes of the file from B. B has received a packet of A after it: a peer sends lite packets to a peer that it had contact with.
func (network *testFileNetwork) contact(t *testing.T) {
	testWait(t, "first request", 10*time.Second, func() {
		reader, _, _, _, err := network.peerB.FileTransferRequest(network.hash, 0, 0)
		if err != nil {
			t.Errorf("first request: %v", err)
			return
		}
		reader.Close()
	})

	// B ends the transfer when the acknowledgment of A arrives.
	for deadline := time.Now().Add(5 * time.Second); atomic.LoadInt32(&network.peerA.transfers) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("first request: the transfer did not end at the peer that serves")
		}
	}

	network.watchA.take()
}

// testRequestedTransfer returns a transfer as the backend of the peer requests it from the peer, under a new Lite ID. No request is sent.
func testRequestedTransfer(t *testing.T, peer *PeerInfo, isFile bool) (v *VirtualPacketConn) {
	v = newVirtualPacketConn(peer, isFile)
	v.receiver = pdt.NewReceiver(v.sendLite)

	session, err := peer.Backend.networks.LiteRouter.NewLiteID(peer.PublicKey, &peer.packetKeys, v, 10*time.Second, 30*time.Second, v.sequenceTerminate)
	if err != nil {
		t.Fatal(err)
	}
	v.liteID = session.ID

	t.Cleanup(func() { v.Terminate(TransferEndExpired) })

	return v
}

// testWait waits until the function returned, and fails the test if that takes longer than the timeout.
func testWait(t *testing.T, name string, timeout time.Duration, function func()) {
	t.Helper()
	done := make(chan struct{})

	go func() {
		function()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("%s: not returned within %s", name, timeout)
	}
}

// TestFileTransfer requests ranges of a file through the packet workers of two backends on the loopback address. The peer that stores the file answers each request with the size of the file, the offset
// and the size of the file data that follows: the data from the offset up to the limit or the end of the file, whichever comes first. A limit of 0 is answered with a size of 0.
// The transfer ends at both peers when the data is complete. The one message of each transfer is the request.
// A request with an offset at or beyond the end of the file is answered with Not available: the peer stores no file data at that offset.
func TestFileTransfer(t *testing.T) {
	network := testFilePeers(t, 300*1024+123, 0)
	size := uint64(len(network.file))

	for _, test := range []struct {
		name          string
		offset, limit uint64
		transferSize  uint64 // Expected
	}{
		{"entire file", 0, math.MaxUint64, size},
		{"limit of the file size", 0, size, size},
		{"limit above the file size", 0, size + 1, size},
		{"limit below the file size", 0, size - 1, size - 1},
		{"limit 0", 0, 0, 0},
		{"limit 0 at an offset", 1000, 0, 0},
		{"1 byte", 5, 1, 1},
		{"range", 100000, 50000, 50000},
		{"range that fills a data packet with the header", 777, 1179 - 24, 1179 - 24},
		{"range that reaches beyond the end", size - 10, 100, 10},
		{"last byte", size - 1, math.MaxUint64, 1},
		{"limit 0 at the last byte", size - 1, 0, 0},
	} {
		var reader io.ReadCloser
		var fileSize, transferSize uint64
		var transferA *VirtualPacketConn
		var data []byte
		var err, errRead error

		before := time.Now()

		testWait(t, test.name, 10*time.Second, func() {
			if reader, fileSize, transferSize, transferA, err = network.peerB.FileTransferRequest(network.hash, test.offset, test.limit); err == nil {
				data, errRead = io.ReadAll(reader)
			}
		})

		if err != nil || errRead != nil {
			t.Fatalf("%s: the request returned the error %v, reading the error %v", test.name, err, errRead)
		} else if fileSize != size || transferSize != test.transferSize {
			t.Fatalf("%s: file size %d and size of the file data %d, expected %d and %d", test.name, fileSize, transferSize, size, test.transferSize)
		} else if test.transferSize == 0 && len(data) != 0 || test.transferSize > 0 && !bytes.Equal(data, network.file[test.offset:test.offset+test.transferSize]) {
			t.Fatalf("%s: the %d bytes read are not the %d bytes of the file from the offset %d", test.name, len(data), test.transferSize, test.offset)
		} else if n, err := reader.Read(make([]byte, 10)); n != 0 || err != io.EOF {
			t.Fatalf("%s: Read after the last byte returned %d and the error %v, expected io.EOF", test.name, n, err)
		}

		// Both peers ended the transfer when the data was complete, before the reader is closed.
		transferB := testTransferOf(t, test.name, network.backendB, transferA.liteID)
		testTransferEnded(t, test.name+", peer that requested", transferA, TransferEndComplete)
		testTransferEnded(t, test.name+", peer that serves", transferB, TransferEndComplete)

		if err = reader.Close(); err != nil {
			t.Fatalf("%s: Close returned the error %v", test.name, err)
		} else if _, err = (transferReader{transferA}).Read(make([]byte, 10)); err != io.ErrClosedPipe {
			t.Fatalf("%s: reading the data of the transfer after Close returned the error %v, expected %v", test.name, err, io.ErrClosedPipe)
		}

		// The statistics: when the transfer started and ended, the size of its data, what the peer that serves the transfer knows of the request, and that all data is acknowledged and received.
		for _, transfer := range []*VirtualPacketConn{transferA, transferB} {
			if transfer.Started.Before(before) || transfer.Started.After(time.Now()) {
				t.Errorf("%s: the transfer started %s, the request was made after %s", test.name, transfer.Started, before)
			} else if ended := transfer.Ended(); ended.Before(transfer.Started) || ended.After(time.Now()) {
				t.Errorf("%s: the transfer ended %s, it started %s", test.name, ended, transfer.Started)
			} else if size, known := transfer.DataSize(); !known || size != 24+test.transferSize || transfer.BytesTransferred() != size {
				t.Errorf("%s: size of the data %d, known %t, and %d bytes transferred. Expected %d.", test.name, size, known, transfer.BytesTransferred(), 24+test.transferSize)
			}
		}

		statsA, statsB := transferA.Stats.(*FileTransferStats), transferB.Stats.(*FileTransferStats)
		if statsA.Direction != DirectionIn || statsA.FileSize != size || statsA.Offset != test.offset || statsA.Limit != test.limit || !bytes.Equal(statsA.Hash, network.hash) {
			t.Errorf("%s: statistics %+v of the peer that requested", test.name, statsA)
		} else if statsB.Direction != DirectionOut || statsB.FileSize != size || statsB.Offset != test.offset || statsB.Limit != test.transferSize || !bytes.Equal(statsB.Hash, network.hash) {
			t.Errorf("%s: statistics %+v of the peer that serves", test.name, statsB)
		}

		sender, isSender := transferB.SenderStats()
		receiver, isReceiver := transferA.ReceiverStats()
		_, isSenderA := transferA.SenderStats()
		_, isReceiverB := transferB.ReceiverStats()

		if !isSender || !isReceiver || isSenderA || isReceiverB {
			t.Errorf("%s: sender at the peer that serves %t, at the peer that requested %t; receiver at the peer that requested %t, at the peer that serves %t", test.name, isSender, isSenderA, isReceiver, isReceiverB)
		} else if sender.BytesAcknowledged != 24+test.transferSize || receiver.BytesReceived != 24+test.transferSize || sender.PacketsSent == 0 || receiver.PacketsReceived == 0 || receiver.AcksSent == 0 {
			t.Errorf("%s: %d bytes acknowledged and %d received, expected %d. Sender %+v, receiver %+v.", test.name, sender.BytesAcknowledged, receiver.BytesReceived, 24+test.transferSize, sender, receiver)
		}

		// The peer that requested sent the request, the other peer no message.
		network.watchA.request(t, test.name)
		network.watchA.expectTerminate(t, test.name+", peer that requested", 0, transferA)
		network.watchB.expectTerminate(t, test.name+", peer that serves", 0, transferB)
	}
}

// testNotAvailable requests file data from peer B and fails the test unless B answers Not available: the request returns that error, and B sent one Transfer message with that control and the Lite ID of the request.
func (network *testFileNetwork) testNotAvailable(t *testing.T, name string, hash []byte, offset, limit uint64) {
	t.Helper()

	var err error
	testWait(t, name, 10*time.Second, func() {
		_, _, _, _, err = network.peerB.FileTransferRequest(hash, offset, limit)
	})
	if err != errTransferNotAvailable {
		t.Fatalf("%s: the request returned the error %v, expected %v", name, err, errTransferNotAvailable)
	}

	liteID := network.watchA.request(t, name)
	if transfers, getBlocks := network.watchB.take(); len(transfers) != 1 || len(getBlocks) != 0 || transfers[0].Control != protocol.TransferControlNotAvailable || transfers[0].LiteID != liteID || !bytes.Equal(transfers[0].Hash, hash) {
		t.Fatalf("%s: %d Transfer and %d Get Block messages sent by the peer that serves, expected one Transfer message with Not available", name, len(transfers), len(getBlocks))
	}
}

// TestFileTransferNotAvailable checks the requests that a peer answers with Not available: it stores no file data at the offset of the request.
func TestFileTransferNotAvailable(t *testing.T) {
	network := testFilePeers(t, 5000, 0)
	size := uint64(len(network.file))

	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)
	empty := testFile(t, network.backendB, 0)

	for _, test := range []struct {
		name          string
		hash          []byte
		offset, limit uint64
	}{
		{"offset at the end", network.hash, size, 10},
		{"offset at the end, limit 0", network.hash, size, 0},
		{"offset beyond the end", network.hash, size + 1000, 10},
		{"largest offset and limit", network.hash, math.MaxUint64, math.MaxUint64},
		{"file that is not stored", unknown, 0, 10},
		{"file without data", empty, 0, 10},
		{"file without data, limit 0", empty, 0, 0},
	} {
		network.testNotAvailable(t, test.name, test.hash, test.offset, test.limit)
	}
}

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

// testHashTree returns the hash of the file and its encoded hash tree.
func testHashTree(t *testing.T, file []byte) (hash, tree []byte) {
	t.Helper()

	buffer := &testTreeBuffer{}
	hash, err := hashtree.Create(buffer, bytes.NewReader(file), uint64(len(file)))
	if err != nil {
		t.Fatal(err)
	}

	return hash, buffer.data
}

// testFragments stores the hash tree of the file in the warehouse and the fragments of the file with the numbers, as they are received from another peer. It returns the hash of the file.
func testFragments(t *testing.T, wh *warehouse.Warehouse, file []byte, fragments ...int) (hash []byte) {
	t.Helper()

	hash, tree := testHashTree(t, file)
	size := uint64(len(file))

	if len(tree) > 0 {
		if complete, status, err := wh.WriteHashTree(hash, size, 0, tree); status != warehouse.StatusOK || !complete {
			t.Fatalf("writing the hash tree: status %d, complete %t: %v", status, complete, err)
		}
	}

	for _, number := range fragments {
		offset := uint64(number) * hashtree.FragmentSize
		if _, status, err := wh.WriteFragment(hash, size, offset, file[offset:min(offset+hashtree.FragmentSize, size)]); status != warehouse.StatusOK {
			t.Fatalf("writing the fragment %d: status %d: %v", number, status, err)
		}
	}

	return hash
}

// TestFileTransferFragments requests data of a file that a peer stores fragments of. The peer answers with the file data that it stores from the offset on without a gap, at most the limit,
// and with Not available if it stores no file data at the offset. The header states the size of the file. Once the fragments cover the file, the peer serves the whole file.
func TestFileTransferFragments(t *testing.T) {
	network := testFilePeers(t, 1000, 0)
	wh := network.backendB.UserWarehouse

	const fragment = hashtree.FragmentSize

	// A second file of 5 fragments, the last one 300 bytes shorter, of which B stores the fragments 1 and 3.
	file := make([]byte, 5*fragment-300)
	rand.Read(file)
	size := uint64(len(file))
	hash := testFragments(t, wh, file, 1, 3)

	write := func(number uint64, expectComplete bool) {
		t.Helper()

		if complete, status, err := wh.WriteFragment(hash, size, number*fragment, file[number*fragment:min((number+1)*fragment, size)]); status != warehouse.StatusOK || complete != expectComplete {
			t.Fatalf("writing the fragment %d: status %d, complete %t: %v", number, status, complete, err)
		}
	}

	// request returns the data that B sends for the request.
	request := func(name string, offset, limit, expected uint64) {
		t.Helper()

		var reader io.ReadCloser
		var fileSize, transferSize uint64
		var data []byte
		var err, errRead error

		testWait(t, name, 10*time.Second, func() {
			if reader, fileSize, transferSize, _, err = network.peerB.FileTransferRequest(hash, offset, limit); err == nil {
				data, errRead = io.ReadAll(reader)
				reader.Close()
			}
		})

		if err != nil || errRead != nil {
			t.Fatalf("%s: the request returned the error %v, reading the error %v", name, err, errRead)
		} else if fileSize != size || transferSize != expected {
			t.Fatalf("%s: file size %d and size of the file data %d, expected %d and %d", name, fileSize, transferSize, size, expected)
		} else if !bytes.Equal(data, file[offset:offset+expected]) {
			t.Fatalf("%s: the %d bytes read are not the %d bytes of the file from the offset %d", name, len(data), expected, offset)
		}

		network.watchA.take()
	}

	request("start of fragment 1", fragment, math.MaxUint64, fragment)
	request("start of fragment 1, limit of its size", fragment, fragment, fragment)
	request("start of fragment 1, limit above its size", fragment, fragment+1, fragment)
	request("start of fragment 1, limit below its size", fragment, fragment-1, fragment-1)
	request("within fragment 1", fragment+2500, 100, 100)
	request("within fragment 1 to its end", fragment+2500, 2*fragment, fragment-2500)
	request("last byte of fragment 1", 2*fragment-1, 10, 1)
	request("limit 0", fragment+3000, 0, 0)
	request("fragment 3", 3*fragment, math.MaxUint64, fragment)
	request("last byte of fragment 3", 4*fragment-1, math.MaxUint64, 1)

	for _, test := range []struct {
		name          string
		offset, limit uint64
	}{
		{"start of the file", 0, math.MaxUint64},
		{"byte before fragment 1", fragment - 1, 10},
		{"byte after fragment 1", 2 * fragment, 10},
		{"within fragment 2", 2*fragment + 100000, 10},
		{"byte after fragment 3", 4 * fragment, 10},
		{"end of the file", size, 10},
	} {
		network.testNotAvailable(t, test.name, hash, test.offset, test.limit)
	}

	// What B answers to a request for stored data: the two fragments.
	if _, _, files, err := network.peerB.SwarmRequestStored(network.backendB.peerPublicKey, nil, testWholeFiles(hash, network.hash)); err != nil || !testFilesEqual(files, [][]protocol.ByteRange{{{Offset: fragment, Size: fragment}, {Offset: 3 * fragment, Size: fragment}}, {{Offset: 0, Size: 1000}}}) {
		t.Fatalf("request for stored data: files %v: %v", files, err)
	}

	// The fragment between the two: the data is served across the three.
	write(2, false)
	request("across fragments that touch", fragment+4000, math.MaxUint64, 3*fragment-4000)

	// The other fragments: the file is stored whole and served from its start.
	write(4, false)
	request("last fragment", 4*fragment+10, math.MaxUint64, fragment-310)
	write(0, true)

	if _, fileSize, status, _ := wh.FileExists(hash); status != warehouse.StatusOK || fileSize != size {
		t.Fatalf("the file is not stored whole after its last fragment: status %d", status)
	}

	request("whole file", 0, math.MaxUint64, size)
	request("range of the whole file", 150000, 600000, 600000)
}

// TestFileTransferClose checks that a peer that closes the reader of a file transfer before the data is complete ends the transfer: it sends Terminate with the Lite ID, which ends the transfer at the other peer.
// The file is larger than what the peer that requested holds for the reader, so the data is not complete when 100 KB of it are read.
func TestFileTransferClose(t *testing.T) {
	network := testFilePeers(t, 3*1024*1024, 0)

	var reader io.ReadCloser
	var transferA *VirtualPacketConn
	var err error
	data := make([]byte, 100*1024)

	testWait(t, "request", 10*time.Second, func() {
		if reader, _, _, transferA, err = network.peerB.FileTransferRequest(network.hash, 0, math.MaxUint64); err == nil {
			_, err = io.ReadFull(reader, data)
		}
	})

	if err != nil || !bytes.Equal(data, network.file[:len(data)]) {
		t.Fatalf("the first 100 KB are not read: %v", err)
	}

	network.watchA.request(t, "request")
	transferB := testTransferOf(t, "request", network.backendB, transferA.liteID)

	if transferA.IsTerminated() || transferB.IsTerminated() {
		t.Fatalf("the transfer ended before the reader is closed: at the peer that requested %t, at the peer that serves %t", transferA.IsTerminated(), transferB.IsTerminated())
	} else if !transferA.Ended().IsZero() || !transferB.Ended().IsZero() {
		t.Fatalf("the transfer has the end time %s at the peer that requested and %s at the peer that serves before the reader is closed", transferA.Ended(), transferB.Ended())
	}

	// Both peers know the size of the data. The peer that requested received at least the header and the bytes read, and a part of the data is acknowledged at the peer that serves.
	for _, transfer := range []*VirtualPacketConn{transferA, transferB} {
		if size, known := transfer.DataSize(); !known || size != 24+uint64(len(network.file)) || transfer.BytesTransferred() == 0 || transfer.BytesTransferred() >= size {
			t.Fatalf("size of the data %d, known %t, and %d bytes transferred. Expected the size %d and a part of it transferred.", size, known, transfer.BytesTransferred(), 24+len(network.file))
		}
	}
	if transferred := transferA.BytesTransferred(); transferred < 24+uint64(len(data)) {
		t.Fatalf("%d bytes transferred at the peer that requested, expected at least the header and the %d bytes read", transferred, len(data))
	}

	if err = reader.Close(); err != nil {
		t.Fatalf("Close returned the error %v", err)
	}

	network.watchA.expectTerminate(t, "peer that requested", 1, transferA)
	testTransferEnded(t, "peer that requested", transferA, TransferEndLocal)
	testTransferEnded(t, "peer that serves", transferB, TransferEndTerminate)

	if n, err := reader.Read(data); n != 0 || err != io.ErrClosedPipe {
		t.Errorf("Read after Close returned %d and the error %v, expected %v", n, err, io.ErrClosedPipe)
	}

	// A second Close sends nothing, and the peer that serves answers Terminate with no message.
	reader.Close()
	time.Sleep(100 * time.Millisecond)
	network.watchA.expectTerminate(t, "second Close", 0, transferA)
	network.watchB.expectTerminate(t, "peer that serves", 0, transferB)

	if sender, _ := transferB.SenderStats(); sender.BytesAcknowledged >= uint64(len(network.file)) {
		t.Errorf("%d bytes of %d are acknowledged at the peer that serves", sender.BytesAcknowledged, len(network.file))
	}
}

// TestFileTransferReadError checks a peer that cannot read file data to the end of the size it stated: it ends the transfer with Terminate. The other peer reads an error, and no end of the data.
// The peer stores fragments of a file, and the file with the data of its fragments is shorter than those. They are larger than what the peer that requested holds for the reader,
// so the header is read before the other peer reaches the end of the data.
func TestFileTransferReadError(t *testing.T) {
	network := testFilePeers(t, 3*1024*1024, 0)
	network.contact(t)
	size := uint64(len(network.file))

	unknown := make([]byte, protocol.HashSize)
	rand.Read(unknown)

	// short stores the data of the file as the first 12 fragments of a file that has one byte more, and cuts the data stored by the count of bytes.
	short := func(cut int64) (hash []byte) {
		hash = testFragments(t, network.backendB.UserWarehouse, append(bytes.Clone(network.file), byte(cut)), 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)

		if err := os.Truncate(filepath.Join(network.backendB.UserWarehouse.Directory, "_Fragments", hex.EncodeToString(hash)), int64(size)-cut); err != nil {
			t.Fatal(err)
		}

		return hash
	}

	for _, test := range []struct {
		name     string
		hash     []byte
		fileSize uint64 // The size of the file
		header   bool   // Whether the header arrives
	}{
		{"data that is 5000 bytes shorter", short(5000), size + 1, true},
		{"data that is 1 byte shorter", short(1), size + 1, true},
		{"file that is not there", unknown, size + 1, false},
	} {
		transferA := testRequestedTransfer(t, network.peerB, true)

		done := make(chan error, 1)
		go func() {
			done <- network.peerA.startFileTransfer(test.hash, false, test.fileSize, 0, size, transferA.liteID)
		}()

		var reader *fileTransferReader
		var fileSize uint64
		var data []byte
		var err, errRead error

		testWait(t, test.name, 10*time.Second, func() {
			if reader, fileSize, err = transferA.readFileHeader(0, size); err == nil {
				data, errRead = io.ReadAll(reader)
			}
		})

		if test.header {
			if err != nil || fileSize != test.fileSize || reader.remaining+uint64(len(data)) != size {
				t.Fatalf("%s: header with the file size %d read with the error %v", test.name, fileSize, err)
			} else if errRead != errTransferTerminate || !bytes.Equal(data, network.file[:len(data)]) {
				t.Fatalf("%s: %d bytes read with the error %v, expected the error %v", test.name, len(data), errRead, errTransferTerminate)
			}
		} else if err != errTransferTerminate {
			t.Fatalf("%s: the header is read with the error %v, expected %v", test.name, err, errTransferTerminate)
		}

		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s: the peer that serves returned no error", test.name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the peer that serves did not return", test.name)
		}

		transferB := testTransferOf(t, test.name, network.backendB, transferA.liteID)
		network.watchB.expectTerminate(t, test.name+", peer that serves", 1, transferB)
		network.watchA.expectTerminate(t, test.name+", peer that requested", 0, transferA)
		testTransferEnded(t, test.name+", peer that serves", transferB, TransferEndLocal)
		testTransferEnded(t, test.name+", peer that requested", transferA, TransferEndTerminate)
	}
}

// testTransferServer is a peer on a socket that answers the transfer that a backend requests from it with the data packets of the test.
type testTransferServer struct {
	t       *testing.T
	backend *Backend
	network *Network
	peer    *PeerInfo // The peer in the peer list of the backend
	keyPair *protocol.KeyPair
	socket  *net.UDPConn
	watch   *testTransferWatch
}

// testTransferServerNew returns a backend on the loopback address and a peer on a socket in its peer list.
func testTransferServerNew(t *testing.T) (server *testTransferServer) {
	testRootPeers(t)

	server = &testTransferServer{t: t}
	server.backend, server.network = testBackendLive(t, 0)

	var privateKey ed25519.PrivateKey
	server.peer, privateKey, server.socket = testPeerSocket(t, server.backend, server.network)
	server.keyPair = testKeyPair(t, privateKey)
	server.watch = testWatchTransfer(t, server.backend)

	return server
}

// send sends the data packets to the backend in lite packets with the Lite ID.
func (server *testTransferServer) send(liteID protocol.LiteID, packets ...[]byte) {
	server.t.Helper()

	for _, packet := range packets {
		raw, err := protocol.PacketLiteEncrypt(server.keyPair, server.backend.peerPublicKey, liteID, packet, nil)
		if err != nil {
			server.t.Fatal(err)
		}
		if _, err = server.socket.WriteToUDP(raw, server.network.address); err != nil {
			server.t.Fatal(err)
		}
	}
}

// readAck reads the packets that the backend sent to the socket until one is an acknowledgment packet with the Lite ID whose highest packet number is the given one. It fails the test if none arrives within a second.
func (server *testTransferServer) readAck(name string, liteID protocol.LiteID, highest uint64) {
	server.t.Helper()
	buffer := make([]byte, maxPacketSize)
	server.socket.SetReadDeadline(time.Now().Add(time.Second))

	for {
		length, _, err := server.socket.ReadFromUDP(buffer)
		if err != nil {
			server.t.Fatalf("%s: no acknowledgment packet with the highest packet number %d received", name, highest)
		}

		if id, data, err := protocol.PacketLiteDecrypt(buffer[:length], server.keyPair, server.backend.peerPublicKey, nil); err == nil && id == liteID {
			if ack, err := pdt.DecodeAck(data); err != nil {
				server.t.Fatalf("%s: lite packet that is no acknowledgment packet: %v", name, err)
			} else if ack.Ranges[0].Last == highest {
				return
			}
		}
	}
}

// testFileHeader returns the header of a file transfer, followed by the data.
func testFileHeader(fileSize, offset, transferSize uint64, data []byte) []byte {
	var buffer bytes.Buffer
	protocol.FileTransferWriteHeader(&buffer, fileSize, offset, transferSize)
	buffer.Write(data)
	return buffer.Bytes()
}

// TestFileTransferHeader checks what the peer that requests a file transfer does with the data it receives. The request is for 500 bytes at the offset 1000.
// The offset of the header has to be the one of the request and the size of the file data at most the limit, and the data of the transfer has to end with the file data.
// Otherwise the request or the reading returns an error. Terminate is sent if the data of the transfer is not complete then.
func TestFileTransferHeader(t *testing.T) {
	server := testTransferServerNew(t)

	fileData := make([]byte, 600)
	rand.Read(fileData)
	hash := make([]byte, protocol.HashSize)
	rand.Read(hash)

	const offset, limit = 1000, 500

	// packet returns the data packet with the packet number 0 that carries the bytes at the offset 0.
	packet := func(last bool, data []byte) []byte { return pdt.EncodeData(last, 0, 0, data) }

	for _, test := range []struct {
		name         string
		packets      [][]byte // The data packets of the answer
		later        [][]byte // Data packets that follow 200 ms later
		errRequest   bool     // Whether the request returns an error
		errRead      error    // The error that reading returns. errTestOther stands for an error that is none of the others.
		fileSize     uint64   // The file size that the request returns
		transferSize uint64   // The size of the file data that the request returns
		read         int      // The count of bytes of file data read
		terminate    int      // The count of Terminate messages sent
		reason       int      // The reason the transfer ended with
	}{
		{name: "header and file data", packets: [][]byte{packet(true, testFileHeader(5000, offset, 500, fileData[:500]))}, fileSize: 5000, transferSize: 500, read: 500, reason: TransferEndComplete},
		{name: "header in two data packets", packets: [][]byte{packet(false, testFileHeader(5000, offset, 500, nil)[:12]), pdt.EncodeData(true, 1, 12, testFileHeader(5000, offset, 500, fileData[:500])[12:])}, fileSize: 5000, transferSize: 500, read: 500, reason: TransferEndComplete},
		{name: "file data up to the end of the file", packets: [][]byte{packet(true, testFileHeader(1200, offset, 200, fileData[:200]))}, fileSize: 1200, transferSize: 200, read: 200, reason: TransferEndComplete},
		{name: "no file data", packets: [][]byte{packet(true, testFileHeader(700, offset, 0, nil))}, fileSize: 700, transferSize: 0, read: 0, reason: TransferEndComplete},
		{name: "end of the data in a later data packet", packets: [][]byte{packet(false, testFileHeader(5000, offset, 500, fileData[:500]))}, later: [][]byte{pdt.EncodeData(true, 1, 524, nil)}, fileSize: 5000, transferSize: 500, read: 500, reason: TransferEndComplete},

		{name: "another offset", packets: [][]byte{packet(false, testFileHeader(5000, offset-1, 500, fileData[:500]))}, errRequest: true, terminate: 1, reason: TransferEndLocal},
		{name: "another offset, data complete", packets: [][]byte{packet(true, testFileHeader(5000, offset+1, 500, fileData[:500]))}, errRequest: true, reason: TransferEndComplete},
		{name: "size of the file data above the limit", packets: [][]byte{packet(false, testFileHeader(5000, offset, 501, fileData[:501]))}, errRequest: true, terminate: 1, reason: TransferEndLocal},
		{name: "header of 23 bytes", packets: [][]byte{packet(true, testFileHeader(5000, offset, 500, nil)[:23])}, errRequest: true, reason: TransferEndComplete},
		{name: "no data", packets: [][]byte{packet(true, nil)}, errRequest: true, reason: TransferEndComplete},

		{name: "data ends before the size of the file data", packets: [][]byte{packet(true, testFileHeader(5000, offset, 500, fileData[:499]))}, errRead: errTestOther, fileSize: 5000, transferSize: 500, read: 499, reason: TransferEndComplete},
		{name: "data ends with the header", packets: [][]byte{packet(true, testFileHeader(5000, offset, 500, nil))}, errRead: errTestOther, fileSize: 5000, transferSize: 500, read: 0, reason: TransferEndComplete},
		{name: "data after the file data", packets: [][]byte{packet(false, testFileHeader(5000, offset, 500, fileData[:501]))}, errRead: errTransferDataAfterEnd, fileSize: 5000, transferSize: 500, read: 500, terminate: 1, reason: TransferEndLocal},
		{name: "data after the file data, data complete", packets: [][]byte{packet(true, testFileHeader(5000, offset, 500, fileData[:501]))}, errRead: errTransferDataAfterEnd, fileSize: 5000, transferSize: 500, read: 500, reason: TransferEndComplete},
		{name: "data after no file data", packets: [][]byte{packet(false, testFileHeader(5000, offset, 0, fileData[:1]))}, errRead: errTransferDataAfterEnd, fileSize: 5000, transferSize: 0, read: 0, terminate: 1, reason: TransferEndLocal},
	} {
		var reader io.ReadCloser
		var fileSize, transferSize uint64
		var transfer *VirtualPacketConn
		var data []byte
		var err, errRead error
		done := make(chan struct{})

		go func() {
			defer close(done)

			if reader, fileSize, transferSize, transfer, err = server.peer.FileTransferRequest(hash, offset, limit); err == nil {
				data, errRead = io.ReadAll(reader)
			}
		}()

		liteID := server.watch.request(t, test.name)
		server.send(liteID, test.packets...)

		// The last byte of the file data is not returned before the end of the data of the transfer is read.
		if test.later != nil {
			select {
			case <-done:
				t.Fatalf("%s: the file data is read before the data of the transfer ended", test.name)
			case <-time.After(200 * time.Millisecond):
			}
			server.send(liteID, test.later...)
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the request did not return", test.name)
		}

		transferOf := testTransferOf(t, test.name, server.backend, liteID)
		transferOf.fileHash = hash

		if (err != nil) != test.errRequest {
			t.Fatalf("%s: the request returned the error %v", test.name, err)
		} else if err != nil && (reader != nil || transfer != nil) {
			t.Fatalf("%s: the request returned an error and a reader", test.name)
		} else if err == nil {
			if transfer != transferOf || fileSize != test.fileSize || transferSize != test.transferSize {
				t.Fatalf("%s: file size %d and size of the file data %d, expected %d and %d", test.name, fileSize, transferSize, test.fileSize, test.transferSize)
			} else if errRead != test.errRead && !(test.errRead == errTestOther && errRead != nil && errRead != errTransferDataAfterEnd) {
				t.Fatalf("%s: reading returned the error %v, expected %v", test.name, errRead, test.errRead)
			} else if !bytes.Equal(data, fileData[:test.read]) {
				t.Fatalf("%s: the %d bytes read are not the %d bytes of file data expected", test.name, len(data), test.read)
			}

			// A Read after the end returns the same error, or io.EOF.
			expected := errRead
			if expected == nil {
				expected = io.EOF
			}
			if n, errAgain := reader.Read(make([]byte, 10)); n != 0 || errAgain != expected {
				t.Fatalf("%s: Read after the end returned %d and the error %v, expected %v", test.name, n, errAgain, expected)
			}

			reader.Close()
		}

		server.watch.expectTerminate(t, test.name, test.terminate, transferOf)
		testTransferEnded(t, test.name, transferOf, test.reason)
	}
}

// TestTransferProtocol checks that a request for a file with a transfer protocol other than PDT starts no transfer, and that one with PDT does.
func TestTransferProtocol(t *testing.T) {
	network := testFilePeers(t, 1000, 0)
	router := network.backendB.networks.LiteRouter

	var liteIDOther, liteIDPDT protocol.LiteID
	rand.Read(liteIDOther[:])
	rand.Read(liteIDPDT[:])

	for _, request := range []struct {
		transferProtocol uint8
		liteID           protocol.LiteID
	}{{1, liteIDOther}, {protocol.TransferProtocolPDT, liteIDPDT}} {
		raw, err := protocol.EncodeTransfer(protocol.TransferControlRequestStart, request.transferProtocol, network.hash, request.liteID, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := protocol.DecodeTransfer(&protocol.MessageRaw{PacketRaw: protocol.PacketRaw{Payload: raw}})
		if err != nil {
			t.Fatal(err)
		}

		network.peerA.cmdTransfer(msg, nil)
	}

	testTransferOf(t, "transfer protocol PDT", network.backendB, liteIDPDT).Terminate(TransferEndExpired)

	if router.LookupLiteID(liteIDOther) != nil {
		t.Errorf("transfer protocol 1: transfer started")
	}
	if transfers, _ := network.watchB.take(); len(transfers) != 0 {
		t.Errorf("%d Transfer messages sent, expected none", len(transfers))
	}
}

// TestTransferLiteIDInUse checks that a peer starts no transfer under a Lite ID that it has in use: starting one returns an error at once.
// The transfer that has the Lite ID runs on, and no other transfer counts as running with the peer.
func TestTransferLiteIDInUse(t *testing.T) {
	network := testFilePeers(t, 1000, 0)
	key := network.backendB.peerPublicKey

	inUse := testRequestedTransfer(t, network.peerA, true)
	read := func(blockNumber uint64) (raw []byte, found bool) { return testBlockData(0, 300), true }

	for _, test := range []struct {
		name  string
		start func() error
	}{
		{"file transfer", func() error {
			return network.peerA.startFileTransfer(network.hash, false, 1000, 0, 1000, inUse.liteID)
		}},
		{"block transfer", func() error {
			return network.peerA.startBlockTransfer(key, testRanges(0, 1), read, testRanges(0, 1), inUse.liteID)
		}},
	} {
		var err error
		testWait(t, test.name, 5*time.Second, func() { err = test.start() })

		if err == nil {
			t.Fatalf("%s: no error returned", test.name)
		} else if count := atomic.LoadInt32(&network.peerA.transfers); count != 1 {
			t.Fatalf("%s: %d transfers are running with the peer, expected 1", test.name, count)
		} else if network.peerA.liteTransfer(inUse.liteID) != inUse || inUse.IsTerminated() {
			t.Fatalf("%s: the transfer that has the Lite ID did not stay", test.name)
		}
	}
}

// TestTransferReaderEnd checks the end of a transfer at the peer that requested it, where the reader ends it.
// A transfer whose data is complete ends as complete and without Terminate, whatever the reader does after it. A transfer that ends while the reader waits for the end of the data returns its error to the reader.
func TestTransferReaderEnd(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)
	watch := testWatchTransfer(t, backend)

	fileData := make([]byte, 500)
	rand.Read(fileData)

	// The data is complete at the receiver, and the transfer was not told so: the reader is first.
	for _, test := range []struct {
		name string
		end  func(v *VirtualPacketConn) // What the reader does
	}{
		{"reader closed", func(v *VirtualPacketConn) { transferReader{v}.Close() }},
		{"header with another offset", func(v *VirtualPacketConn) {
			if _, _, err := v.readFileHeader(1, 500); err == nil {
				t.Errorf("header with another offset: no error returned")
			}
		}},
		{"data after the end", func(v *VirtualPacketConn) {
			if err := (transferReader{v}).readEnd(); err != errTransferDataAfterEnd {
				t.Errorf("data after the end: the error %v returned, expected %v", err, errTransferDataAfterEnd)
			}
		}},
	} {
		transfer := testRequestedTransfer(t, peer, true)

		if err := transfer.receiver.ReceiveData(pdt.EncodeData(true, 0, 0, testFileHeader(5000, 0, 500, fileData))); err != nil {
			t.Fatal(err)
		}

		test.end(transfer)

		watch.expectTerminate(t, test.name, 0, transfer)
		testTransferEnded(t, test.name, transfer, TransferEndComplete)
	}

	// All file data is read and the data of the transfer has not ended. The other peer ends the transfer.
	transfer := testRequestedTransfer(t, peer, true)
	transfer.receiveData(pdt.EncodeData(false, 0, 0, testFileHeader(5000, 0, 500, fileData)))

	reader, _, err := transfer.readFileHeader(0, 500)
	if err != nil {
		t.Fatal(err)
	}

	var data []byte
	done := make(chan struct{})
	go func() {
		data, err = io.ReadAll(reader)
		close(done)
	}()

	select {
	case <-done:
		t.Fatalf("the file data is read before the data of the transfer ended")
	case <-time.After(200 * time.Millisecond):
	}

	transfer.Terminate(TransferEndTerminate)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("reading did not return when the transfer ended")
	}

	if err != errTransferTerminate || !bytes.Equal(data, fileData) {
		t.Fatalf("%d bytes read with the error %v, expected %d and the error %v", len(data), err, len(fileData), errTransferTerminate)
	} else if n, err := reader.Read(make([]byte, 10)); n != 0 || err != errTransferTerminate {
		t.Fatalf("Read after the error returned %d and the error %v, expected %v", n, err, errTransferTerminate)
	}

	watch.expectTerminate(t, "transfer ended by the other peer", 0, transfer)
	testTransferEnded(t, "transfer ended by the other peer", transfer, TransferEndTerminate)
}

// TestTransferLateData checks that the peer that requested a transfer acknowledges a data packet that arrives after the data is complete and after the reader is closed.
// It does so until its Lite ID expires: the transfer has ended and does not count as running with the peer.
func TestTransferLateData(t *testing.T) {
	server := testTransferServerNew(t)

	hash := make([]byte, protocol.HashSize)
	rand.Read(hash)

	var reader io.ReadCloser
	var transfer *VirtualPacketConn
	var err error
	done := make(chan struct{})

	go func() {
		defer close(done)

		if reader, _, _, transfer, err = server.peer.FileTransferRequest(hash, 0, 100); err == nil {
			_, err = io.ReadAll(reader)
		}
	}()

	liteID := server.watch.request(t, "request")
	server.send(liteID, pdt.EncodeData(true, 0, 0, testFileHeader(100, 0, 100, make([]byte, 100))))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("the request did not return")
	}

	if err != nil {
		t.Fatalf("the request returned the error %v", err)
	}

	server.readAck("data complete", liteID, 0)
	testTransferEnded(t, "data complete", transfer, TransferEndComplete)

	server.send(liteID, pdt.EncodeData(true, 7, 0, testFileHeader(100, 0, 100, make([]byte, 100))))
	server.readAck("data packet after the data is complete", liteID, 7)

	reader.Close()

	server.send(liteID, pdt.EncodeData(false, 9, 5000, make([]byte, 100)))
	server.readAck("data packet after the reader is closed", liteID, 9)

	server.watch.expectTerminate(t, "after the data is complete", 0, transfer)
}

// TestTransferInvalidData checks that the peer that requested a transfer ends it with Terminate when a data packet lies beyond the end of the data.
// The peer that serves a transfer ends it with Terminate when an acknowledgment packet lists a packet number that it has not sent.
func TestTransferInvalidData(t *testing.T) {
	server := testTransferServerNew(t)

	// The peer requested the transfer.
	hash := make([]byte, protocol.HashSize)
	rand.Read(hash)

	var err error
	done := make(chan struct{})

	go func() {
		defer close(done)
		_, _, _, _, err = server.peer.FileTransferRequest(hash, 0, 100)
	}()

	liteID := server.watch.request(t, "data beyond the end")
	server.send(liteID, pdt.EncodeData(true, 0, 10, make([]byte, 5)), pdt.EncodeData(false, 1, 15, make([]byte, 1)))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("data beyond the end: the request did not return")
	}

	transfer := testTransferOf(t, "data beyond the end", server.backend, liteID)
	transfer.fileHash = hash

	if err == nil {
		t.Fatalf("data beyond the end: the request returned no error")
	}
	server.watch.expectTerminate(t, "data beyond the end", 1, transfer)
	testTransferEnded(t, "data beyond the end", transfer, TransferEndLocal)

	// The same data packets while nothing reads the data of the transfer.
	transfer = testRequestedTransfer(t, server.peer, true)
	transfer.fileHash = hash
	transfer.receiveData(pdt.EncodeData(true, 0, 10, make([]byte, 5)))
	server.watch.expectTerminate(t, "data packet with the LAST flag", 0, transfer)
	transfer.receiveData(pdt.EncodeData(false, 1, 15, make([]byte, 1)))
	server.watch.expectTerminate(t, "data beyond the end, no reader", 1, transfer)
	testTransferEnded(t, "data beyond the end, no reader", transfer, TransferEndLocal)

	// The peer serves the transfer: it stores a file of 3000 bytes and sends it in 3 data packets.
	if server.backend.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	file := make([]byte, 3000)
	rand.Read(file)
	if hash, _, err = server.backend.UserWarehouse.CreateFile(bytes.NewReader(file)); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name      string
		ranges    []pdt.Range
		terminate int
		reason    int
	}{
		{"all data packets acknowledged", []pdt.Range{{First: 0, Last: 2}}, 0, TransferEndComplete},
		{"packet number that was not sent", []pdt.Range{{First: 0, Last: 3}}, 1, TransferEndLocal},
	} {
		rand.Read(liteID[:])

		done := make(chan error, 1)
		go func() {
			done <- server.peer.startFileTransfer(hash, false, uint64(len(file)), 0, uint64(len(file)), liteID)
		}()

		transfer = testTransferOf(t, test.name, server.backend, liteID)

		// The acknowledgment packet is sent when the 3 data packets have arrived.
		buffer := make([]byte, maxPacketSize)
		server.socket.SetReadDeadline(time.Now().Add(5 * time.Second))

		for received := 0; received < 3; {
			length, _, err := server.socket.ReadFromUDP(buffer)
			if err != nil {
				t.Fatalf("%s: %d data packets received, expected 3", test.name, received)
			}
			if id, _, err := protocol.PacketLiteDecrypt(buffer[:length], server.keyPair, server.backend.peerPublicKey, nil); err == nil && id == liteID {
				received++
			}
		}

		ack, err := pdt.EncodeAck(0, test.ranges)
		if err != nil {
			t.Fatal(err)
		}
		server.send(liteID, ack)

		select {
		case err := <-done:
			if (err != nil) != (test.terminate == 1) {
				t.Fatalf("%s: the peer that serves returned the error %v", test.name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the peer that serves did not return", test.name)
		}

		server.watch.expectTerminate(t, test.name, test.terminate, transfer)
		testTransferEnded(t, test.name, transfer, test.reason)
	}
}
