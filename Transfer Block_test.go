/*
File Name:  Transfer Block_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	mathrand "math/rand"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testBackendLive returns a backend with one network on the loopback address. It receives and processes packets until the test ends.
// Its blockchain has the given height. It has 2 workers for command packets and 2 for lite packets, the default of a peer.
func testBackendLive(t *testing.T, height int) (backend *Backend, network *Network) {
	return testBackendWorkers(t, height, 2)
}

// testBackendWorkers returns a backend as testBackendLive does, with the count of workers for command packets and the same count for lite packets.
func testBackendWorkers(t *testing.T, height, workers int) (backend *Backend, network *Network) {
	backend, network = testBackendLoopback(t)
	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, height)
	backend.networks.startWorkers(workers, workers)

	t.Cleanup(func() {
		network.isTerminated = true
		network.socket.Close()
	})

	go network.Listen()

	return backend, network
}

// testConnect adds the peer of the other backend to the peer list of the backend.
func testConnect(backend *Backend, network *Network, other *Backend, networkOther *Network) (peer *PeerInfo) {
	peer, _ = backend.PeerlistAdd(other.peerPublicKey, &Connection{backend: backend, Network: network, Address: networkOther.address, PortInternal: uint16(networkOther.address.Port)})
	return peer
}

// testBlockRequest requests the block range of the blockchain in the given version from the peer. It fails the test if the request does not return within the timeout.
func testBlockRequest(t *testing.T, name string, peer *PeerInfo, blockchainPublicKey ed25519.PublicKey, blockchainVersion uint64, target protocol.BlockRange, timeout time.Duration) (blocks [][]byte, err error) {
	return testBlockDownload(t, name, peer, blockchainPublicKey, blockchainVersion, []protocol.BlockRange{target}, timeout)
}

// testBlockDownload requests the block ranges of the blockchain in the given version from the peer. It returns the blocks received.
// It fails the test if the request does not return within the timeout.
func testBlockDownload(t *testing.T, name string, peer *PeerInfo, blockchainPublicKey ed25519.PublicKey, blockchainVersion uint64, targets []protocol.BlockRange, timeout time.Duration) (blocks [][]byte, err error) {
	done := make(chan struct{})

	go func() {
		err = peer.BlockDownload(blockchainPublicKey, blockchainVersion, targets, func(data []byte, blockNumber uint64) error {
			blocks = append(blocks, data)
			return nil
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("%s: the block request did not return within %s", name, timeout)
	}

	return blocks, err
}

func TestBlockDownload(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	blocks, err := testBlockDownload(t, "blocks 1 to 3", peerB, backendB.peerPublicKey, 0, []protocol.BlockRange{{Offset: 1, Limit: 3}}, 10*time.Second)
	if err != nil {
		t.Fatalf("blocks 1 to 3: %v", err)
	} else if len(blocks) != 3 {
		t.Fatalf("blocks 1 to 3: received %d blocks, expected 3", len(blocks))
	}

	for n, block := range blocks {
		if expected, _, _ := backendB.UserBlockchain.GetBlockRaw(uint64(1 + n)); !bytes.Equal(block, expected) {
			t.Errorf("block %d differs from the block of the peer", 1+n)
		}
	}
}

// TestBlockDownloadAboveHeight requests a range of blocks that reaches far above the height of the blockchain of the peer.
// The blocks that the peer stores are received, and the request returns. A range from the height on is answered with Not available.
func TestBlockDownloadAboveHeight(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	blocks, err := testBlockRequest(t, "blocks 3 to 2^40", peerB, backendB.peerPublicKey, 0, protocol.BlockRange{Offset: 3, Limit: 1 << 40}, 10*time.Second)
	if err != nil {
		t.Fatalf("blocks 3 to 2^40: %v", err)
	} else if len(blocks) != 2 {
		t.Fatalf("blocks 3 to 2^40: received %d blocks, expected 2", len(blocks))
	}

	for n, block := range blocks {
		if expected, _, _ := backendB.UserBlockchain.GetBlockRaw(uint64(3 + n)); !bytes.Equal(block, expected) {
			t.Errorf("block %d differs from the block of the peer", 3+n)
		}
	}

	for _, target := range []protocol.BlockRange{{Offset: 5, Limit: 1}, {Offset: 5, Limit: math.MaxUint64}, {Offset: math.MaxUint64, Limit: 1}, {Offset: 2, Limit: 0}} {
		if blocks, err := testBlockRequest(t, "blocks the peer does not store", peerB, backendB.peerPublicKey, 0, target, time.Second); err != errTransferNotAvailable || len(blocks) != 0 {
			t.Errorf("%d blocks from block %d on: the error %v returned with %d blocks, expected %v", target.Limit, target.Offset, err, len(blocks), errTransferNotAvailable)
		}
	}
}

// TestBlockDownloadRanges requests several block ranges from a peer: below the height, across it, above it, and one a second time.
// The requested blocks that the peer stores are received in the order of the request.
func TestBlockDownloadRanges(t *testing.T) {
	testRootPeers(t)

	height := uint64(6 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, int(height))
	peerB := testConnect(backendA, networkA, backendB, networkB)

	targets := []protocol.BlockRange{{Offset: 3, Limit: 2}, {Offset: height - 2, Limit: 1 << 40}, {Offset: height, Limit: 3}, {Offset: 0, Limit: 1}, {Offset: 3, Limit: 1}, {Offset: math.MaxUint64, Limit: math.MaxUint64}}
	expected := []uint64{3, 4, height - 2, height - 1, 0, 3}

	blocks, err := testBlockDownload(t, "block ranges", peerB, backendB.peerPublicKey, 0, targets, 10*time.Second)
	if err != nil {
		t.Fatalf("block ranges: %v", err)
	}
	if len(blocks) != len(expected) {
		t.Fatalf("block ranges: received %d blocks, expected %d", len(blocks), len(expected))
	}

	for n, block := range blocks {
		if blockExpected, _, _ := backendB.UserBlockchain.GetBlockRaw(expected[n]); !bytes.Equal(block, blockExpected) {
			t.Errorf("block ranges: block %d received differs from block %d of the peer", n, expected[n])
		}
	}
}

// testRanges returns block ranges from pairs of a block number and a count of blocks.
func testRanges(numbers ...uint64) (ranges []protocol.BlockRange) {
	for n := 0; n < len(numbers); n += 2 {
		ranges = append(ranges, protocol.BlockRange{Offset: numbers[n], Limit: numbers[n+1]})
	}
	return ranges
}

// testSendBlocks returns what sendBlocks writes for the request. The blockchain has the given blocks, of which the block ranges are stored; a block that is nil is not found.
func testSendBlocks(chain [][]byte, stored, targets []protocol.BlockRange) (sent []byte, err error) {
	var buffer bytes.Buffer

	err = sendBlocks(&buffer, func(blockNumber uint64) (raw []byte, found bool) {
		return chain[blockNumber], chain[blockNumber] != nil
	}, stored, targets)

	return buffer.Bytes(), err
}

// TestSendBlocks checks what is sent for a block request: the requested blocks that are stored, in the order of the request.
// The blocks stored are all blocks of a blockchain, or blocks of it with gaps. A block stored that is not found ends the transfer.
func TestSendBlocks(t *testing.T) {
	// A blockchain of 10 to 15 blocks of 100 to 199 bytes of random data.
	height := uint64(10 + mathrand.Intn(6))
	chain := make([][]byte, height)
	for n := range chain {
		chain[n] = make([]byte, 100+mathrand.Intn(100))
		rand.Read(chain[n])
	}
	t.Logf("blockchain of %d blocks", height)

	all := testRanges(0, height)
	gaps := testRanges(1, 2, 5, 1, height-2, 2) // blocks 1, 2, 5 and the last two

	var numbersAll []uint64
	for n := uint64(0); n < height; n++ {
		numbersAll = append(numbersAll, n)
	}

	for _, test := range []struct {
		name     string
		stored   []protocol.BlockRange
		targets  []protocol.BlockRange
		expected []uint64
	}{
		{"below the height", all, testRanges(1, 3), []uint64{1, 2, 3}},
		{"across the height", all, testRanges(height-2, 1<<40), []uint64{height - 2, height - 1}},
		{"from the height on", all, testRanges(height, 7), nil},
		{"above the height", all, testRanges(height+3, 1<<40, 0, 1), []uint64{0}},
		{"count of 2^64-1", all, testRanges(height-1, math.MaxUint64), []uint64{height - 1}}, // The offset and the count together exceed 64 bits.
		{"offset of 2^64-1", all, testRanges(math.MaxUint64, 5), nil},
		{"count of 0", all, testRanges(2, 0, height+1, 0), nil},
		{"two ranges", all, testRanges(4, 2, 0, 2), []uint64{4, 5, 0, 1}},
		{"same block in two ranges", all, testRanges(1, 2, 2, 1, 1, 1), []uint64{1, 2, 2, 1}},
		{"all blocks", all, testRanges(0, height), numbersAll},
		{"no block stored", nil, testRanges(0, height), nil},
		{"gaps, all blocks", gaps, testRanges(0, math.MaxUint64), []uint64{1, 2, 5, height - 2, height - 1}},
		{"gaps, range across two gaps", gaps, testRanges(2, 6), []uint64{2, 5}},
		{"gaps, range in a gap", gaps, testRanges(3, 2, 0, 1, 6, 1), nil},
		{"gaps, single blocks", gaps, testRanges(5, 1, 4, 1, 1, 1, 0, 1), []uint64{5, 1}},
		{"gaps, two ranges", gaps, testRanges(5, 1<<40, 0, 3), []uint64{5, height - 2, height - 1, 1, 2}},
		{"gaps, count of 0", gaps, testRanges(1, 0, 5, 0), nil},
	} {
		var expected []byte
		for _, number := range test.expected {
			expected = append(expected, chain[number]...)
		}

		sent, err := testSendBlocks(chain, test.stored, test.targets)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
		if !bytes.Equal(sent, expected) {
			t.Errorf("%s: %d bytes of blocks sent, expected the %d bytes of blocks %v", test.name, len(sent), len(expected), test.expected)
		}

		if stored := blocksStored(test.targets, test.stored); stored != (len(test.expected) > 0) {
			t.Errorf("%s: a requested block is stored %t, expected %t", test.name, stored, len(test.expected) > 0)
		}
	}

	// A block stored that is not found: the blocks before it are sent, and an error is returned.
	missing := uint64(1 + mathrand.Intn(3))
	t.Logf("block %d is not found", missing)
	chain[missing] = nil

	var expected []byte
	for n := uint64(0); n < missing; n++ {
		expected = append(expected, chain[n]...)
	}

	sent, err := testSendBlocks(chain, all, testRanges(0, height))
	if err == nil {
		t.Errorf("block not found: no error returned")
	}
	if !bytes.Equal(sent, expected) {
		t.Errorf("block not found: %d bytes of blocks sent, expected %d", len(sent), len(expected))
	}
}

// TestBlockRangesStored checks the blocks of a requested block range that are stored, with block ranges at the highest block numbers.
func TestBlockRangesStored(t *testing.T) {
	const top = math.MaxUint64

	for _, test := range []struct {
		name      string
		requested protocol.BlockRange
		stored    []protocol.BlockRange
		expected  []protocol.BlockRange
	}{
		{"within one range", protocol.BlockRange{Offset: 3, Limit: 4}, testRanges(0, 10), testRanges(3, 4)},
		{"around one range", protocol.BlockRange{Offset: 0, Limit: 100}, testRanges(10, 5), testRanges(10, 5)},
		{"start in a range", protocol.BlockRange{Offset: 12, Limit: 100}, testRanges(10, 5), testRanges(12, 3)},
		{"end in a range", protocol.BlockRange{Offset: 0, Limit: 12}, testRanges(10, 5), testRanges(10, 2)},
		{"next to a range", protocol.BlockRange{Offset: 15, Limit: 5}, testRanges(10, 5, 20, 5), nil},
		{"several ranges", protocol.BlockRange{Offset: 4, Limit: 20}, testRanges(0, 5, 7, 1, 9, 2, 23, 5, 40, 1), testRanges(4, 1, 7, 1, 9, 2, 23, 1)},
		{"last block number requested", protocol.BlockRange{Offset: top, Limit: 1}, testRanges(top-1, 2), testRanges(top, 1)},
		{"requested range beyond the last block number", protocol.BlockRange{Offset: top - 3, Limit: top}, testRanges(0, 5, top-1, 2), testRanges(top-1, 2)},
		{"stored range beyond the last block number", protocol.BlockRange{Offset: 2, Limit: top}, testRanges(1, top, 5, top), testRanges(2, top-1, 5, top-4)},
		{"all block numbers", protocol.BlockRange{Offset: 0, Limit: top}, testRanges(0, top), testRanges(0, top)},
		{"count of 0 requested", protocol.BlockRange{Offset: 3, Limit: 0}, testRanges(0, 10), nil},
		{"count of 0 stored", protocol.BlockRange{Offset: 0, Limit: 10}, testRanges(3, 0), nil},
	} {
		if result := blockRangesStored(test.requested, test.stored); !slices.Equal(result, test.expected) {
			t.Errorf("%s: %v, expected %v", test.name, result, test.expected)
		}
	}
}

// testWriter is a writer of which one write fails: the one after the given count of writes.
type testWriter struct {
	writes int
}

func (writer *testWriter) Write(data []byte) (n int, err error) {
	if writer.writes--; writer.writes == -1 {
		return 0, errors.New("write failed")
	}

	return len(data), nil
}

// TestSendBlocksWriteError checks that a block transfer ends at the first write that fails: no further block is read.
func TestSendBlocksWriteError(t *testing.T) {
	const height = 10

	// Each block is one write.
	for writes := 0; writes < height; writes++ {
		countRead := 0

		err := sendBlocks(&testWriter{writes: writes}, func(blockNumber uint64) (raw []byte, isFound bool) {
			countRead++
			return []byte{1, 2, 3}, true
		}, testRanges(0, height), testRanges(0, height))

		if err == nil {
			t.Errorf("%d writes succeed: no error returned", writes)
		}
		if countRead != writes+1 {
			t.Errorf("%d writes succeed: %d blocks read, expected %d", writes, countRead, writes+1)
		}
	}
}

// TestBlockRequestRefused checks that a block request returns with an error when the peer answers Not available:
// the peer has no block, it is asked for a blockchain other than its own, or for a version of its blockchain other than the one it has.
// The request returns within a second.
func TestBlockRequestRefused(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 0)
	backendC, networkC := testBackendLive(t, 3)
	peerB := testConnect(backendA, networkA, backendB, networkB)
	peerC := testConnect(backendA, networkA, backendC, networkC)

	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	if _, err := testBlockRequest(t, "peer without a block", peerB, backendB.peerPublicKey, 0, protocol.BlockRange{Offset: 0, Limit: 1}, time.Second); err != errTransferNotAvailable {
		t.Errorf("peer without a block: the error %v returned, expected %v", err, errTransferNotAvailable)
	}
	if _, err := testBlockRequest(t, "other blockchain", peerB, otherPublicKey, 0, protocol.BlockRange{Offset: 0, Limit: 1}, time.Second); err != errTransferNotAvailable {
		t.Errorf("other blockchain: the error %v returned, expected %v", err, errTransferNotAvailable)
	}
	if blocks, err := testBlockRequest(t, "other version", peerC, backendC.peerPublicKey, 1, protocol.BlockRange{Offset: 0, Limit: 1}, time.Second); err != errTransferNotAvailable {
		t.Errorf("other version: the error %v returned, expected %v, %d blocks received", err, errTransferNotAvailable, len(blocks))
	}
}

// TestStoredBlocks checks for which blockchain and version a peer has blocks to send: for its own blockchain in the version it has.
// The blocks are read while the blockchain is of that version.
func TestStoredBlocks(t *testing.T) {
	testRootPeers(t)

	height := uint64(3 + mathrand.Intn(5))
	t.Logf("blockchain of %d blocks", height)

	backend, _ := testBackendLive(t, int(height))
	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	if stored, _ := backend.storedBlocks(otherPublicKey, 0); stored != nil {
		t.Errorf("other blockchain: blocks %v stored", stored)
	}
	if stored, _ := backend.storedBlocks(backend.peerPublicKey, 1); stored != nil {
		t.Errorf("version 1 of the own blockchain of version 0: blocks %v stored", stored)
	}

	stored, read := backend.storedBlocks(backend.peerPublicKey, 0)
	if !slices.Equal(stored, testRanges(0, height)) {
		t.Fatalf("own blockchain: blocks %v stored, expected the %d blocks from block 0 on", stored, height)
	}

	for n := uint64(0); n < height; n++ {
		expected, _, _ := backend.UserBlockchain.GetBlockRaw(n)
		if raw, found := read(n); !found || !bytes.Equal(raw, expected) {
			t.Errorf("own blockchain: block %d found %t, or it differs from the block", n, found)
		}
	}
	if _, found := read(height); found {
		t.Errorf("own blockchain: block %d found, above the height", height)
	}

	// The blockchain gets a new version with blocks of the same numbers. The blocks of version 0 are no longer read.
	backend.UserBlockchain.DeleteBlockchain()
	testBlockchainAppend(t, backend, int(height)+1)

	for n := uint64(0); n < height; n++ {
		if _, found := read(n); found {
			t.Errorf("new version: block %d of version 0 found", n)
		}
	}

	if stored, _ := backend.storedBlocks(backend.peerPublicKey, 0); stored != nil {
		t.Errorf("new version: blocks %v of version 0 stored", stored)
	}
	if stored, _ := backend.storedBlocks(backend.peerPublicKey, 1); !slices.Equal(stored, testRanges(0, height+1)) {
		t.Errorf("new version: blocks %v stored, expected the %d blocks from block 0 on", stored, height+1)
	}

	// A blockchain without a block.
	empty, _ := testBackendLive(t, 0)
	if stored, _ := empty.storedBlocks(empty.peerPublicKey, 0); stored != nil {
		t.Errorf("blockchain without a block: blocks %v stored", stored)
	}
}

// TestBlockRequestNoAnswer checks that a block request returns with an error when the peer does not answer.
func TestBlockRequestNoAnswer(t *testing.T) {
	testRootPeers(t)

	previous := transferTimeoutFirst
	transferTimeoutFirst = 500 * time.Millisecond
	t.Cleanup(func() { transferTimeoutFirst = previous })

	backend, network := testBackendLive(t, 0)
	peer, _, _ := testPeerSocket(t, backend, network)

	if _, err := testBlockRequest(t, "silent peer", peer, peer.PublicKey, 0, protocol.BlockRange{Offset: 0, Limit: 1}, 15*time.Second); err != errTransferExpired {
		t.Errorf("silent peer: the error %v returned, expected %v", err, errTransferExpired)
	}
}

// testSendBlockRequest sends a request for the block range of the blockchain in the given version to the peer, with the given sequence number and Lite ID.
func testSendBlockRequest(peer *PeerInfo, blockchainPublicKey ed25519.PublicKey, blockchainVersion uint64, target protocol.BlockRange, sequenceNumber uint32, id protocol.LiteID) (err error) {
	return peer.sendGetBlock(protocol.GetBlockControlRequestStart, blockchainPublicKey, id, blockchainVersion, []protocol.BlockRange{target}, sequenceNumber)
}

// TestCommandPacketLiteIDInUse checks that a command packet is processed if its bytes at the place of the Lite ID are a Lite ID in use.
// These bytes are the start of the sender's Peer ID. The packet does not verify as a lite packet and is decoded as a command packet.
func TestCommandPacketLiteIDInUse(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	var id protocol.LiteID
	copy(id[:], backendA.peerPublicKey)
	if _, registered := backendB.networks.LiteRouter.RegisterLiteID(id, otherPublicKey, nil, nil, time.Minute, nil); !registered {
		t.Fatal("Lite ID not registered")
	}

	blocks, err := testBlockRequest(t, "blocks 0 to 4", peerB, backendB.peerPublicKey, 0, protocol.BlockRange{Offset: 0, Limit: 5}, 10*time.Second)
	if err != nil {
		t.Fatalf("blocks 0 to 4: %v", err)
	} else if len(blocks) != 5 {
		t.Fatalf("blocks 0 to 4: received %d blocks, expected 5", len(blocks))
	}
}

// TestBlockRequestLiteIDInUse checks that a peer ignores a request for blocks with a Lite ID that it has in use. It starts a transfer for a request with a Lite ID that is not in use.
// A request for a version of the blockchain that the peer does not store is answered with Not available if the Lite ID is not in use. Not available carries the Lite ID of the request.
func TestBlockRequestLiteIDInUse(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	router := backendB.networks.LiteRouter

	var idInUse, idNew, idOther protocol.LiteID
	rand.Read(idInUse[:])
	rand.Read(idNew[:])
	rand.Read(idOther[:])

	session, registered := router.RegisterLiteID(idInUse, otherPublicKey, nil, nil, time.Minute, nil)
	if !registered {
		t.Fatal("Lite ID not registered")
	}

	// The Get Block messages that the peer sends.
	var sent []*protocol.MessageGetBlock
	var sentMutex sync.Mutex
	backendB.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection) {
		if packet.Command == protocol.CommandGetBlock {
			msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *packet})
			if err != nil {
				t.Errorf("Get Block message sent: %v", err)
				return
			}

			sentMutex.Lock()
			sent = append(sent, msg)
			sentMutex.Unlock()
		}
	}

	// transfer returns the transfer that the peer started for the Lite ID.
	transfer := func(id protocol.LiteID) (virtualConn *VirtualPacketConn) {
		if session := router.LookupLiteID(id); session != nil {
			virtualConn, _ = session.Data.(*VirtualPacketConn)
		}
		return virtualConn
	}

	// Version 1 is not stored: sequence 1000 with the Lite ID in use, 1001 with one that is not. Version 0 is stored: 1002 with the Lite ID in use, 1003 with one that is not.
	for n, request := range []struct {
		version uint64
		id      protocol.LiteID
	}{{1, idInUse}, {1, idOther}, {0, idInUse}, {0, idNew}} {
		if err := testSendBlockRequest(peerB, backendB.peerPublicKey, request.version, protocol.BlockRange{Offset: 0, Limit: 5}, uint32(1000+n), request.id); err != nil {
			t.Fatal(err)
		}
	}

	for deadline := time.Now().Add(5 * time.Second); transfer(idNew) == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("Lite ID not in use: no transfer started")
		}
	}

	// The request with the Lite ID in use was sent first. The session of the Lite ID is the one registered, and the one transfer with the peer is the other one.
	if router.LookupLiteID(idInUse) != session || transfer(idInUse) != nil {
		t.Errorf("Lite ID in use: the session changed")
	}

	peerA := backendB.PeerlistLookup(backendA.peerPublicKey)
	if peerA == nil {
		t.Fatal("peer that sent the requests is not in the peer list")
	} else if transfer(idNew).Peer != peerA {
		t.Errorf("Lite ID not in use: transfer started with another peer")
	}
	if count := atomic.LoadInt32(&peerA.transfers); count > 1 {
		t.Errorf("%d transfers with the peer, expected at most 1", count)
	}

	// The one Get Block message that the peer sent is Not available for the request with sequence 1001. It carries the Lite ID of that request.
	sentMutex.Lock()
	defer sentMutex.Unlock()
	if len(sent) != 1 {
		t.Errorf("%d Get Block messages sent, expected 1", len(sent))
	} else if sent[0].Control != protocol.GetBlockControlNotAvailable || sent[0].Sequence != 1001 || sent[0].LiteID != idOther {
		t.Errorf("Get Block message sent: control %d, sequence %d, Lite ID %s, expected control 1, sequence 1001, Lite ID %s", sent[0].Control, sent[0].Sequence, sent[0].LiteID, idOther)
	}
}

// testBlockData returns a block of random data of the size with the block number and the size in its header.
func testBlockData(number uint64, size int) (block []byte) {
	block = make([]byte, size)
	rand.Read(block)
	binary.LittleEndian.PutUint64(block[104:112], number)
	binary.LittleEndian.PutUint32(block[112:116], uint32(size))
	return block
}

// TestReceiveBlocks checks that the blocks of a block transfer are read as sendBlocks writes them: the requested blocks that are stored, in the order of the request.
// The transfer is not accepted if a block is not one of the request in its order, if it ends within a block, or if a block exceeds the max size. An error of the callback ends it.
func TestReceiveBlocks(t *testing.T) {
	// A blockchain of 10 to 15 blocks of 118 to 999 bytes.
	height := uint64(10 + mathrand.Intn(6))
	chain := make([][]byte, height)
	for n := range chain {
		chain[n] = testBlockData(uint64(n), 118+mathrand.Intn(882))
	}
	t.Logf("blockchain of %d blocks", height)

	all := testRanges(0, height)
	gaps := testRanges(1, 2, 5, 1, height-2, 2) // blocks 1, 2, 5 and the last two

	send := func(stored, targets []protocol.BlockRange) (buffer *bytes.Buffer) {
		buffer = &bytes.Buffer{}
		if err := sendBlocks(buffer, func(blockNumber uint64) (raw []byte, found bool) { return chain[blockNumber], true }, stored, targets); err != nil {
			t.Fatal(err)
		}
		return buffer
	}

	// receive returns the numbers of the blocks that the callback was called with. It checks each against the block of the blockchain.
	receive := func(name string, reader io.Reader, targets []protocol.BlockRange, callbackError uint64) (numbers []uint64, err error) {
		err = receiveBlocks(reader, targets, func(data []byte, blockNumber uint64) error {
			numbers = append(numbers, blockNumber)
			if blockNumber >= height || !bytes.Equal(data, chain[blockNumber]) {
				t.Errorf("%s: block %d received differs from the block", name, blockNumber)
			}
			if blockNumber == callbackError {
				return errors.New("callback")
			}
			return nil
		})
		return numbers, err
	}

	const noError = math.MaxUint64

	// The blocks of the request that are stored are received, whichever blocks are stored.
	for _, test := range []struct {
		name     string
		stored   []protocol.BlockRange
		targets  []protocol.BlockRange
		expected []uint64
	}{
		{"block ranges", all, testRanges(3, 2, height-2, 1<<40, height, 3, 0, 1, math.MaxUint64, math.MaxUint64), []uint64{3, 4, height - 2, height - 1, 0}},
		{"same block in three ranges", all, testRanges(1, 2, 2, 1, 1, 1), []uint64{1, 2, 2, 1}},
		{"ranges that overlap", all, testRanges(0, 4, 2, 4, 1, 2), []uint64{0, 1, 2, 3, 2, 3, 4, 5, 1, 2}},
		{"gaps, all blocks", gaps, testRanges(0, math.MaxUint64), []uint64{1, 2, 5, height - 2, height - 1}},
		{"gaps, two ranges", gaps, testRanges(5, 1<<40, 0, 3), []uint64{5, height - 2, height - 1, 1, 2}},
		{"gaps, ranges that overlap", gaps, testRanges(0, 6, 2, 4, 0, 2), []uint64{1, 2, 5, 2, 5, 1}},
		{"gaps, no block of the first ranges", gaps, testRanges(3, 2, 0, 1, 5, 1), []uint64{5}},
		{"no block stored", nil, testRanges(0, height), nil},
	} {
		numbers, err := receive(test.name, send(test.stored, test.targets), test.targets, noError)
		if err != nil || !slices.Equal(numbers, test.expected) {
			t.Errorf("%s: received blocks %v, expected blocks %v: %v", test.name, numbers, test.expected, err)
		}
	}

	// Blocks that are not of the request in its order: the callback is not called with them.
	for _, test := range []struct {
		name     string
		sent     []protocol.BlockRange // The request the blocks are sent for
		targets  []protocol.BlockRange // The request
		expected []uint64              // The blocks received
	}{
		{"block below the request", testRanges(2, 3), testRanges(3, 2), nil},
		{"block above the request", testRanges(3, 3), testRanges(3, 2), []uint64{3, 4}},
		{"other order", testRanges(1, 1, 0, 1), testRanges(0, 2), []uint64{1}},
		{"block a second time", testRanges(4, 1, 4, 1), testRanges(4, 2), []uint64{4}},
		{"ranges in another order", testRanges(0, 2, 5, 2), testRanges(5, 2, 0, 2), []uint64{0, 1}},
		{"block of an earlier range", testRanges(5, 1, 0, 1, 6, 1), testRanges(5, 2, 0, 1), []uint64{5, 0}},
		{"count of 0", testRanges(3, 1), testRanges(3, 0), nil},
		{"no ranges", testRanges(3, 1), nil, nil},
	} {
		numbers, err := receive(test.name, send(all, test.sent), test.targets, noError)
		if err != errBlockNotRequested || !slices.Equal(numbers, test.expected) {
			t.Errorf("%s: received blocks %v, expected %v: %v, expected %v", test.name, numbers, test.expected, err, errBlockNotRequested)
		}
	}

	// The data ends before the last block is complete: within its records, at the end of its header, and within its header.
	sent := send(all, testRanges(0, 3)).Bytes()
	for _, cut := range []int{1, len(chain[2]) - 118, len(chain[2]) - 117, len(chain[2]) - 1} {
		numbers, err := receive("early end", bytes.NewReader(sent[:len(sent)-cut]), testRanges(0, 3), noError)
		if err != io.ErrUnexpectedEOF || !slices.Equal(numbers, []uint64{0, 1}) {
			t.Errorf("early end, %d bytes before the end: received blocks %v, expected 0 and 1: %v, expected %v", cut, numbers, err, io.ErrUnexpectedEOF)
		}
	}

	// An error of the callback at block 1 ends the transfer.
	numbers, err := receive("callback error", send(all, testRanges(0, 3)), testRanges(0, 3), 1)
	if err == nil || err.Error() != "callback" || !slices.Equal(numbers, []uint64{0, 1}) {
		t.Errorf("callback error: received blocks %v, expected 0 and 1: %v, expected callback", numbers, err)
	}

	// The block with the highest number is received once.
	top := testBlockData(math.MaxUint64, 200)
	count := 0
	err = receiveBlocks(bytes.NewReader(append(append([]byte{}, top...), top...)), testRanges(math.MaxUint64-1, 2), func(data []byte, blockNumber uint64) error {
		count++
		return nil
	})
	if err != errBlockNotRequested || count != 1 {
		t.Errorf("block with the highest number sent twice: %d blocks received, expected 1: %v, expected %v", count, err, errBlockNotRequested)
	}

	// A block of the max size is received, one above it is not.
	for _, size := range []int{blockchain.MaxBlockSize, blockchain.MaxBlockSize + 1} {
		var buffer bytes.Buffer
		buffer.Write(testBlockData(0, size))

		count := 0
		err := receiveBlocks(&buffer, []protocol.BlockRange{{Offset: 0, Limit: 1}}, func(data []byte, blockNumber uint64) error {
			count++
			return nil
		})
		if expectCount := blockchain.MaxBlockSize + 1 - size; count != expectCount || (err == nil) != (expectCount == 1) {
			t.Errorf("block of %d bytes: %d blocks received, expected %d: %v", size, count, expectCount, err)
		}
	}
}

// TestBlockRequestNotAvailable checks that Not available ends a block request if it carries the Lite ID of the request. One with another Lite ID ends no request.
func TestBlockRequestNotAvailable(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLive(t, 0)
	peer, privateKey, socket := testPeerSocket(t, backend, network)
	keyPair := testKeyPair(t, privateKey)

	done := make(chan error)
	go func() {
		done <- peer.BlockDownload(peer.PublicKey, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}, func(data []byte, blockNumber uint64) error { return nil })
	}()

	request := testReadPacket(t, "request", backend, socket, privateKey, 5*time.Second)
	if request == nil || request.Command != protocol.CommandGetBlock {
		t.Fatalf("no Get Block request received")
	}

	msg, err := protocol.DecodeGetBlock(&protocol.MessageRaw{PacketRaw: *request})
	if err != nil {
		t.Fatal(err)
	}

	liteIDOther := msg.LiteID
	liteIDOther[0] ^= 1

	notAvailable := func(liteID protocol.LiteID, sequence uint32) {
		payload, err := protocol.EncodeGetBlock(protocol.GetBlockControlNotAvailable, protocol.TransferProtocolPDT, peer.PublicKey, liteID, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := protocol.PacketEncrypt(keyPair, backend.peerPublicKey, &protocol.PacketRaw{Command: protocol.CommandGetBlock, Sequence: sequence, Payload: payload}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = socket.WriteToUDP(raw, network.address); err != nil {
			t.Fatal(err)
		}
	}

	notAvailable(liteIDOther, request.Sequence)

	select {
	case err := <-done:
		t.Fatalf("Not available with another Lite ID: the request returned: %v", err)
	case <-time.After(time.Second):
	}

	notAvailable(msg.LiteID, request.Sequence+1)

	select {
	case err := <-done:
		if err == nil {
			t.Errorf("Not available with the Lite ID of the request: no error returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Not available with the Lite ID of the request: the request did not return")
	}
}

// TestBlockDownloadClose checks that a peer whose callback ends a block download before the data is complete ends the transfer: it sends Terminate with the Lite ID, which ends the transfer at the other peer.
// The blocks are larger than what the peer that requested holds for the reader, so the data is not complete when the first block is read.
func TestBlockDownloadClose(t *testing.T) {
	network := testFilePeers(t, 1, 0)
	testBlockchainAppendSize(t, network.backendB, 50, 30000, 30000)
	key := network.backendB.peerPublicKey

	var count int
	var err error

	testWait(t, "download", 10*time.Second, func() {
		err = network.peerB.BlockDownload(key, 0, []protocol.BlockRange{{Offset: 0, Limit: 50}}, func(data []byte, blockNumber uint64) error {
			count++
			return errTestOther
		})
	})

	if err != errTestOther || count != 1 {
		t.Fatalf("the download returned the error %v after %d blocks, expected the error of the callback after 1", err, count)
	}

	// The peer that requested sent the request and Terminate.
	transfers, getBlocks := network.watchA.take()
	if len(transfers) != 0 || len(getBlocks) != 2 || getBlocks[0].Control != protocol.GetBlockControlRequestStart {
		t.Fatalf("%d Transfer and %d Get Block messages sent, expected the request and Terminate", len(transfers), len(getBlocks))
	} else if getBlocks[1].Control != protocol.GetBlockControlTerminate || getBlocks[1].LiteID != getBlocks[0].LiteID || !getBlocks[1].BlockchainPublicKey.Equal(key) {
		t.Fatalf("Get Block message with control %d, Lite ID %s and public key %x sent. Expected Terminate with the Lite ID %s and the public key %x.", getBlocks[1].Control, getBlocks[1].LiteID, getBlocks[1].BlockchainPublicKey, getBlocks[0].LiteID, key)
	}

	transferA := testTransferOf(t, "peer that requested", network.backendA, getBlocks[0].LiteID)
	transferB := testTransferOf(t, "peer that serves", network.backendB, transferA.liteID)

	testTransferEnded(t, "peer that requested", transferA, TransferEndLocal)
	testTransferEnded(t, "peer that serves", transferB, TransferEndTerminate)
	network.watchB.expectTerminate(t, "peer that serves", 0, transferB)

	// The size of the data of a block transfer is not known. The first block was received.
	for _, transfer := range []*VirtualPacketConn{transferA, transferB} {
		if size, known := transfer.DataSize(); known || size != 0 || transfer.Ended().IsZero() {
			t.Errorf("size of the data %d, known %t, end time %s", size, known, transfer.Ended())
		}
	}
	if transferred := transferA.BytesTransferred(); transferred < 30000 {
		t.Errorf("%d bytes transferred at the peer that requested, expected at least the first block", transferred)
	}
}

// TestBlockTransferReadError checks a peer that cannot read a block that it stores: it ends the transfer with Terminate. The other peer reads an error, and no end of the data.
func TestBlockTransferReadError(t *testing.T) {
	network := testFilePeers(t, 1, 0)
	network.contact(t)
	key := network.backendB.peerPublicKey

	transferA := testRequestedTransfer(t, network.peerB, false)
	transferA.blockchainPublicKey = key
	targets := []protocol.BlockRange{{Offset: 0, Limit: 5}}

	// Blocks 0 to 2 are read, block 3 is not found.
	chain := [][]byte{testBlockData(0, 2000), testBlockData(1, 2000), testBlockData(2, 2000)}
	read := func(blockNumber uint64) (raw []byte, found bool) {
		if blockNumber >= uint64(len(chain)) {
			return nil, false
		}
		return chain[blockNumber], true
	}

	done := make(chan error, 1)
	go func() {
		done <- network.peerA.startBlockTransfer(key, testRanges(0, 5), read, targets, transferA.liteID)
	}()

	var blocks [][]byte
	var err error

	testWait(t, "blocks", 10*time.Second, func() {
		err = receiveBlocks(transferReader{transferA}, targets, func(data []byte, blockNumber uint64) error {
			blocks = append(blocks, data)
			return nil
		})
	})

	if err != errTransferTerminate || len(blocks) > len(chain) {
		t.Fatalf("%d blocks read with the error %v, expected at most %d and the error %v", len(blocks), err, len(chain), errTransferTerminate)
	}
	for n, block := range blocks {
		if !bytes.Equal(block, chain[n]) {
			t.Errorf("block %d differs", n)
		}
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("the peer that serves returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the peer that serves did not return")
	}

	transferB := testTransferOf(t, "peer that serves", network.backendB, transferA.liteID)
	network.watchB.expectTerminate(t, "peer that serves", 1, transferB)
	network.watchA.expectTerminate(t, "peer that requested", 0, transferA)
	testTransferEnded(t, "peer that serves", transferB, TransferEndLocal)
	testTransferEnded(t, "peer that requested", transferA, TransferEndTerminate)
}

// TestBlockDownloadEnd checks that a block download returns when the data of the transfer ended after a block. The request is for blocks 0 and 1.
// If a block follows that is not one of the request, or if the data ends within a block, the download returns an error. Terminate is sent if the data of the transfer is not complete then.
func TestBlockDownloadEnd(t *testing.T) {
	server := testTransferServerNew(t)
	key := server.peer.PublicKey
	chain := [][]byte{testBlockData(0, 300), testBlockData(1, 300), testBlockData(2, 300)}

	// data returns the first blocks followed by the bytes.
	data := func(blocks int, more []byte) []byte {
		var buffer bytes.Buffer
		for n := 0; n < blocks; n++ {
			buffer.Write(chain[n])
		}
		buffer.Write(more)
		return buffer.Bytes()
	}

	for _, test := range []struct {
		name      string
		packets   [][]byte // The data packets of the answer
		later     [][]byte // Data packets that follow 200 ms later
		err       error    // The error that the download returns
		blocks    int      // The count of blocks that the callback is called with
		terminate int      // The count of Terminate messages sent
		reason    int      // The reason the transfer ended with
	}{
		{name: "two blocks", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(2, nil))}, blocks: 2, reason: TransferEndComplete},
		{name: "one block", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(1, nil))}, blocks: 1, reason: TransferEndComplete},
		{name: "end of the data in a later data packet", packets: [][]byte{pdt.EncodeData(false, 0, 0, data(2, nil))}, later: [][]byte{pdt.EncodeData(true, 1, 600, nil)}, blocks: 2, reason: TransferEndComplete},
		{name: "block that is not requested", packets: [][]byte{pdt.EncodeData(false, 0, 0, data(3, nil))}, err: errBlockNotRequested, blocks: 2, terminate: 1, reason: TransferEndLocal},
		{name: "block that is not requested, data complete", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(3, nil))}, err: errBlockNotRequested, blocks: 2, reason: TransferEndComplete},
		{name: "data ends within a block", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(2, []byte{1}))}, err: io.ErrUnexpectedEOF, blocks: 2, reason: TransferEndComplete},
	} {
		var blocks [][]byte
		var err error
		done := make(chan struct{})

		go func() {
			defer close(done)

			err = server.peer.BlockDownload(key, 0, []protocol.BlockRange{{Offset: 0, Limit: 2}}, func(data []byte, blockNumber uint64) error {
				blocks = append(blocks, data)
				return nil
			})
		}()

		liteID := server.watch.request(t, test.name)
		server.send(liteID, test.packets...)

		// The download does not return before the end of the data of the transfer is read.
		if test.later != nil {
			select {
			case <-done:
				t.Fatalf("%s: the download returned before the data of the transfer ended", test.name)
			case <-time.After(200 * time.Millisecond):
			}
			server.send(liteID, test.later...)
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the download did not return", test.name)
		}

		if err != test.err || len(blocks) != test.blocks {
			t.Fatalf("%s: the download returned the error %v after %d blocks, expected the error %v after %d", test.name, err, len(blocks), test.err, test.blocks)
		}
		for n, block := range blocks {
			if !bytes.Equal(block, chain[n]) {
				t.Errorf("%s: block %d differs", test.name, n)
			}
		}

		transfer := testTransferOf(t, test.name, server.backend, liteID)
		server.watch.expectTerminate(t, test.name, test.terminate, transfer)
		testTransferEnded(t, test.name, transfer, test.reason)
	}
}

// TestStoredFiles checks COMPLETE_FILES in what a peer reports of a blockchain that the blockchain cache stores blocks of: it is set if the warehouse stores, whole, the file of every file record in the blocks stored.
// A file counts through its file record in the ledger of the warehouse, with the version and the block of the file record: a file that the warehouse stores and that was not downloaded for the file record does not.
// Blocks without a file record have every file stored.
func TestStoredFiles(t *testing.T) {
	owner, _ := testFindBackend(t)
	backend, _ := testFindBackend(t)
	key := owner.peerPublicKey

	cache := testBlockchainCache(t, backend)
	backend.Config.CacheURI = true

	wh, err := warehouse.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// File 1 and file 2 are stored whole. File 3 is one of three fragments, of which none is stored at first.
	create := func(size int) (hash []byte) {
		data := make([]byte, size)
		rand.Read(data)

		hash, status, err := wh.CreateFile(bytes.NewReader(data))
		if status != warehouse.StatusOK {
			t.Fatalf("creating a file: status %d: %v", status, err)
		}
		return hash
	}

	hash1, hash2 := create(1000), create(2000)
	data3 := make([]byte, 2*hashtree.FragmentSize+5000)
	rand.Read(data3)
	hash3, _ := testHashTree(t, data3)

	// The blockchain: block 0 and block 3 without a file record, block 1 with the file record A of file 1, block 2 with the file records B of file 2 and C of file 3, and block 4 with the file record D of file 1.
	idA, idB, idC, idD := uuid.NewV7(), uuid.NewV7(), uuid.NewV7(), uuid.NewV7()

	record := func(id uuid.UUID, hash []byte, size uint64) (file blockchain.BlockRecordFile) {
		file = testFileRecord(id, "Folder", id.String())
		file.Hash, file.Size = hash, size
		return file
	}

	testFileBlock(t, owner.UserBlockchain)
	testFileBlock(t, owner.UserBlockchain, record(idA, hash1, 1000))
	testFileBlock(t, owner.UserBlockchain, record(idB, hash2, 2000), record(idC, hash3, uint64(len(data3))))
	testFileBlock(t, owner.UserBlockchain)
	testFileBlock(t, owner.UserBlockchain, record(idD, hash1, 1000))

	store := func(number uint64) {
		t.Helper()

		if err := cache.storeBlock(key, testBlockRaw(t, owner, number), cacheReasonURI); err != nil {
			t.Fatalf("storing block %d: %v", number, err)
		}
	}

	expect := func(name string, expectedCount uint64, expectedFlags uint8) {
		t.Helper()

		if version, count, flags, found := backend.storedBlockchain(key); !found || version != 0 || count != expectedCount || flags != expectedFlags {
			t.Fatalf("%s: the peer reports found %t, version %d, count %d, flags %#x, expected count %d, flags %#x", name, found, version, count, flags, expectedCount, expectedFlags)
		}
	}

	add := func(hash []byte, id uuid.UUID, version, block uint64) {
		t.Helper()

		if _, status, err := wh.AddRecord(hash, warehouse.FileRecord{Blockchain: key, FileID: id, Version: version, Block: block}); status != warehouse.StatusOK {
			t.Fatalf("adding a file record: status %d: %v", status, err)
		}
	}

	const blocks, files = protocol.BlockchainFlagCompleteBlocks, protocol.BlockchainFlagCompleteFiles

	// Blocks without a file record, with and without a warehouse.
	store(3)
	expect("block without a file record, no warehouse", 1, files)
	backend.UserWarehouse = wh
	expect("block without a file record", 1, files)
	store(0)
	expect("two blocks without a file record", 2, files)

	// Block 1 with the file record A. The warehouse stores file 1, which was not downloaded for it.
	store(1)
	expect("file record of a file that was not downloaded for it", 3, 0)

	// A file record of another blockchain, and one of the blockchain with another version or with a block that is not stored, does not count.
	otherKey, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, status, err := wh.AddRecord(hash1, warehouse.FileRecord{Blockchain: otherKey, FileID: idA, Version: 0, Block: 1}); status != warehouse.StatusOK {
		t.Fatalf("adding a file record: status %d: %v", status, err)
	}
	expect("downloaded for another blockchain", 3, 0)

	add(hash1, idA, 1, 1)
	expect("downloaded for another version", 3, 0)
	add(hash1, idA, 0, 2)
	expect("downloaded with a block that is not stored", 3, 0)
	add(hash1, idA, 0, 1)
	expect("downloaded", 3, files)

	// Block 2 with the file records B and C: the blocks 0 to 3 are stored.
	store(2)
	expect("two further file records", 4, blocks)
	add(hash2, idB, 0, 2)
	expect("one of them downloaded", 4, blocks)

	// File 3 is downloaded in fragments: it counts from the fragment on that completes it.
	testFragments(t, wh, data3, 0)
	add(hash3, idC, 0, 2)
	expect("fragment of the third file", 4, blocks)
	testFragments(t, wh, data3, 1)
	expect("two fragments of the third file", 4, blocks)
	testFragments(t, wh, data3, 2)
	expect("third file whole", 4, blocks|files)

	// Block 4 with the file record D of file 1: the file is stored, and was not downloaded for that file record.
	store(4)
	expect("second file record of a file", 5, blocks)
	add(hash1, idD, 0, 4)
	expect("downloaded for the second file record", 5, blocks|files)

	// A file record that is missing does not count, also with the version stored and a block that is stored: its block is the one that held it before.
	setMissing := func(since time.Time) {
		t.Helper()

		if _, err := wh.UpdateRecords(key, func(hash []byte, record warehouse.FileRecord) (warehouse.FileRecord, bool) {
			if record.FileID == idD {
				record.Missing = since
			}
			return record, true
		}); err != nil {
			t.Fatal(err)
		}
	}

	setMissing(time.Now())
	expect("file record missing", 5, blocks)
	setMissing(time.Time{})
	expect("file record no longer missing", 5, blocks|files)

	// Without a warehouse no file is stored. A file that is deleted does not count.
	backend.UserWarehouse = nil
	expect("no warehouse", 5, blocks)
	backend.UserWarehouse = wh

	if status, err := wh.DeleteFile(hash2); status != warehouse.StatusOK {
		t.Fatalf("deleting file 2: status %d: %v", status, err)
	}
	expect("file deleted", 5, blocks)
}
