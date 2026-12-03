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

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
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
	blocks, _, err = testBlockDownload(t, name, peer, blockchainPublicKey, blockchainVersion, []protocol.BlockRange{target}, timeout)
	return blocks, err
}

// testBlockDownload requests the block ranges of the blockchain in the given version from the peer. It returns the blocks received and the height that the peer sent.
// It fails the test if the request does not return within the timeout.
func testBlockDownload(t *testing.T, name string, peer *PeerInfo, blockchainPublicKey ed25519.PublicKey, blockchainVersion uint64, targets []protocol.BlockRange, timeout time.Duration) (blocks [][]byte, height uint64, err error) {
	done := make(chan struct{})

	go func() {
		height, err = peer.BlockDownload(blockchainPublicKey, blockchainVersion, targets, func(data []byte, blockNumber uint64) error {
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

	return blocks, height, err
}

// TestBlockDownload requests blocks from a peer through the packet workers of two backends on the loopback address.
func TestBlockDownload(t *testing.T) {
	testRootPeers(t)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, 5)
	peerB := testConnect(backendA, networkA, backendB, networkB)

	blocks, height, err := testBlockDownload(t, "blocks 1 to 3", peerB, backendB.peerPublicKey, 0, []protocol.BlockRange{{Offset: 1, Limit: 3}}, 10*time.Second)
	if err != nil {
		t.Fatalf("blocks 1 to 3: %v", err)
	} else if height != 5 {
		t.Fatalf("blocks 1 to 3: received height %d, expected 5", height)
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
// The blocks below the height are received, and the request returns.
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
}

// TestBlockDownloadRanges requests several block ranges from a peer: below the height, across it, above it, and one a second time.
// The height of the peer is received, and the requested blocks below it in the order of the request.
func TestBlockDownloadRanges(t *testing.T) {
	testRootPeers(t)

	height := uint64(6 + mathrand.Intn(6))
	t.Logf("blockchain of %d blocks", height)

	backendA, networkA := testBackendLive(t, 0)
	backendB, networkB := testBackendLive(t, int(height))
	peerB := testConnect(backendA, networkA, backendB, networkB)

	targets := []protocol.BlockRange{{Offset: 3, Limit: 2}, {Offset: height - 2, Limit: 1 << 40}, {Offset: height, Limit: 3}, {Offset: 0, Limit: 1}, {Offset: 3, Limit: 1}, {Offset: math.MaxUint64, Limit: math.MaxUint64}}
	expected := []uint64{3, 4, height - 2, height - 1, 0, 3}

	blocks, heightReceived, err := testBlockDownload(t, "block ranges", peerB, backendB.peerPublicKey, 0, targets, 10*time.Second)
	if err != nil {
		t.Fatalf("block ranges: %v", err)
	} else if heightReceived != height {
		t.Errorf("block ranges: received height %d, expected %d", heightReceived, height)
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

// testSendBlocks returns what sendBlocks writes for the request: the height and the blocks. The blockchain has the given blocks; a block that is nil is not found.
func testSendBlocks(t *testing.T, chain [][]byte, targets []protocol.BlockRange) (height uint64, sent []byte, err error) {
	t.Helper()

	var buffer bytes.Buffer

	err = sendBlocks(&buffer, func(blockNumber uint64) (raw []byte, found bool) {
		return chain[blockNumber], chain[blockNumber] != nil
	}, uint64(len(chain)), targets)

	height, errRead := protocol.BlockTransferReadHeight(&buffer)
	if errRead != nil {
		t.Fatalf("reading the height: %v", errRead)
	}

	return height, buffer.Bytes(), err
}

// TestSendBlocks checks what is sent for a block request: the height, followed by the requested blocks below the height in the order of the request.
// A block below the height that is not found ends the transfer.
func TestSendBlocks(t *testing.T) {
	// A blockchain of 6 to 11 blocks of 100 to 199 bytes of random data.
	height := uint64(6 + mathrand.Intn(6))
	chain := make([][]byte, height)
	for n := range chain {
		chain[n] = make([]byte, 100+mathrand.Intn(100))
		rand.Read(chain[n])
	}
	t.Logf("blockchain of %d blocks", height)

	ranges := func(numbers ...uint64) (targets []protocol.BlockRange) {
		for n := 0; n < len(numbers); n += 2 {
			targets = append(targets, protocol.BlockRange{Offset: numbers[n], Limit: numbers[n+1]})
		}
		return targets
	}

	for _, test := range []struct {
		name     string
		targets  []protocol.BlockRange
		expected []uint64
	}{
		{"below the height", ranges(1, 3), []uint64{1, 2, 3}},
		{"across the height", ranges(height-2, 1<<40), []uint64{height - 2, height - 1}},
		{"from the height on", ranges(height, 7), nil},
		{"above the height", ranges(height+3, 1<<40, 0, 1), []uint64{0}},
		{"count of 2^64-1", ranges(height-1, math.MaxUint64), []uint64{height - 1}}, // The offset and the count together exceed 64 bits.
		{"offset of 2^64-1", ranges(math.MaxUint64, 5), nil},
		{"count of 0", ranges(2, 0, height+1, 0), nil},
		{"two ranges", ranges(4, 2, 0, 2), []uint64{4, 5, 0, 1}},
		{"same block in two ranges", ranges(1, 2, 2, 1, 1, 1), []uint64{1, 2, 2, 1}},
		{"all blocks", ranges(0, height), nil},
	} {
		if test.name == "all blocks" {
			for n := uint64(0); n < height; n++ {
				test.expected = append(test.expected, n)
			}
		}

		var expected []byte
		for _, number := range test.expected {
			expected = append(expected, chain[number]...)
		}

		heightSent, sent, err := testSendBlocks(t, chain, test.targets)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
		if heightSent != height {
			t.Errorf("%s: height %d sent, expected %d", test.name, heightSent, height)
		}
		if !bytes.Equal(sent, expected) {
			t.Errorf("%s: %d bytes of blocks sent, expected the %d bytes of blocks %v", test.name, len(sent), len(expected), test.expected)
		}
	}

	// A block below the height that is not found: the height and the blocks before it are sent, and an error is returned.
	missing := uint64(1 + mathrand.Intn(3))
	t.Logf("block %d is not found", missing)
	chain[missing] = nil

	var expected []byte
	for n := uint64(0); n < missing; n++ {
		expected = append(expected, chain[n]...)
	}

	heightSent, sent, err := testSendBlocks(t, chain, ranges(0, height))
	if err == nil {
		t.Errorf("block not found: no error returned")
	}
	if heightSent != height || !bytes.Equal(sent, expected) {
		t.Errorf("block not found: height %d sent, expected %d, %d bytes of blocks sent, expected %d", heightSent, height, len(sent), len(expected))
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

	// The height is one write, and each block is one.
	for writes := 0; writes <= height; writes++ {
		countRead := 0

		err := sendBlocks(&testWriter{writes: writes}, func(blockNumber uint64) (raw []byte, isFound bool) {
			countRead++
			return []byte{1, 2, 3}, true
		}, height, []protocol.BlockRange{{Offset: 0, Limit: height}})

		if err == nil {
			t.Errorf("%d writes succeed: no error returned", writes)
		}
		if countRead != writes {
			t.Errorf("%d writes succeed: %d blocks read, expected %d", writes, countRead, writes)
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

	if _, _, found := backend.storedBlocks(otherPublicKey, 0); found {
		t.Errorf("other blockchain: found")
	}
	if _, _, found := backend.storedBlocks(backend.peerPublicKey, 1); found {
		t.Errorf("version 1 of the own blockchain of version 0: found")
	}

	heightStored, read, found := backend.storedBlocks(backend.peerPublicKey, 0)
	if !found || heightStored != height {
		t.Fatalf("own blockchain: found %t, height %d, expected height %d", found, heightStored, height)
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

	if _, _, found := backend.storedBlocks(backend.peerPublicKey, 0); found {
		t.Errorf("new version: version 0 found")
	}
	if heightStored, _, found := backend.storedBlocks(backend.peerPublicKey, 1); !found || heightStored != height+1 {
		t.Errorf("new version: found %t, height %d, expected height %d", found, heightStored, height+1)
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

// TestReceiveBlocks checks that the blocks of a block transfer are read as sendBlocks writes them: the height, and the requested blocks below it in the order of the request.
// The transfer is not accepted if a block is not the next one of the request, if it ends early, or if a block exceeds the max size. An error of the callback ends it.
func TestReceiveBlocks(t *testing.T) {
	// A blockchain of 6 to 11 blocks of 118 to 999 bytes.
	height := uint64(6 + mathrand.Intn(6))
	chain := make([][]byte, height)
	for n := range chain {
		chain[n] = testBlockData(uint64(n), 118+mathrand.Intn(882))
	}
	t.Logf("blockchain of %d blocks", height)

	send := func(targets []protocol.BlockRange) (buffer *bytes.Buffer) {
		buffer = &bytes.Buffer{}
		if err := sendBlocks(buffer, func(blockNumber uint64) (raw []byte, found bool) { return chain[blockNumber], true }, height, targets); err != nil {
			t.Fatal(err)
		}
		return buffer
	}

	// receive returns the numbers of the blocks that the callback was called with. It checks each against the block of the blockchain.
	receive := func(name string, reader io.Reader, targets []protocol.BlockRange, callbackError uint64) (numbers []uint64, heightReceived uint64, err error) {
		heightReceived, err = receiveBlocks(reader, targets, func(data []byte, blockNumber uint64) error {
			numbers = append(numbers, blockNumber)
			if blockNumber >= height || !bytes.Equal(data, chain[blockNumber]) {
				t.Errorf("%s: block %d received differs from the block", name, blockNumber)
			}
			if blockNumber == callbackError {
				return errors.New("callback")
			}
			return nil
		})
		return numbers, heightReceived, err
	}

	const noError = math.MaxUint64
	targets := []protocol.BlockRange{{Offset: 3, Limit: 2}, {Offset: height - 2, Limit: 1 << 40}, {Offset: height, Limit: 3}, {Offset: 0, Limit: 1}, {Offset: math.MaxUint64, Limit: math.MaxUint64}}
	expected := []uint64{3, 4, height - 2, height - 1, 0}

	numbers, heightReceived, err := receive("block ranges", send(targets), targets, noError)
	if err != nil || heightReceived != height || !slices.Equal(numbers, expected) {
		t.Errorf("block ranges: received height %d, blocks %v, expected height %d, blocks %v: %v", heightReceived, numbers, height, expected, err)
	}

	// The blocks of another request: the first block is not the next one of the request.
	numbers, _, err = receive("other blocks", send([]protocol.BlockRange{{Offset: 4, Limit: 2}}), []protocol.BlockRange{{Offset: 3, Limit: 2}}, noError)
	if err == nil || err.Error() != "invalid returned block number" || len(numbers) != 0 {
		t.Errorf("other blocks: received blocks %v: %v, expected invalid returned block number", numbers, err)
	}

	// Blocks 0 and 1 are sent in the other order.
	numbers, _, err = receive("other order", send([]protocol.BlockRange{{Offset: 1, Limit: 1}, {Offset: 0, Limit: 1}}), []protocol.BlockRange{{Offset: 0, Limit: 2}}, noError)
	if err == nil || err.Error() != "invalid returned block number" || len(numbers) != 0 {
		t.Errorf("other order: received blocks %v: %v, expected invalid returned block number", numbers, err)
	}

	// The transfer ends before the last block is complete, and before the first block.
	sent := send([]protocol.BlockRange{{Offset: 0, Limit: 3}}).Bytes()
	numbers, _, err = receive("early end", bytes.NewReader(sent[:len(sent)-1]), []protocol.BlockRange{{Offset: 0, Limit: 3}}, noError)
	if err == nil || !slices.Equal(numbers, []uint64{0, 1}) {
		t.Errorf("early end: received blocks %v, expected 0 and 1: %v, expected an error", numbers, err)
	}
	numbers, heightReceived, err = receive("height only", bytes.NewReader(sent[:8]), []protocol.BlockRange{{Offset: 0, Limit: 3}}, noError)
	if err == nil || heightReceived != height || len(numbers) != 0 {
		t.Errorf("height only: received height %d, blocks %v: %v, expected an error", heightReceived, numbers, err)
	}

	// An error of the callback at block 1 ends the transfer.
	numbers, _, err = receive("callback error", send([]protocol.BlockRange{{Offset: 0, Limit: 3}}), []protocol.BlockRange{{Offset: 0, Limit: 3}}, 1)
	if err == nil || err.Error() != "callback" || !slices.Equal(numbers, []uint64{0, 1}) {
		t.Errorf("callback error: received blocks %v, expected 0 and 1: %v, expected callback", numbers, err)
	}

	// A block of the max size is received, one above it is not.
	for _, size := range []int{blockchain.MaxBlockSize, blockchain.MaxBlockSize + 1} {
		var buffer bytes.Buffer
		protocol.BlockTransferWriteHeight(&buffer, 1)
		buffer.Write(testBlockData(0, size))

		count := 0
		_, err := receiveBlocks(&buffer, []protocol.BlockRange{{Offset: 0, Limit: 1}}, func(data []byte, blockNumber uint64) error {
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
		_, err := peer.BlockDownload(peer.PublicKey, 0, []protocol.BlockRange{{Offset: 0, Limit: 1}}, func(data []byte, blockNumber uint64) error { return nil })
		done <- err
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
		_, err = network.peerB.BlockDownload(key, 0, []protocol.BlockRange{{Offset: 0, Limit: 50}}, func(data []byte, blockNumber uint64) error {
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

// TestBlockTransferReadError checks a peer that cannot read a block below the height it sent: it ends the transfer with Terminate. The other peer reads an error, and no end of the data.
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
	go func() { done <- network.peerA.startBlockTransfer(key, 5, read, targets, transferA.liteID) }()

	var blocks [][]byte
	var err error

	testWait(t, "blocks", 10*time.Second, func() {
		_, err = receiveBlocks(transferReader{transferA}, targets, func(data []byte, blockNumber uint64) error {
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

// TestBlockDownloadEnd checks that a block download returns when the data of the transfer ended with the last block. The request is for blocks 0 and 1.
// If data follows the last block, the download returns an error. Terminate is sent if the data of the transfer is not complete then.
func TestBlockDownloadEnd(t *testing.T) {
	server := testTransferServerNew(t)
	key := server.peer.PublicKey
	chain := [][]byte{testBlockData(0, 300), testBlockData(1, 300)}

	// data returns the height followed by the first blocks and the bytes.
	data := func(height uint64, blocks int, more []byte) []byte {
		var buffer bytes.Buffer
		protocol.BlockTransferWriteHeight(&buffer, height)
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
		{name: "two blocks", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(2, 2, nil))}, blocks: 2, reason: TransferEndComplete},
		{name: "height above the blocks requested", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(100, 2, nil))}, blocks: 2, reason: TransferEndComplete},
		{name: "height 1", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(1, 1, nil))}, blocks: 1, reason: TransferEndComplete},
		{name: "end of the data in a later data packet", packets: [][]byte{pdt.EncodeData(false, 0, 0, data(2, 2, nil))}, later: [][]byte{pdt.EncodeData(true, 1, 608, nil)}, blocks: 2, reason: TransferEndComplete},
		{name: "data after the last block", packets: [][]byte{pdt.EncodeData(false, 0, 0, data(2, 2, []byte{1}))}, err: errTransferDataAfterEnd, blocks: 2, terminate: 1, reason: TransferEndLocal},
		{name: "data after the last block, data complete", packets: [][]byte{pdt.EncodeData(true, 0, 0, data(2, 2, []byte{1}))}, err: errTransferDataAfterEnd, blocks: 2, reason: TransferEndComplete},
		{name: "block after the height", packets: [][]byte{pdt.EncodeData(false, 0, 0, data(1, 2, nil))}, err: errTransferDataAfterEnd, blocks: 1, terminate: 1, reason: TransferEndLocal},
	} {
		var blocks [][]byte
		var err error
		done := make(chan struct{})

		go func() {
			defer close(done)

			_, err = server.peer.BlockDownload(key, 0, []protocol.BlockRange{{Offset: 0, Limit: 2}}, func(data []byte, blockNumber uint64) error {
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
