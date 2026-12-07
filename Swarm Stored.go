/*
File Name:  Swarm Stored.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Which blocks and files a peer stores (whitepaper § Swarm): Request stored data, and the answers Stored data and Not available.
*/

package core

import (
	"crypto/ed25519"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// swarmRequestTimeout is the time to wait for the answer to a request for stored data.
var swarmRequestTimeout = 10 * time.Second

// swarmRequestsMax is the highest count of requests that SwarmRequestStored sends to learn what a peer stores of one list of block ranges and file ranges.
// A further request is sent while the answer sets MORE; an answer of one packet lists at most 70 block ranges, 62 files, or 69 byte ranges of one file.
const swarmRequestsMax = 256

// Errors of a request for stored data.
var (
	ErrSwarmNotAvailable = errors.New("swarm: the peer stores no data of the blockchain") // The peer answered Not available.
	ErrSwarmNoAnswer     = errors.New("swarm: no answer to the request for stored data")  // No answer arrived within swarmRequestTimeout.
	ErrSwarmAnswer       = errors.New("swarm: invalid answer to the request for stored data")
	ErrSwarmVersion      = errors.New("swarm: the version stored changed between the answers")
	ErrSwarmRequests     = errors.New("swarm: the answers are not complete after the max count of requests")
)

// storedFile returns the size of the file and the byte ranges of it that the peer stores in the warehouse, in ascending order: the whole file, or fragments of it.
// No byte range is a file it stores no data of.
func (backend *Backend) storedFile(hash []byte) (fileSize uint64, ranges []protocol.ByteRange) {
	if backend.UserWarehouse == nil {
		return 0, nil
	}

	fileSize, stored, _ := backend.UserWarehouse.StoredRanges(hash)
	for _, part := range stored {
		ranges = append(ranges, protocol.ByteRange{Offset: part.Offset, Size: part.Size})
	}

	return fileSize, ranges
}

// storedFileData returns the size of the file, and the size of the file data that the peer stores from the offset on without a gap. It is 0 if the peer stores no file data at the offset.
func (backend *Backend) storedFileData(hash []byte, offset uint64) (fileSize, size uint64) {
	fileSize, ranges := backend.storedFile(hash)

	for _, part := range ranges {
		if offset >= part.Offset && offset-part.Offset < part.Size {
			return fileSize, part.Size - (offset - part.Offset)
		}
	}

	return fileSize, 0
}

// byteRangeEnd returns the offset behind the byte range. A byte range that reaches beyond the highest offset ends there.
func byteRangeEnd(offset, size uint64) (end uint64) {
	if size > math.MaxUint64-offset {
		return math.MaxUint64
	}

	return offset + size
}

// byteRangesWithin returns the bytes of the byte ranges, which are in ascending order, that lie within the byte range of the offset and the size.
func byteRangesWithin(ranges []protocol.ByteRange, offset, size uint64) (within []protocol.ByteRange) {
	end := byteRangeEnd(offset, size)

	for _, part := range ranges {
		if first, last := max(part.Offset, offset), min(byteRangeEnd(part.Offset, part.Size), end); first < last {
			within = append(within, protocol.ByteRange{Offset: first, Size: last - first})
		}
	}

	return within
}

// byteRangesValid returns whether the byte ranges are a file entry of an answer to the file range: each has at least one byte and lies within the file range, and they are in ascending order.
func byteRangesValid(ranges []protocol.ByteRange, file protocol.FileRange) bool {
	offset, end := file.Offset, byteRangeEnd(file.Offset, file.Size)

	for _, part := range ranges {
		if part.Size == 0 || part.Offset < offset || part.Size > math.MaxUint64-part.Offset || part.Offset+part.Size > end {
			return false
		}
		offset = part.Offset + part.Size
	}

	return true
}

// swarmStored returns what the peer stores of a request for stored data: the version of the blockchain that it stores, the blocks of the requested block ranges
// that it stores in that version, in the order of the request, and for each file range the byte ranges that it stores within the requested byte range.
// available is false if the peer stores no block of the blockchain and no data of the files.
func (backend *Backend) swarmStored(blockchainPublicKey ed25519.PublicKey, blocks []protocol.BlockRange, files []protocol.FileRange) (stored *protocol.SwarmStored, available bool) {
	stored = &protocol.SwarmStored{}

	version, _, _, found := backend.storedBlockchain(blockchainPublicKey)
	if found {
		stored.Version = version
		available = true

		ranges, _ := backend.storedBlocks(blockchainPublicKey, version)
		for _, target := range blocks {
			stored.Blocks = append(stored.Blocks, blockRangesStored(target, ranges)...)
		}
	}

	for _, file := range files {
		_, ranges := backend.storedFile(file.Hash)
		stored.Files = append(stored.Files, byteRangesWithin(ranges, file.Offset, file.Size))
		available = available || len(ranges) > 0
	}

	return stored, available
}

// swarmPayloadMax returns the max size of the payload of a Swarm message to the peer whose packet does not exceed 1232 bytes.
// To a peer that is reached via a relay the packet is the one of the Relay message that carries it.
func (peer *PeerInfo) swarmPayloadMax() int {
	if peer.relayPeer != nil {
		return protocol.SwarmPayloadMaxRelay
	}

	return protocol.SwarmPayloadMax
}

// cmdSwarmRequestStored answers a request for stored data with what the peer stores of it, or with Not available if it stores no data of the blockchain.
// The answer is one packet of at most 1232 bytes: an answer that does not fit ends early and sets MORE. It has the sequence of the request.
// The answer to a request that arrived in a Relay message is sent in a Relay message to that relay.
func (peer *PeerInfo) cmdSwarmRequestStored(msg *protocol.MessageSwarm) {
	var packetRaw []byte
	var err error

	if stored, available := peer.Backend.swarmStored(msg.BlockchainPublicKey, msg.RequestBlocks, msg.RequestFiles); available {
		packetRaw, _, _, err = protocol.EncodeSwarmStored(msg.BlockchainPublicKey, stored, peer.swarmPayloadMax())
	} else {
		packetRaw, err = protocol.EncodeSwarmNotAvailable(msg.BlockchainPublicKey)
	}

	if err != nil {
		peer.Backend.LogError("cmdSwarmRequestStored", "encoding the answer to %x: %v\n", peer.PublicKey, err)
		return
	}

	peer.sendSwarm(packetRaw, msg.Sequence)
}

// cmdSwarmAnswer hands an answer to a request for stored data to the request that waits for it. An answer without the sequence of a request sent to the peer is dropped.
func (peer *PeerInfo) cmdSwarmAnswer(msg *protocol.MessageSwarm) {
	sequenceInfo, valid, _ := peer.Backend.networks.Sequences.ValidateSequence(peer.PublicKey, msg.Sequence, true, false)
	if !valid {
		return
	}

	// The channel holds one answer, and the sequence is valid for one.
	if answer, ok := sequenceInfo.Data.(chan *protocol.MessageSwarm); ok {
		answer <- msg
	}
}

// swarmRequest sends one request for stored data to the peer and waits for the answer. The request names as many of the block ranges, then of the file ranges, as fit into a packet of 1232 bytes.
// It returns the answer, Stored data or Not available, and the count of block ranges and file ranges that the request named.
func (peer *PeerInfo) swarmRequest(blockchainPublicKey ed25519.PublicKey, blocks []protocol.BlockRange, files []protocol.FileRange) (answer *protocol.MessageSwarm, countBlocks, countFiles int, err error) {
	packetRaw, countBlocks, countFiles, err := protocol.EncodeSwarmRequestStored(blockchainPublicKey, blocks, files, peer.swarmPayloadMax())
	if err != nil {
		return nil, 0, 0, err
	}

	// A virtual peer has no count of sequences that is shared by the requests to that peer: its sequence is a random one.
	answers := make(chan *protocol.MessageSwarm, 1)

	var sequence *protocol.SequenceExpiry
	if peer.isVirtual {
		sequence = peer.Backend.networks.Sequences.ArbitrarySequence(peer.PublicKey, answers)
	} else {
		sequence = peer.Backend.networks.Sequences.NewSequence(peer.PublicKey, &peer.messageSequence, answers)
	}

	if err = peer.sendSwarm(packetRaw, sequence.SequenceNumber); err != nil {
		return nil, 0, 0, err
	}

	select {
	case answer = <-answers:
	case <-time.After(swarmRequestTimeout):
		return nil, 0, 0, ErrSwarmNoAnswer
	}

	if !answer.BlockchainPublicKey.Equal(blockchainPublicKey) {
		return nil, 0, 0, ErrSwarmAnswer
	}

	return answer, countBlocks, countFiles, nil
}

// SwarmRequestStored requests from the peer which blocks of the block ranges and which data of the file ranges it stores. The blockchain is the one of the swarm.
// A file range names a file by its hash and a byte range of it: the whole file is the offset 0 with a size at or above the size of the file.
// It returns the version of the blockchain that the peer stores, the blocks of the block ranges that it stores in that version, as block ranges in ascending order,
// and for each file range, in the order given, the byte ranges that the peer stores within it, in ascending order. No byte range is a file the peer stores no data of within the file range.
// A list that does not fit into one request, and an answer that sets MORE, are continued in further requests, at most swarmRequestsMax:
// after the last block that the answer lists, and behind the last byte range of its last file entry.
// The error is ErrSwarmNotAvailable if the peer stores no data of the blockchain, and ErrSwarmNoAnswer if it does not answer. Blocking until the last answer arrived.
func (peer *PeerInfo) SwarmRequestStored(blockchainPublicKey ed25519.PublicKey, blocks []protocol.BlockRange, files []protocol.FileRange) (version uint64, blocksStored []protocol.BlockRange, filesStored [][]protocol.ByteRange, err error) {
	// The request names block ranges in ascending order that do not touch: the answer is then in ascending order, and each block range of it lies in one of the request.
	blocks = blockRangesMerge(blocks)

	// continued is whether the first file range of the request is the remainder of the file range that the last file entry of the answers before is for.
	continued := false

	for request := 0; request == 0 || len(blocks) > 0 || len(files) > 0; request++ {
		if request == swarmRequestsMax {
			return 0, nil, nil, ErrSwarmRequests
		}

		answer, countBlocks, countFiles, err := peer.swarmRequest(blockchainPublicKey, blocks, files)
		if err != nil {
			return 0, nil, nil, err
		} else if answer.Control == protocol.SwarmControlNotAvailable {
			return 0, nil, nil, ErrSwarmNotAvailable
		}

		stored := &answer.Stored
		if request > 0 && stored.Version != version {
			return 0, nil, nil, ErrSwarmVersion
		}
		version = stored.Version

		// The answer lists blocks of the request in ascending order, and no more file entries than the request has file ranges. Each file entry lists byte ranges within its file range.
		last, listed := uint64(0), false
		for _, answered := range stored.Blocks {
			if inside := blockRangesStored(answered, blocks[:countBlocks]); len(inside) != 1 || inside[0] != answered || listed && answered.Offset <= last {
				return 0, nil, nil, ErrSwarmAnswer
			}
			last, listed = blockRangeLast(answered), true
		}
		if len(stored.Files) > countFiles || !stored.More && len(stored.Files) != countFiles {
			return 0, nil, nil, ErrSwarmAnswer
		}
		for n, ranges := range stored.Files {
			if !byteRangesValid(ranges, files[n]) {
				return 0, nil, nil, ErrSwarmAnswer
			}
		}

		blocksStored = append(blocksStored, stored.Blocks...)
		for n, ranges := range stored.Files {
			if n == 0 && continued {
				filesStored[len(filesStored)-1] = append(filesStored[len(filesStored)-1], ranges...)
			} else {
				filesStored = append(filesStored, ranges)
			}
		}
		continued = false

		// The answer is complete up to the last block it lists. With a file entry, or without MORE, it is complete for the block ranges of the request.
		// With MORE its last file entry is complete up to the end of its last byte range, and complete if it has no byte range.
		switch {
		case !stored.More:
			blocks = blocks[countBlocks:]
			files = files[countFiles:]

		case len(stored.Files) > 0:
			blocks = blocks[countBlocks:]
			files = files[len(stored.Files)-1:]

			if ranges := stored.Files[len(stored.Files)-1]; len(ranges) > 0 {
				last := ranges[len(ranges)-1]
				if end := byteRangeEnd(files[0].Offset, files[0].Size); last.Offset+last.Size < end {
					files = append([]protocol.FileRange{{Hash: files[0].Hash, Offset: last.Offset + last.Size, Size: end - (last.Offset + last.Size)}}, files[1:]...)
					continued = true
					continue
				}
			}

			files = files[1:]

		case listed:
			blocks = blockRangesAfter(blocks, last)

		default:
			// An answer that ends early and lists nothing gives no block or file to continue after.
			return 0, nil, nil, ErrSwarmAnswer
		}
	}

	return version, blocksStored, filesStored, nil
}

// blockRangesMerge returns the blocks of the block ranges as block ranges in ascending order that neither overlap nor touch. A block range without a block is left out.
func blockRangesMerge(blocks []protocol.BlockRange) (merged []protocol.BlockRange) {
	sorted := make([]protocol.BlockRange, 0, len(blocks))
	for _, target := range blocks {
		if target.Limit > 0 {
			sorted = append(sorted, target)
		}
	}

	slices.SortFunc(sorted, func(a, b protocol.BlockRange) int {
		if a.Offset < b.Offset {
			return -1
		} else if a.Offset > b.Offset {
			return 1
		}
		return 0
	})

	for _, target := range sorted {
		if count := len(merged); count > 0 {
			// The block range starts within the one before it, or at the block that follows it.
			if previousLast := blockRangeLast(merged[count-1]); previousLast == math.MaxUint64 || target.Offset <= previousLast+1 {
				if last := max(previousLast, blockRangeLast(target)); last-merged[count-1].Offset == math.MaxUint64 {
					// All block numbers: the count of blocks does not fit into 64 bits, the last block number is left out.
					merged[count-1].Limit = math.MaxUint64
				} else {
					merged[count-1].Limit = last - merged[count-1].Offset + 1
				}
				continue
			}
		}

		merged = append(merged, protocol.BlockRange{Offset: target.Offset, Limit: blockRangeLast(target) - target.Offset + 1})
	}

	return merged
}

// blockRangesAfter returns the blocks of the block ranges with a number above the given one. The block ranges are in ascending order.
func blockRangesAfter(blocks []protocol.BlockRange, number uint64) (after []protocol.BlockRange) {
	for _, target := range blocks {
		last := blockRangeLast(target)
		if target.Limit == 0 || last <= number {
			continue
		}

		first := max(target.Offset, number+1)
		after = append(after, protocol.BlockRange{Offset: first, Limit: last - first + 1})
	}

	return after
}
