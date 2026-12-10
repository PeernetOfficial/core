/*
File Name:  File Find.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Finding the file record that a URI names (whitepaper § Blockchain; § File Discovery, URI).

The file record is searched for in the blocks of the blockchain of the publisher: in the blocks that the peer stores, which are its own blockchain or the blocks in the blockchain cache,
and then in the blocks of the peers that store data of the blockchain. They are found by a lookup for the blockchain, and their blocks are requested with Get Block.
Each block is checked against the signature of the publisher. A File ID of UUID version 7 is searched for by its time. A File ID of another version, and a folder and file name,
are searched for by reading the blocks from block 0 upwards.
*/

package core

import (
	"cmp"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strings"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/protocol"
)

// Errors of FindFile.
var (
	// The URI names no file record: it is the URI of a peer, or its Peer ID is not one.
	ErrFindFileURI = errors.New("find file: the URI names no file record")

	// Each block that the search needs was read, and none has a file record that the URI names.
	ErrFindFileNotFound = errors.New("find file: the blockchain has no file record that the URI names")

	// A block that the search needs was not read: no peer was found that stores it, or none of them sent it.
	ErrFindFileUnavailable = errors.New("find file: a block of the blockchain that the search needs is not available")

	ErrFindFileStopped = errors.New("find file: stopped")
)

// FindFile finds the file record that the URI names, in the blockchain of the publisher. Closing stop ends the search: it returns ErrFindFileStopped.
// It returns the file record with the version of the blockchain and the number of the block that holds it: FileDownload takes the three. folder is true if the URI names a folder; no file record is returned then.
//
// The file record is searched for in the blocks that the peer stores: its own blockchain, or the blocks that the blockchain cache stores of the blockchain.
// If it is not found there and the blockchain is the one of another peer, a lookup for the blockchain follows, see FindBlockchain. Each peer that it reports is asked which blocks it stores,
// after a lookup for the peer if it is not in the peer list. The search then runs in the highest version of the blockchain that a peer stores, the peer itself included,
// and reads the blocks that it needs: the ones that the peer stores itself, and the others with Get Block from a peer that stores them. A peer that does not send a block that it stores is not requested again.
// If no peer sends a block of that version, the search runs in the version below it.
// Each block is checked: it is signed by the publisher, and it is of the version and has the block number that the search reads.
// A block that is requested is stored in the blockchain cache, which keeps it for the time of the setting CacheURIHours if the setting CacheURI is on.
//
// A URI with a File ID of UUID version 7 is searched for by the time of the File ID: the File IDs of a blockchain are in the order of their time, so the block is found by a binary search over the blocks that are stored.
// A URI with a File ID of another version is searched for in each block that is stored, from block 0 upwards.
//
// A URI with folder and file name is searched for from block 0 upwards, in the blocks that follow each other without a gap. The search ends at the first file record that the path names:
// one with the folder and the file name of the path is the file record that the URI names, and one in the folder of the path, or in a folder below it, makes it the URI of a folder.
// A path that ends in "/" names a folder only. Folder and file name are compared without regard to case.
//
// It returns ErrFindFileNotFound if each block that the search needs was read and none has such a file record, and ErrFindFileUnavailable if a block that it needs was not read.
// A URI of a peer, which names no file record, returns ErrFindFileURI.
func (backend *Backend) FindFile(uri *URI, stop <-chan struct{}) (file blockchain.BlockRecordFile, version, blockNumber uint64, folder bool, err error) {
	if uri == nil || len(uri.PeerID) != ed25519.PublicKeySize {
		return file, 0, 0, false, ErrFindFileURI
	}

	target, err := newFileTarget(uri)
	if err != nil {
		return file, 0, 0, false, err
	}

	// The blocks that the peer stores. The own blockchain is stored whole.
	local := backend.fileFindLocal(uri.PeerID)
	isOwn := uri.PeerID.Equal(backend.peerPublicKey)

	if local != nil {
		if found, err := backend.fileFindSources(uri.PeerID, stop, []*blockSource{local}, target); err == nil || err == ErrFindFileStopped || isOwn {
			return found.file, found.version, found.blockNumber, found.folder, err
		}
	} else if isOwn {
		return file, 0, 0, false, ErrFindFileNotFound
	}

	// The blocks of the peers that store data of the blockchain, and the blocks that the peer stores.
	sources, _, _, err := backend.fileFindPeers(uri.PeerID, stop)
	if err != nil {
		return file, 0, 0, false, err
	} else if local != nil {
		sources = append([]*blockSource{local}, sources...)
	}

	found, err := backend.fileFindSources(uri.PeerID, stop, sources, target)

	return found.file, found.version, found.blockNumber, found.folder, err
}

// fileFound is the result of a search for a file record in the blocks of sources.
type fileFound struct {
	file        blockchain.BlockRecordFile // The file record that was found.
	version     uint64                     // Version of the blockchain that the search ran in.
	blockNumber uint64                     // Number of the block that holds the file record.
	folder      bool                       // Whether the target names a folder: no file record is returned then.
}

// fileFindSources searches for the file record that the target names in the blocks of the sources, which store blocks of the blockchain. The peer itself is the first source, if it is one.
// The search runs in the highest version that a source stores blocks of. If no source delivers a block of that version, none has shown that the version exists, and the search runs in the version below it.
// It returns ErrFindFileUnavailable if no source delivers a block. The version that the search ran in is returned with each other result.
func (backend *Backend) fileFindSources(publicKey ed25519.PublicKey, stop <-chan struct{}, sources []*blockSource, target *fileTarget) (found fileFound, err error) {
	sources = slices.Clone(sources)
	slices.SortStableFunc(sources, func(a, b *blockSource) int {
		return cmp.Compare(b.version, a.version)
	})

	for len(sources) > 0 {
		count := 1
		for count < len(sources) && sources[count].version == sources[0].version {
			count++
		}

		find := newFileFind(backend, publicKey, stop, sources[:count])
		found = fileFound{version: find.version}

		if found.file, found.blockNumber, found.folder, err = find.search(target); err == nil || err == ErrFindFileStopped || find.prove() {
			return found, err
		}

		sources = sources[count:]
	}

	return fileFound{}, ErrFindFileUnavailable
}

// fileTarget is what a search looks for in the file records of a blockchain: a File ID, or a path of folder and file name.
type fileTarget struct {
	isID bool      // Whether it is a File ID. Otherwise it is a path.
	id   uuid.UUID // File ID

	folder     []string // Path: the folders of the path as the path of a folder.
	isFile     bool     // Path: whether the path may name a file. A path that ends in "/" names a folder only.
	fileFolder string   // Path: the folder of the path as the path of a file.
	fileName   string   // Path: the file name of the path as the path of a file.
}

// newFileTarget returns what the URI names as the target of a search.
func newFileTarget(uri *URI) (target *fileTarget, err error) {
	switch uri.Type {
	case URIFileID:
		return &fileTarget{isID: true, id: uri.FileID}, nil

	case URIPath:
		target = &fileTarget{folder: strings.Split(strings.TrimSuffix(uri.Path, "/"), "/"), isFile: !strings.HasSuffix(uri.Path, "/")}

		if index := strings.LastIndex(uri.Path, "/"); index >= 0 {
			target.fileFolder, target.fileName = uri.Path[:index], uri.Path[index+1:]
		} else {
			target.fileName = uri.Path
		}

		return target, nil

	default:
		return nil, ErrFindFileURI
	}
}

// fileTagText returns the text of the tag of the file record. It is empty if the file record has no such tag.
func fileTagText(file *blockchain.BlockRecordFile, tagType uint16) string {
	if tag := file.GetTag(tagType); tag != nil {
		return tag.Text()
	}

	return ""
}

// match returns the first file record of the block that the target names. With a path, folder is true if that file record is in the folder of the path or in a folder below it:
// the path names a folder then, and no file record is returned.
func (target *fileTarget) match(block *blockchain.BlockDecoded) (file blockchain.BlockRecordFile, folder, found bool) {
	for _, record := range block.RecordsDecoded {
		record, ok := record.(blockchain.BlockRecordFile)
		if !ok {
			continue
		}

		if target.isID {
			if record.ID == target.id {
				return record, false, true
			}
			continue
		}

		recordFolder := fileTagText(&record, blockchain.TagFolder)

		if target.isFile && strings.EqualFold(recordFolder, target.fileFolder) && strings.EqualFold(fileTagText(&record, blockchain.TagName), target.fileName) {
			return record, false, true
		}

		// The folder of the file record is the folder of the path, or a folder below it: its first folders are those of the path.
		if folders := strings.Split(recordFolder, "/"); len(folders) >= len(target.folder) && slices.EqualFunc(folders[:len(target.folder)], target.folder, strings.EqualFold) {
			return file, true, true
		}
	}

	return file, false, false
}

// blockSource stores blocks of a blockchain in one version: the peer itself, or another peer.
type blockSource struct {
	peer    *PeerInfo                                         // The peer that stores the blocks. Nil for the blocks that the peer stores itself.
	version uint64                                            // Version of the blockchain that the blocks are of.
	stored  []protocol.BlockRange                             // The blocks stored, as block ranges in ascending order that do not overlap.
	read    func(blockNumber uint64) (raw []byte, found bool) // Returns a block that the peer stores itself.
}

// fileFindLocal returns the blocks that the peer stores of the blockchain: its own blockchain, or the blocks in the blockchain cache. It is nil if the peer stores no block of it.
func (backend *Backend) fileFindLocal(publicKey ed25519.PublicKey) (source *blockSource) {
	version, _, _, found := backend.storedBlockchain(publicKey)
	if !found {
		return nil
	}

	stored, read := backend.storedBlocks(publicKey, version)
	if len(stored) == 0 {
		return nil
	}

	return &blockSource{version: version, stored: stored, read: read}
}

// fileFindPeers looks up the peers that store data of the blockchain and asks each one which blocks it stores. It returns the peers that answered, once the lookup has ended and each peer was asked.
// owner is the blockchain record of the owner of the blockchain, if a peer reported the owner: the one with the latest time. The owner signed it, with the height of its blockchain as the count of blocks.
// reached is whether a peer answered the lookup, the peer of the trust list included: without one the peer has no connection that tells it anything about the blockchain.
// The error is ErrFindFileStopped if stop is closed before.
func (backend *Backend) fileFindPeers(publicKey ed25519.PublicKey, stop <-chan struct{}) (sources []*blockSource, owner *BlockchainStoring, reached bool, err error) {
	search, err := backend.FindBlockchain(publicKey)
	if err != nil {
		return nil, nil, false, err
	}

	asked := make(chan *blockSource)  // Peers that were asked: nil for a peer that did not answer with the blocks that it stores.
	cancel := make(chan struct{})     // Closed when the function returns.
	seen := make(map[string]struct{}) // Peers that are asked or were asked, by their Peer ID.
	asking := 0

	defer close(cancel)

	for storing, ended := search.Storing, search.TerminateSignal; ended != nil || asking > 0; {
		select {
		case <-stop:
			search.Terminate()
			return nil, nil, false, ErrFindFileStopped

		case result := <-storing:
			record := result.StoringNode.Info.(*BlockchainStoring)
			peer := record.Peer

			if peer.PublicKey.Equal(publicKey) && (owner == nil || record.Time.After(owner.Time)) {
				owner = record
			}

			if _, found := seen[string(peer.PublicKey)]; found {
				continue
			}
			seen[string(peer.PublicKey)] = struct{}{}
			asking++

			go func() {
				select {
				case asked <- backend.fileFindAsk(publicKey, peer):
				case <-cancel:
				}
			}()

		case <-ended:
			storing, ended = nil, nil

		case source := <-asked:
			asking--
			if source != nil {
				sources = append(sources, source)
			}
		}
	}

	return sources, owner, search.Answered(), nil
}

// fileFindAsk asks the peer which blocks of the blockchain it stores. It returns nil if the peer stores no data of the blockchain, and if it does not answer.
// A peer that is not in the peer list and that is not reached via a relay was reported by another peer: it is looked up first.
func (backend *Backend) fileFindAsk(publicKey ed25519.PublicKey, peer *PeerInfo) (source *blockSource) {
	if peer.isVirtual && peer.relayPeer == nil {
		if _, peer, _ = backend.FindNode(peer.PublicKey, backend.nodesDHT.TimeoutSearch); peer == nil {
			return nil
		}
	}

	version, stored, _, err := peer.SwarmRequestStored(publicKey, []protocol.BlockRange{{Offset: 0, Limit: math.MaxUint64}}, nil)
	if err != nil {
		return nil
	}

	return &blockSource{peer: peer, version: version, stored: stored}
}

// fileFind is a search for a file record in the blocks of a blockchain in one version.
type fileFind struct {
	backend   *Backend
	publicKey ed25519.PublicKey // Peer ID of the blockchain
	version   uint64            // Version of the blockchain
	stop      <-chan struct{}   // Closed to end the search.
	sources   []*blockSource    // The sources that blocks are read from, the peer itself first. A source that does not deliver a block that it stores is removed.
	end       uint64            // The block number after the highest block that a source stores, the removed ones included.
	proven    bool              // Whether a source delivered a block of the version: the version exists.
}

// newFileFind returns a search in the blocks of the sources, which store blocks of the blockchain in the same version. There is at least one source. A source may store no block.
func newFileFind(backend *Backend, publicKey ed25519.PublicKey, stop <-chan struct{}, sources []*blockSource) (find *fileFind) {
	find = &fileFind{backend: backend, publicKey: publicKey, version: sources[0].version, stop: stop, sources: slices.Clone(sources)}

	if stored := find.stored(); len(stored) > 0 {
		find.end = blockRangeLast(stored[len(stored)-1]) + 1
	}

	return find
}

// stopped returns whether the search is to end.
func (find *fileFind) stopped() bool {
	select {
	case <-find.stop:
		return true
	default:
		return false
	}
}

// stored returns the blocks that the sources store, as block ranges in ascending order that neither overlap nor touch.
func (find *fileFind) stored() (stored []protocol.BlockRange) {
	for _, source := range find.sources {
		stored = append(stored, source.stored...)
	}

	return blockRangesMerge(stored)
}

// blockRangesFrom returns the count of blocks that the block range with the block of the number holds from that block on. It is 0 if no block range holds the block. The block ranges do not overlap.
func blockRangesFrom(blocks []protocol.BlockRange, number uint64) (count uint64) {
	for _, target := range blocks {
		if number >= target.Offset && number-target.Offset < target.Limit {
			return target.Limit - (number - target.Offset)
		}
	}

	return 0
}

// blockRangesNext returns the lowest block number of the block ranges at or above the given one. The block ranges are in ascending order.
func blockRangesNext(blocks []protocol.BlockRange, number uint64) (next uint64, found bool) {
	for _, target := range blocks {
		if target.Limit == 0 || blockRangeLast(target) < number {
			continue
		}

		return max(target.Offset, number), true
	}

	return 0, false
}

// blockRangesCount returns the count of blocks of the block ranges, which do not overlap.
func blockRangesCount(blocks []protocol.BlockRange) (count uint64) {
	for _, target := range blocks {
		count += target.Limit
	}

	return count
}

// blockRangesAt returns the number of the block at the index in the block ranges, which are in ascending order and do not overlap. The index is below their count of blocks.
func blockRangesAt(blocks []protocol.BlockRange, index uint64) (number uint64) {
	for _, target := range blocks {
		if index < target.Limit {
			return target.Offset + index
		}
		index -= target.Limit
	}

	return 0
}

// read reads blocks from the block with the number first on, in ascending order without a gap and at most limit, and calls visit with each one until it returns false.
// They are read from the first source that stores the block first: the blocks of its block range from that block on. From another peer they are requested with Get Block,
// up to the next block that the peer stores itself. A source that does not deliver the block first is removed, and the next source that stores it is read from.
// It returns the count of blocks that visit was called with. It is 0 if no source delivered the block first: each source that stores it and was read from is removed then.
func (find *fileFind) read(first, limit uint64, visit func(block *blockchain.BlockDecoded) (more bool)) (count uint64) {
	for n := 0; n < len(find.sources) && !find.stopped(); {
		source := find.sources[n]

		stored := min(limit, blockRangesFrom(source.stored, first))
		if stored == 0 {
			n++
			continue
		}

		if source.peer != nil {
			for _, other := range find.sources {
				if next, found := blockRangesNext(other.stored, first); other.peer == nil && found && next > first {
					stored = min(stored, next-first)
				}
			}
		}

		if count = find.readSource(source, first, stored, visit); count > 0 {
			return count
		}

		find.sources = slices.Delete(find.sources, n, n+1)
	}

	return 0
}

// errFindFileEnd ends a transfer of blocks: the search needs no further block of it.
var errFindFileEnd = errors.New("find file: no further block of the transfer is needed")

// readSource reads the count of blocks from the block with the number first on from the source, which stores them, and calls visit with each one until it returns false.
// Each block is checked before: it is signed by the owner of the blockchain, is of the version of the search and has the block number that follows the one before it.
// The read ends at a block that is not valid, and at one that the source does not deliver. It returns the count of blocks that visit was called with.
func (find *fileFind) readSource(source *blockSource, first, limit uint64, visit func(block *blockchain.BlockDecoded) (more bool)) (count uint64) {
	// deliver checks the block and calls visit with it. It returns whether a further block is read.
	deliver := func(raw []byte) (more bool) {
		block, _, err := blockchain.DecodeBlockRaw(raw, find.publicKey)
		if err != nil || block.BlockchainVersion != find.version || block.Number != first+count || find.stopped() {
			return false
		}

		// A block that was requested is stored in the blockchain cache. Without a reason to keep blocks of the blockchain, and without room, it is not stored: it is then read for this search only.
		if cache := find.backend.GlobalBlockchainCache; cache != nil && source.peer != nil {
			cache.storeBlock(find.publicKey, raw, cacheReasonURI)
		}

		find.proven = true
		count++

		return visit(block) && count < limit
	}

	if source.peer == nil {
		for raw, found := source.read(first); found && deliver(raw); {
			raw, found = source.read(first + count)
		}

		return count
	}

	target := []protocol.BlockRange{{Offset: first, Limit: limit}}

	reader, _, err := source.peer.BlockTransferRequest(find.publicKey, find.version, target)
	if err != nil {
		return 0
	}

	reader = closeOnCancel(reader, find.stop)
	defer reader.Close()

	receiveBlocks(reader, target, func(data []byte, blockNumber uint64) error {
		if !deliver(data) {
			return errFindFileEnd
		}
		return nil
	})

	return count
}

// prove returns whether a source delivered a block of the version. If none did, the blocks that the sources store are read until one is delivered: a source that does not deliver its block is removed.
func (find *fileFind) prove() bool {
	for !find.proven && !find.stopped() {
		number, stored := blockRangesNext(find.stored(), 0)
		if !stored {
			break
		}

		find.read(number, 1, func(block *blockchain.BlockDecoded) (more bool) {
			return false
		})
	}

	return find.proven
}

// search searches for the file record that the target names in the blocks of the sources. blockNumber is the number of the block that holds it.
func (find *fileFind) search(target *fileTarget) (file blockchain.BlockRecordFile, blockNumber uint64, folder bool, err error) {
	if target.isID && target.id[6]>>4 == 7 {
		file, blockNumber, err = find.searchTime(target.id)
		return file, blockNumber, false, err
	}

	return find.searchBlocks(target)
}

// searchBlocks searches for the file record that the target names from block 0 upwards. It ends at the first file record that the target names.
// A path is searched for in the blocks that follow each other without a gap: the search ends at the first block that is not read.
// A File ID is searched for in each block that a source stores.
// It returns ErrFindFileNotFound if each block up to the highest one that a source stores was read, and ErrFindFileUnavailable otherwise.
func (find *fileFind) searchBlocks(target *fileTarget) (file blockchain.BlockRecordFile, blockNumber uint64, folder bool, err error) {
	found := false
	number, total := uint64(0), uint64(0) // The block that is read next, and the count of blocks that were read.

	for {
		if target.isID {
			var stored bool
			if number, stored = blockRangesNext(find.stored(), number); !stored {
				break
			}
		}

		count := find.read(number, math.MaxUint64, func(block *blockchain.BlockDecoded) (more bool) {
			file, folder, found = target.match(block)
			blockNumber = block.Number
			return !found
		})

		if found {
			return file, blockNumber, folder, nil
		} else if find.stopped() {
			return file, 0, false, ErrFindFileStopped
		} else if count == 0 && !target.isID {
			break
		}

		number += count
		total += count
	}

	if total != find.end {
		return file, 0, false, ErrFindFileUnavailable
	}

	return file, 0, false, ErrFindFileNotFound
}

// blockTimes are the times of the File IDs of UUID version 7 of a block.
type blockTimes struct {
	has      bool   // Whether the block has a file record with a File ID of UUID version 7.
	min, max uint64 // The lowest and the highest time of them, Unix time in milliseconds.
}

// fileIDTime returns the time of a File ID of UUID version 7, Unix time in milliseconds.
func fileIDTime(id uuid.UUID) uint64 {
	return binary.BigEndian.Uint64(id[:8]) >> 16
}

// searchTime searches for the file record with the File ID of UUID version 7 by its time (whitepaper § Blockchain): the File IDs of a blockchain are in the order of their time.
// A binary search over the blocks that the sources store finds the first block that may hold a File ID of that time; a block without a File ID of UUID version 7 is passed over.
// The blocks are then read from that one upwards, until one holds a File ID of a later time: File IDs of the same millisecond may be in blocks that follow each other.
// It returns ErrFindFileNotFound if no block is missing between the block before the first one and the block that ended the search, and ErrFindFileUnavailable otherwise.
func (find *fileFind) searchTime(id uuid.UUID) (file blockchain.BlockRecordFile, blockNumber uint64, err error) {
	idTime := fileIDTime(id)
	known := make(map[uint64]blockTimes) // The times of the blocks that were read, by their block number.
	found := false

	// times returns the times of the block. delivered is false if no source delivered it: the sources that store it are removed then, or the search is to end.
	times := func(number uint64) (result blockTimes, delivered bool) {
		if result, delivered = known[number]; delivered {
			return result, true
		}

		find.read(number, 1, func(block *blockchain.BlockDecoded) (more bool) {
			for _, record := range block.RecordsDecoded {
				if record, ok := record.(blockchain.BlockRecordFile); ok && record.ID == id {
					file, blockNumber, found = record, number, true
				} else if ok && record.ID[6]>>4 == 7 {
					recordTime := fileIDTime(record.ID)
					if !result.has || recordTime < result.min {
						result.min = recordTime
					}
					if !result.has || recordTime > result.max {
						result.max = recordTime
					}
					result.has = true
				}
			}

			known[number], delivered = result, true
			return false
		})

		return result, delivered
	}

search:
	for !find.stopped() {
		stored := find.stored()
		total := blockRangesCount(stored)

		// The binary search is over the index of a block in the blocks stored. Each block below the index low holds earlier times only.
		// The first block from the index high on that holds a time holds the time of the File ID or a later one.
		low, high := uint64(0), total

		for low < high {
			middle := low + (high-low)/2

			// The first block from the middle on that holds a time.
			probe, result := middle, blockTimes{}
			for ; probe < high; probe++ {
				var delivered bool
				if result, delivered = times(blockRangesAt(stored, probe)); found {
					return file, blockNumber, nil
				} else if !delivered {
					continue search
				} else if result.has {
					break
				}
			}

			if probe < high && result.max < idTime {
				low = probe + 1
			} else {
				high = middle
			}
		}

		// The blocks from the index low on, up to the first one that holds later times only.
		index := low
		for ; index < total; index++ {
			if result, delivered := times(blockRangesAt(stored, index)); found {
				return file, blockNumber, nil
			} else if !delivered {
				continue search
			} else if result.has && result.min > idTime {
				break
			}
		}

		// The File ID is in none of the blocks read. It is not in the blockchain if they are all the blocks between the block before them, which holds earlier times only,
		// and the block that ended the read, or the highest block that a source stores.
		first, last := uint64(0), find.end
		if low > 0 {
			first = blockRangesAt(stored, low-1) + 1
		}
		if index < total {
			last = blockRangesAt(stored, index)
		}

		if last-first != index-low {
			return file, 0, ErrFindFileUnavailable
		}

		return file, 0, ErrFindFileNotFound
	}

	return file, 0, ErrFindFileStopped
}
