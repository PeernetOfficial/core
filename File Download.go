/*
File Name:  File Download.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Download of a file from several peers in fragments (whitepaper § Blockchain, Hash Tree; § Transfer; § Swarm).

The peers are those that store data of the blockchain of the file record, found by a lookup for the blockchain, and the peers that the caller names. Each one is asked which byte ranges of the file it stores.
The hash tree of the file is requested first, then the last fragment of the file: its check includes its size, so a last fragment that is valid proves the file size of the file record.
The other fragments are then requested from several peers at the same time. Each fragment is checked against the hash tree when it is written to the warehouse, and is served to other peers from then on:
the file record is stored for the file once a fragment is stored, and the swarm of its blockchain is joined while the warehouse stores data of the file.
*/

package core

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// fileCompleteRetry is the time after which the move of a file whose fragments cover it to the files stored whole is tried again, see warehouse.CompleteFragments.
var fileCompleteRetry = time.Second

// fileTransferSlow is the time after which a transfer of a download is slow: the piece that it reads has taken longer, see fileTransferRun. For a fragment of 262,144 bytes that is a rate below 8.7 KB/s.
var fileTransferSlow = 30 * time.Second

// fileTransferBetter is the factor by which a peer that waits is the better bet for the piece of a transfer that is slow: its last piece took less than the time that the transfer has spent on its piece, divided by the factor.
const fileTransferBetter = 2

// Errors of a download of a file.
var (
	// No peer answered that it stores data of the file, and the file size of the file record is not proven.
	ErrFileDownloadNoPeer = errors.New("file download: no peer was found that stores data of the file")

	// Peers store data of the file, and none of them sent the hash tree and a last fragment that are valid for the file size of the file record: the file record states another size than the file has, or the peers sent other data.
	ErrFileDownloadRecord = errors.New("file download: no peer sent the hash tree and the last fragment of a file of the size")

	// The warehouse stores the file, or its last fragment, with another size: that size is the one of the file. Nothing is deleted.
	ErrFileDownloadSize = errors.New("file download: the warehouse stores the file with another size")

	// The file size is proven and no peer is left to request a missing fragment from. The fragments stored stay, and a further call continues.
	ErrFileDownloadIncomplete = errors.New("file download: no peer is left that stores a fragment that is missing")

	ErrFileDownloadStopped = errors.New("file download: stopped")
	ErrFileDownloadRunning = errors.New("file download: a download of the file is running")
)

// fileDownloads are the downloads of files that are running, by the hash of the file.
type fileDownloads struct {
	sync.Mutex
	running map[string]struct{}
}

// start registers the download of the file. It returns false if one is running.
func (downloads *fileDownloads) start(hash []byte) bool {
	downloads.Lock()
	defer downloads.Unlock()

	if _, running := downloads.running[string(hash)]; running {
		return false
	} else if downloads.running == nil {
		downloads.running = make(map[string]struct{})
	}
	downloads.running[string(hash)] = struct{}{}

	return true
}

// end removes the download of the file.
func (downloads *fileDownloads) end(hash []byte) {
	downloads.Lock()
	defer downloads.Unlock()

	delete(downloads.running, string(hash))
}

// The state of a fragment of a file that is downloaded.
const (
	fragmentMissing = iota // The warehouse does not store the fragment, and no transfer reads it.
	fragmentReading        // A transfer reads the fragment.
	fragmentStored         // The warehouse stores the fragment.
)

// fileSource is a peer that stores data of a file that is downloaded.
type fileSource struct {
	peer   *PeerInfo
	stored []protocol.ByteRange // Byte ranges of the file that the peer stores, in ascending order.

	// Whether a transfer was requested from the peer in this download. It is read and written by run only.
	requested bool

	// Whether a transfer with the peer finished a piece, see fileTransferRun. It is false if none finished, and from when a transfer with the peer was ended as slow until one finishes a piece.
	// The mutex of the download synchronizes the access to it and to last.
	finished bool

	// Time that the last piece took that a transfer with the peer finished. It is 0 for a piece that started and ended within one step of the clock.
	last time.Duration
}

// fileTransfer is what a transfer of a download requests: the hash tree of the file, or fragments of it.
type fileTransfer struct {
	tree  bool   // The hash tree of the file.
	proof bool   // The last fragment of the file, which proves the file size: first is its number, and count is 1.
	first uint64 // Fragments: number of the first fragment.
	count uint64 // Fragments: count of fragments, which follow each other.
}

// fileTransferRun is a transfer of a download that is running. Its time is taken piece by piece: a piece is a fragment of the file, or 262,144 bytes of the hash tree, which is the size of a fragment.
// A last fragment that is shorter is a piece, and so is the end of a hash tree.
type fileTransferRun struct {
	source   *fileSource
	transfer fileTransfer
	cancel   chan struct{} // Closed to end the transfer: when the download returns, and when the transfer is ended as slow.
	piece    uint64        // Hash tree: count of bytes that are stored of the piece that the transfer reads. It is read and written by the transfer only.

	// The fields below are read and written by run only.
	slow        bool        // Whether the transfer was ended as slow.
	replacement *fileSource // The peer that is requested in place of a transfer that was ended as slow, once the transfer has ended.

	// The mutex of the download synchronizes the access to the fields below.
	number  uint64    // Fragments: number of the fragment that the transfer reads.
	started time.Time // Time at which the piece started that the transfer reads. The first piece starts when the transfer is requested.
}

// fileTransferEnd is how a transfer of a download ended.
type fileTransferEnd struct {
	run      *fileTransferRun
	stored   bool  // Whether data of the transfer was stored: a fragment, or nodes of the hash tree.
	complete bool  // Hash tree: whether the warehouse stores the whole hash tree.
	invalid  bool  // Whether the peer sent a node or a fragment that is not valid.
	err      error // An error that ends the download.
}

// fileDownload is a download of a file that is running.
type fileDownload struct {
	backend             *Backend
	blockchainPublicKey ed25519.PublicKey
	fileID              uuid.UUID // File ID of the file record.
	version             uint64    // Version of the blockchain that the block of the file record is of.
	blockNumber         uint64    // Number of the block that holds the file record.
	hash                []byte
	fileSize            uint64
	total               uint64        // Count of fragments of the file.
	cancel              chan struct{} // Closed when the download returns.

	// The fields below are read and written by run only.
	treeStored bool // Whether the warehouse stores the whole hash tree. A file of at most one fragment has none.
	proven     bool // Whether the warehouse stores the last fragment of the file: the file size is the one of the file.
	proving    bool // Whether a transfer for the hash tree or for the last fragment is running.

	sync.Mutex         // Synchronizes the access to the fields below.
	fragments  []uint8 // State of each fragment. It is set once the file size is proven: 1 byte per fragment, 4 MB for a file of 1 TB.
	missing    uint64  // Count of fragments that the warehouse does not store.
}

// FileDownload downloads the file of a file record into the warehouse, from several peers at the same time. The file record is one that FindFile returned,
// with the version of the blockchain and the number of the block that holds it: the hash and the size of the file are those of the file record, and the blockchain is the one of its owner.
// It returns nil once the warehouse stores the file whole. The fragments that the warehouse stores of the file are kept: a download that ended before the file was whole is continued by a further call.
// The file is requested from the peers that a lookup for the blockchain reports, see FindBlockchain, and from the peers given, which may be none: they are asked first, without the wait for the lookup.
// A peer that the lookup reports and that is not in the peer list is looked up first, see FindNode. Each peer is asked which byte ranges of the file it stores, and takes part once it answers that it stores some.
// transfers is the highest count of transfers that run at the same time, each with another peer. Closing stop ends the download: it returns ErrFileDownloadStopped once its transfers have ended,
// which a transfer that waits for its first lite packet does when that wait ends. A file without data is stored without a peer.
//
// The hash tree of the file is requested first, and then the last fragment of the file, each from one peer at a time. The last fragment is valid only with the file size of the file record:
// until it is stored, nothing but the hash tree is stored of the file. The other fragments are then requested, a transfer for the fragments that follow each other, which the peer stores and which are missing:
// it starts at the first fragment of the longest such row, or at its middle if another transfer reads the fragment before the row, and ends at a fragment that is stored or that another transfer reads.
// A peer that sends a node or a fragment that is not valid, or whose transfer ends without data that was stored, is not requested again by this call.
// A peer whose transfer ends after data of it was stored waits for a transfer again. The peers that wait are requested in this order: first the peers that were not requested yet,
// then the peers that finished a fragment, the one whose last fragment took the shortest time first, then the peers that were requested and finished none.
// Each 262,144 bytes of the hash tree, which is the size of a fragment, and the end of the hash tree count as a fragment for it.
//
// A transfer is slow once the fragment that it reads has taken longer than 30 seconds, which is a rate below 8.7 KB/s for a fragment of 262,144 bytes. A transfer that is slow is ended
// if a peer that waits stores that fragment and is the better bet: it was not requested yet, or its last fragment took less than half of the time that the transfer has spent on its fragment.
// That peer is then requested for the fragment and the fragments that follow it. The peer of the transfer that was ended waits for a transfer again, also if no data of the transfer was stored.
// It is requested with the peers that finished none, and is the better bet again once it has finished a fragment. A transfer that is slow continues while no such peer waits.
// A transfer for the hash tree is slow once 262,144 bytes of the hash tree, or its end, have taken longer than 30 seconds: each peer that waits stores the hash tree, and is requested for the nodes that follow the ones stored.
//
// A fragment that is stored is reported and served to other peers. With the first fragment that is stored, the file record is stored as one that the file was downloaded for,
// see warehouse.AddRecord, and a call for a file that the warehouse stores data of stores it as well: a file may be downloaded for several file records, of one blockchain or of several.
// The swarm of the blockchain is joined while the warehouse stores data of the file, also after a start, and is left once no file that was downloaded for the blockchain is left, see swarmsDue.
// Each peer that sent a fragment that is stored is a participant that the Join is sent to. No file record is stored for a file of the own blockchain, whose swarm is joined once it has a block.
// The blocks that the blockchain cache stores of the blockchain are kept while the warehouse stores a file that was downloaded for it, see BlockchainCache.downloaded:
// among them the blocks that FindFile requested to find the file record.
//
// It returns ErrFileDownloadNoPeer if the file size is not proven and no peer stores data of the file, ErrFileDownloadRecord if no peer that stores data of the file sent a hash tree and a last fragment that are valid,
// and ErrFileDownloadIncomplete if the file size is proven and no peer is left for a fragment that is missing. What the warehouse stores of the file with another file size is deleted, see warehouse.DeleteFragments,
// unless it is the whole file or includes its last fragment: that size is proven, and ErrFileDownloadSize is returned. One download of a file runs at a time: a second call returns ErrFileDownloadRunning.
// The progress is read from the warehouse, see warehouse.StoredRanges.
func (backend *Backend) FileDownload(file blockchain.BlockRecordFile, version, blockNumber uint64, peers []*PeerInfo, transfers int, stop <-chan struct{}) (err error) {
	blockchainPublicKey, hash, fileSize := file.OwnerPublicKey, file.Hash, file.Size

	if backend.UserWarehouse == nil {
		return errors.New("file download: no warehouse")
	} else if _, err = warehouse.ValidateHash(hash); err != nil {
		return errors.New("file download: invalid hash of the file")
	} else if len(blockchainPublicKey) != ed25519.PublicKeySize {
		return errors.New("file download: invalid Peer ID of the blockchain")
	} else if transfers < 1 {
		return errors.New("file download: invalid count of transfers")
	}

	if !backend.downloads.start(hash) {
		return ErrFileDownloadRunning
	}
	defer backend.downloads.end(hash)

	download := &fileDownload{backend: backend, blockchainPublicKey: blockchainPublicKey, fileID: file.ID, version: version, blockNumber: blockNumber, hash: hash, fileSize: fileSize, total: hashtree.Fragments(fileSize), cancel: make(chan struct{})}

	if whole, err := download.prepare(); whole || err != nil {
		return err
	}

	return download.run(peers, transfers, stop)
}

// prepare reads what the warehouse stores of the file. whole is true if it stores the file whole. What it stores with another file size is deleted if that size is not proven.
// A file without data is stored without a peer.
func (download *fileDownload) prepare() (whole bool, err error) {
	wh := download.backend.UserWarehouse

	if _, fileSize, status, _ := wh.FileExists(download.hash); status == warehouse.StatusOK {
		if fileSize != download.fileSize {
			return false, ErrFileDownloadSize
		}
		return true, download.join(nil)
	}

	fileSize, ranges, found := wh.StoredRanges(download.hash)
	if found && fileSize != download.fileSize {
		// The other size is proven if the last fragment of a file of that size is stored.
		if count := len(ranges); count > 0 && ranges[count-1].Offset+ranges[count-1].Size == fileSize {
			return false, ErrFileDownloadSize
		}

		if status, err := wh.DeleteFragments(download.hash); status != warehouse.StatusOK {
			return false, err
		}
		ranges = nil
	}

	if download.fileSize == 0 {
		if !slices.Equal(download.hash, protocol.HashData(nil)) {
			return false, ErrFileDownloadRecord
		}

		if _, status, err := wh.CreateFile(bytes.NewReader(nil)); status != warehouse.StatusOK {
			return false, err
		}
		return true, download.join(nil)
	}

	// The file record is stored for a file that fragments are stored of.
	if err = download.join(nil); err != nil {
		return false, err
	}

	_, _, download.treeStored = wh.HashTreeStored(download.hash)
	download.treeStored = download.treeStored || hashtree.Size(download.fileSize) == 0

	if count := len(ranges); count > 0 && ranges[count-1].Offset+ranges[count-1].Size == download.fileSize {
		download.prove()
	}

	return false, nil
}

// prove sets the file size as proven: the warehouse stores the last fragment of the file. The state of each fragment is set from what the warehouse stores.
func (download *fileDownload) prove() {
	_, ranges, _ := download.backend.UserWarehouse.StoredRanges(download.hash)

	download.Lock()
	defer download.Unlock()

	download.proven = true
	download.fragments = make([]uint8, download.total)
	download.missing = download.total

	for _, part := range ranges {
		for number := part.Offset / hashtree.FragmentSize; number < download.total && number*hashtree.FragmentSize-part.Offset < part.Size; number++ {
			download.fragments[number] = fragmentStored
			download.missing--
		}
	}
}

// run runs the download until the warehouse stores the file whole, or until an error ends it. It returns once its transfers have ended.
func (download *fileDownload) run(peers []*PeerInfo, transfers int, stop <-chan struct{}) (err error) {
	wh := download.backend.UserWarehouse

	reported := make(chan *PeerInfo)    // Peers that the lookup reports.
	asked := make(chan *fileSource)     // Peers that were asked what they store of the file: nil for a peer that stores no data of it.
	ended := make(chan fileTransferEnd) // Transfers that ended.
	lookupEnded := make(chan struct{})  // Closed when the lookup ended.
	seen := make(map[string]struct{})   // Peers that are asked or were asked, by their Peer ID.
	seen[string(download.backend.peerPublicKey)] = struct{}{}

	var waiting []*fileSource      // Peers that take part and have no transfer running, in the order in which they started to wait.
	var running []*fileTransferRun // Transfers that are running.
	var asking, sources int        // Count of peers that are being asked, and of peers that take part or took part.

	defer func() {
		close(download.cancel)

		for _, transfer := range running {
			if !transfer.slow {
				close(transfer.cancel)
			}
		}
		for range running {
			<-ended
		}
	}()

	ask := func(peer *PeerInfo) {
		if _, found := seen[string(peer.PublicKey)]; found {
			return
		}
		seen[string(peer.PublicKey)] = struct{}{}
		asking++

		go func() {
			select {
			case asked <- download.ask(peer):
			case <-download.cancel:
			}
		}()
	}

	for _, peer := range peers {
		ask(peer)
	}

	go download.lookup(reported, lookupEnded)

	for {
		// Each peer that waits is given a transfer, in the order in which they are requested, while fewer transfers run than the count allows.
		download.order(waiting)

		for n := 0; n < len(waiting) && len(running) < transfers; {
			transfer, found := download.next(waiting[n])
			if !found {
				n++
				continue
			}

			running = append(running, download.start(waiting[n], transfer, ended))
			waiting = slices.Delete(waiting, n, n+1)
		}

		// A transfer that is slow is ended if a peer that still waits is the better bet for the piece that it reads. That peer is requested in its place once the transfer has ended.
		// Whether there is such a transfer is checked with each pass, and at the time at which there may be one without a pass: nothing is sent for the check.
		slow, n, check := download.slowTransfer(time.Now(), running, waiting)
		if slow != nil {
			slow.replacement = waiting[n]
			waiting = slices.Delete(waiting, n, n+1)
			close(slow.cancel)
		}

		var recheck <-chan time.Time
		if !check.IsZero() {
			recheck = time.After(time.Until(check))
		}

		// Once every fragment is stored the file is stored whole. The move of the file may fail while its data is read, and is then tried again.
		var retry <-chan time.Time

		if download.proven && download.fragmentsMissing() == 0 {
			if complete, status, err := wh.CompleteFragments(download.hash); complete {
				return nil
			} else if status == warehouse.StatusOK {
				return ErrFileDownloadIncomplete
			} else if status != warehouse.StatusErrorRenameTempFile {
				return err
			}

			retry = time.After(fileCompleteRetry)
		} else if len(running) == 0 && asking == 0 && lookupEnded == nil {
			// No transfer runs and none was started, and no further peer follows.
			switch {
			case download.proven:
				return ErrFileDownloadIncomplete
			case sources == 0:
				return ErrFileDownloadNoPeer
			default:
				return ErrFileDownloadRecord
			}
		}

		select {
		case <-stop:
			return ErrFileDownloadStopped

		case peer := <-reported:
			ask(peer)

		case <-lookupEnded:
			lookupEnded = nil

		case source := <-asked:
			asking--
			if source != nil {
				sources++
				waiting = append(waiting, source)
			}

		case end := <-ended:
			running = slices.DeleteFunc(running, func(transfer *fileTransferRun) bool { return transfer == end.run })

			if end.run.transfer.tree || end.run.transfer.proof {
				download.proving = false
			}

			switch {
			case end.err != nil:
				return end.err
			case end.run.transfer.tree:
				download.treeStored = end.complete
			case end.run.transfer.proof && end.stored:
				download.prove()
			}

			// The peer that was the better bet is requested in place of a transfer that was ended as slow.
			var transfer fileTransfer
			var instead bool

			if waiting, transfer, instead = download.waitAfter(end, waiting); instead {
				running = append(running, download.start(end.run.replacement, transfer, ended))
			}

		case <-retry:
		case <-recheck:
		}
	}
}

// order sorts the peers that wait into the order in which they are requested: first the peers that were not requested yet, then the peers that finished a piece, the one whose last piece took the shortest time first,
// then the peers that were requested and finished none. Peers that are equal by that stay in the order in which they started to wait.
func (download *fileDownload) order(waiting []*fileSource) {
	download.Lock()
	defer download.Unlock()

	rank := func(source *fileSource) int {
		switch {
		case !source.requested:
			return 0
		case source.finished:
			return 1
		default:
			return 2
		}
	}

	slices.SortStableFunc(waiting, func(a, b *fileSource) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.last, b.last))
	})
}

// start requests the transfer from the peer. The transfer reports to ended how it ended.
func (download *fileDownload) start(source *fileSource, transfer fileTransfer, ended chan<- fileTransferEnd) (run *fileTransferRun) {
	run = &fileTransferRun{source: source, transfer: transfer, cancel: make(chan struct{}), number: transfer.first, started: time.Now()}
	source.requested = true

	go func() {
		ended <- download.transfer(run)
	}()

	return run
}

// slowTransfer returns a transfer that is slow and that is to be ended, with the number of the peer that is requested in its place: the first of the peers that wait
// that stores the piece that the transfer reads and that is the better bet. It marks the transfer as ended as slow, and its peer as one that finished no piece: the time of its last piece is reset.
// A transfer is slow once the piece that it reads has taken longer than fileTransferSlow. A peer is the better bet if it was not requested yet in this download,
// or if its last piece took less than the time that the transfer has spent on its piece, divided by fileTransferBetter.
// check is the time at which there may be such a transfer although no further peer starts to wait: a transfer becomes slow, or a peer that waits becomes the better bet
// as the time grows that a slow transfer has spent on its piece. It is the zero time if there is none, and now if a transfer is returned: the transfers after it were not checked.
func (download *fileDownload) slowTransfer(now time.Time, running []*fileTransferRun, waiting []*fileSource) (slow *fileTransferRun, number int, check time.Time) {
	download.Lock()
	defer download.Unlock()

	earliest := func(due time.Time) {
		if check.IsZero() || due.Before(check) {
			check = due
		}
	}

	for _, run := range running {
		spent := now.Sub(run.started)

		if run.slow {
			continue
		} else if spent <= fileTransferSlow {
			earliest(run.started.Add(fileTransferSlow))
			continue
		}

		for n, source := range waiting {
			if !download.stores(source, run) {
				continue
			} else if !source.requested || source.finished && fileTransferBetter*source.last < spent {
				run.slow, run.source.finished, run.source.last = true, false, 0

				return run, n, now
			} else if source.finished {
				earliest(run.started.Add(fileTransferBetter * source.last))
			}
		}
	}

	return nil, 0, check
}

// stores returns whether the peer stores the piece that the transfer reads: the fragment. Each peer that takes part stores the hash tree.
// The caller holds the mutex of the download.
func (download *fileDownload) stores(source *fileSource, run *fileTransferRun) bool {
	if run.transfer.tree {
		return true
	}

	offset := run.number * hashtree.FragmentSize
	size, _ := hashtree.FragmentLength(download.fileSize, offset)

	return byteRangesStore(source.stored, offset, size)
}

// waitAfter returns the peers that wait once a transfer has ended. Its peer waits again if data of the transfer was stored and all of it was valid, and if the transfer was ended as slow.
// The peer that was the better bet is requested in place of a transfer that was ended as slow: transfer is what is requested from it, see nextInstead. If there is none, instead is false and that peer waits again.
func (download *fileDownload) waitAfter(end fileTransferEnd, waiting []*fileSource) (after []*fileSource, transfer fileTransfer, instead bool) {
	if !end.invalid && (end.stored || end.run.slow) {
		waiting = append(waiting, end.run.source)
	}

	if source := end.run.replacement; source != nil {
		if transfer, instead = download.nextInstead(source, end.run); !instead {
			waiting = append(waiting, source)
		}
	}

	return waiting, transfer, instead
}

// nextInstead returns the transfer that is requested from the peer in place of a transfer that was ended as slow: for the piece that the transfer read.
// For a fragment it is that fragment and the fragments that follow it, each of which is missing and stored by the peer.
// If the fragment is stored by now, or read by another transfer, it is the transfer that is requested next from the peer, see next: so it is until the file size is proven.
func (download *fileDownload) nextInstead(source *fileSource, slow *fileTransferRun) (transfer fileTransfer, found bool) {
	if download.proven {
		download.Lock()

		if count := fragmentsFrom(download.fragments, source.stored, download.fileSize, slow.number); count > 0 {
			download.fragments[slow.number] = fragmentReading
			download.Unlock()

			return fileTransfer{first: slow.number, count: count}, true
		}

		download.Unlock()
	}

	return download.next(source)
}

// lookup looks up the peers that store data of the blockchain, and reports each one. It closes ended when the lookup ended.
func (download *fileDownload) lookup(reported chan<- *PeerInfo, ended chan<- struct{}) {
	defer close(ended)

	search, err := download.backend.FindBlockchain(download.blockchainPublicKey)
	if err != nil {
		return
	}

	for {
		select {
		case result := <-search.Storing:
			select {
			case reported <- result.StoringNode.Info.(*BlockchainStoring).Peer:
			case <-download.cancel:
				search.Terminate()
				return
			}

		case <-search.TerminateSignal:
			return

		case <-download.cancel:
			search.Terminate()
			return
		}
	}
}

// ask asks the peer which byte ranges of the file it stores. It returns nil if the peer stores no data of the file, and if it does not answer.
// A peer that is not in the peer list and that is not reached via a relay was reported by another peer: it is looked up first.
func (download *fileDownload) ask(peer *PeerInfo) (source *fileSource) {
	if peer.isVirtual && peer.relayPeer == nil {
		if _, peer, _ = download.backend.FindNode(peer.PublicKey, download.backend.nodesDHT.TimeoutSearch); peer == nil {
			return nil
		}
	}

	_, _, files, err := peer.SwarmRequestStored(download.blockchainPublicKey, nil, []protocol.FileRange{{Hash: download.hash, Offset: 0, Size: download.fileSize}})
	if err != nil || len(files) != 1 || len(files[0]) == 0 {
		return nil
	}

	return &fileSource{peer: peer, stored: files[0]}
}

// next returns the transfer that is requested next from the peer. found is false if there is none at this time.
// Until the file size is proven one transfer runs: for the hash tree, then for the last fragment. Its first fragment is marked as read by a transfer.
func (download *fileDownload) next(source *fileSource) (transfer fileTransfer, found bool) {
	if !download.proven {
		offsetLast := (download.total - 1) * hashtree.FragmentSize

		if download.proving {
			return transfer, false
		} else if !download.treeStored {
			transfer.tree = true
		} else if byteRangesStore(source.stored, offsetLast, download.fileSize-offsetLast) {
			transfer.proof, transfer.first, transfer.count = true, download.total-1, 1
		} else {
			return transfer, false
		}

		download.proving = true

		return transfer, true
	}

	download.Lock()
	defer download.Unlock()

	if transfer.first, transfer.count = nextFragments(download.fragments, source.stored, download.fileSize); transfer.count == 0 {
		return transfer, false
	}

	download.fragments[transfer.first] = fragmentReading

	return transfer, true
}

// byteRangesStore returns whether the byte ranges, which are in ascending order, include the bytes of the size at the offset.
func byteRangesStore(ranges []protocol.ByteRange, offset, size uint64) bool {
	for _, part := range ranges {
		if offset >= part.Offset && offset+size <= part.Offset+part.Size {
			return true
		}
	}

	return false
}

// nextFragments returns the fragments that a transfer requests next from a peer: the number of the first fragment and the count of fragments, which follow each other. The count is 0 if there are none.
// stored are the byte ranges of the file that the peer stores, in ascending order. A row is fragments that follow each other, each of which is missing and stored by the peer.
// The fragments are those of the longest row, of the last one if several have that length. If a transfer reads the fragment before the row, they are the second half of the row: that transfer reads on into the row.
func nextFragments(fragments []uint8, stored []protocol.ByteRange, fileSize uint64) (first, count uint64) {
	for _, part := range stored {
		start, end := fragmentsWhole(part, fileSize, uint64(len(fragments)))

		for number := start; number < end; number++ {
			if fragments[number] != fragmentMissing {
				continue
			}

			row := number
			for number < end && fragments[number] == fragmentMissing {
				number++
			}

			if number-row >= count {
				first, count = row, number-row
			}
		}
	}

	if count > 0 && first > 0 && fragments[first-1] == fragmentReading {
		first, count = first+count/2, count-count/2
	}

	return first, count
}

// fragmentsWhole returns the fragments that a byte range of the file includes whole: those with the numbers from start on that are below end. There is none if end is not above start.
// The last fragment of the file ends with the file. total is the count of fragments of the file.
func fragmentsWhole(part protocol.ByteRange, fileSize, total uint64) (start, end uint64) {
	start, end = part.Offset/hashtree.FragmentSize, (part.Offset+part.Size)/hashtree.FragmentSize
	if part.Offset%hashtree.FragmentSize != 0 {
		start++
	}
	if part.Offset+part.Size == fileSize {
		end = total
	}

	return start, end
}

// fragmentsFrom returns the count of fragments from the one with the number on, which follow each other, each of which is missing and stored by the peer. It is 0 if the fragment with the number is not.
// stored are the byte ranges of the file that the peer stores, in ascending order.
func fragmentsFrom(fragments []uint8, stored []protocol.ByteRange, fileSize, number uint64) (count uint64) {
	for _, part := range stored {
		if start, end := fragmentsWhole(part, fileSize, uint64(len(fragments))); number >= start && number < end {
			for number+count < end && fragments[number+count] == fragmentMissing {
				count++
			}

			return count
		}
	}

	return 0
}

// fragmentsMissing returns the count of fragments that the warehouse does not store.
func (download *fileDownload) fragmentsMissing() uint64 {
	download.Lock()
	defer download.Unlock()

	return download.missing
}

// fragmentClaim marks a fragment as read by the transfer. It returns false if the fragment is stored, or if another transfer reads it.
func (download *fileDownload) fragmentClaim(run *fileTransferRun, number uint64) bool {
	download.Lock()
	defer download.Unlock()

	if download.fragments[number] != fragmentMissing {
		return false
	}
	download.fragments[number] = fragmentReading
	run.number = number

	return true
}

// fragmentEnd sets a fragment that a transfer read as stored, or as missing. A fragment that is stored is a piece that the transfer finished.
func (download *fileDownload) fragmentEnd(run *fileTransferRun, number uint64, stored bool) {
	download.Lock()
	defer download.Unlock()

	if stored {
		download.fragments[number] = fragmentStored
		download.missing--
		run.pieceEnd(time.Now())
	} else {
		download.fragments[number] = fragmentMissing
	}
}

// pieceEnd sets the piece that the transfer reads as finished at the time: its peer has finished a piece, the time that it took is the one of the last piece of its peer, and the next piece of the transfer starts.
// The caller holds the mutex of the download.
func (run *fileTransferRun) pieceEnd(now time.Time) {
	run.source.finished, run.source.last = true, now.Sub(run.started)
	run.started = now
}

// pieceEnd sets the piece that the transfer reads as finished at the time, see fileTransferRun.pieceEnd.
func (download *fileDownload) pieceEnd(run *fileTransferRun, now time.Time) {
	download.Lock()
	defer download.Unlock()

	run.pieceEnd(now)
}

// hashTreeStored is called with the count of bytes of the hash tree that a transfer stored in one step, and with whether the hash tree is complete with them.
// A piece of the transfer is finished with each 262,144 bytes, and with the end of the hash tree.
func (download *fileDownload) hashTreeStored(run *fileTransferRun, size uint64, complete bool, now time.Time) {
	if run.piece += size; run.piece >= hashtree.FragmentSize {
		run.piece -= hashtree.FragmentSize
	} else if !complete {
		return
	}

	download.pieceEnd(run, now)
}

// transfer requests the hash tree or fragments of the file from the peer and stores them in the warehouse. It returns when the transfer ended.
func (download *fileDownload) transfer(run *fileTransferRun) (end fileTransferEnd) {
	end = fileTransferEnd{run: run}

	switch {
	case run.transfer.tree:
		download.transferHashTree(&end)
	case run.transfer.proof:
		download.transferProof(&end)
	default:
		download.transferFragments(&end)
	}

	return end
}

// transferHashTree requests the hash tree of the file from the peer. The nodes that are valid are stored, and a further transfer continues after them.
func (download *fileDownload) transferHashTree(end *fileTransferEnd) {
	wh := download.backend.UserWarehouse

	_, sizeBefore, _ := wh.HashTreeStored(download.hash)
	status, err := end.run.source.peer.hashTreeDownload(download.hash, download.fileSize, end.run.cancel, func(size uint64, complete bool) {
		download.hashTreeStored(end.run, size, complete, time.Now())
	})
	_, sizeAfter, complete := wh.HashTreeStored(download.hash)

	end.complete = complete
	end.stored = complete || sizeAfter > sizeBefore

	switch status {
	case warehouse.StatusOK:
	case warehouse.StatusErrorHashMismatch:
		end.invalid = true
	default:
		end.err = err
	}
}

// transferProof requests the last fragment of the file from the peer. It is stored if it is valid, which proves the file size.
func (download *fileDownload) transferProof(end *fileTransferEnd) {
	offset := (download.total - 1) * hashtree.FragmentSize
	size := download.fileSize - offset

	reader := download.request(end.run, offset, size)
	if reader == nil {
		return
	}
	defer reader.Close()

	if end.stored, end.invalid, end.err = download.fragment(reader, download.total-1, make([]byte, size)); end.stored {
		download.pieceEnd(end.run, time.Now())
		end.err = download.join(end.run.source)
	}
}

// transferFragments requests the fragments of the transfer from the peer, in one transfer, and stores each one that is valid.
// The transfer ends at a fragment that is stored or that another transfer reads, and at a fragment that is not valid.
func (download *fileDownload) transferFragments(end *fileTransferEnd) {
	first, count := end.run.transfer.first, end.run.transfer.count

	reader := download.request(end.run, first*hashtree.FragmentSize, count*hashtree.FragmentSize)
	if reader == nil {
		download.fragmentEnd(end.run, first, false)
		return
	}
	defer reader.Close()

	buffer := make([]byte, hashtree.FragmentSize)

	for number := first; number < first+count; number++ {
		if number > first && !download.fragmentClaim(end.run, number) {
			return
		}

		stored, invalid, err := download.fragment(reader, number, buffer)
		download.fragmentEnd(end.run, number, stored)

		if end.stored, end.invalid, end.err = end.stored || stored, invalid, err; !stored {
			return
		}

		if end.err = download.join(end.run.source); end.err != nil {
			return
		}
	}
}

// join stores the file record as one that the file was downloaded for, see warehouse.AddRecord, if the warehouse stores data of the file. The swarm of its blockchain is joined for it, see swarmsDue.
// The source is the peer that sent a fragment that is stored, if there is one: it is a participant that the Join is sent to. Whether a Join is due is checked at once for a file record or a participant that is new.
// The blockchain cache keeps the blocks that it stores of the blockchain, see BlockchainCache.downloaded: that is set with a file record that is new for the file, and with each call for a file that the warehouse stores data of.
// No file record is stored for a file of the own blockchain, whose swarm is joined once it has a block, and for a file whose data was deleted since.
func (download *fileDownload) join(source *fileSource) (err error) {
	if download.blockchainPublicKey.Equal(download.backend.peerPublicKey) {
		return nil
	}

	added, status, err := download.backend.UserWarehouse.AddRecord(download.hash, warehouse.FileRecord{Blockchain: download.blockchainPublicKey, FileID: download.fileID, Version: download.version, Block: download.blockNumber})
	if status == warehouse.StatusFileNotFound {
		return nil
	} else if status != warehouse.StatusOK {
		return err
	}

	if cache := download.backend.GlobalBlockchainCache; cache != nil && (added || source == nil) {
		if err := cache.downloaded(download.blockchainPublicKey); err != nil {
			download.backend.LogError("FileDownload", "keeping the blocks of blockchain %x for a file that was downloaded: %s\n", download.blockchainPublicKey, err.Error())
		}
	}

	if added {
		download.backend.swarmsWake()
	}
	if source != nil {
		download.backend.swarmParticipant(download.blockchainPublicKey, source.peer)
	}

	return nil
}

// request requests file data from the peer of the transfer: at most the limit from the offset on. It returns the reader of the file data, or nil if the peer does not send file data.
// The caller closes the reader, which ends the transfer. The transfer also ends when the download returns, and when it is ended as slow.
func (download *fileDownload) request(run *fileTransferRun, offset, limit uint64) (reader io.ReadCloser) {
	reader, _, _, _, err := run.source.peer.FileTransferRequest(download.hash, offset, limit)
	if err != nil {
		return nil
	}

	return closeOnCancel(reader, run.cancel)
}

// fragment reads the fragment with the number from the reader of a transfer and stores it in the warehouse.
// stored is false if the transfer ended before the fragment was read, and if the fragment is not valid: invalid is true then.
func (download *fileDownload) fragment(reader io.Reader, number uint64, buffer []byte) (stored, invalid bool, err error) {
	offset := number * hashtree.FragmentSize
	size, _ := hashtree.FragmentLength(download.fileSize, offset)

	if _, err = io.ReadFull(reader, buffer[:size]); err != nil {
		return false, false, nil
	}

	// A fragment that completes the file is stored also if the move of the file fails, see run.
	switch _, status, err := download.backend.UserWarehouse.WriteFragment(download.hash, download.fileSize, offset, buffer[:size]); status {
	case warehouse.StatusOK, warehouse.StatusErrorRenameTempFile:
		return true, false, nil
	case warehouse.StatusErrorHashMismatch:
		return false, true, nil
	default:
		return false, false, err
	}
}

// cancelReader is a reader of a transfer that is closed when the channel is closed.
type cancelReader struct {
	io.ReadCloser
	closed chan struct{}
	once   sync.Once
}

// closeOnCancel returns the reader of a transfer as one that is closed when cancel is closed, which ends the transfer. The caller closes the reader returned.
func closeOnCancel(reader io.ReadCloser, cancel <-chan struct{}) io.ReadCloser {
	wrapped := &cancelReader{ReadCloser: reader, closed: make(chan struct{})}

	go func() {
		select {
		case <-cancel:
			wrapped.Close()
		case <-wrapped.closed:
		}
	}()

	return wrapped
}

// Close closes the reader.
func (reader *cancelReader) Close() (err error) {
	reader.once.Do(func() {
		close(reader.closed)
		err = reader.ReadCloser.Close()
	})

	return err
}
