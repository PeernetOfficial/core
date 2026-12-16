/*
File Name:  File Search.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Finding file records by the keywords of their names (whitepaper § File Discovery).

The keywords of a text are looked up in DHT C. Each announcing peer that a lookup reports names blocks of its blockchain that contain the keyword.
The blocks are read: the ones that the peer stores from its own blockchain or the blockchain cache, and the other ones with Get Block from the announcing peer.
Each block is checked against the signature of the owner of the blockchain. A file record of a block is found if its name has every keyword of the text.
*/

package core

import (
	"crypto/ed25519"
	"errors"
	"math"
	"slices"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/protocol"
)

// findFilesKeywords is the maximum count of keywords of a text that are looked up: its longest ones.
const findFilesKeywords = 5

// findFilesLimit is the count of announcing peers that a lookup for a keyword requests from each peer.
const findFilesLimit = 20

// findFilesPeers is the maximum count of peers that blocks are requested from in one search.
const findFilesPeers = 100

// findFilesRequests is the count of places for requests for blocks. A request takes a place when it starts.
const findFilesRequests = 5

// findFilesPlace is the time a request for blocks holds its place if it runs that long: the request runs on, and the next peer of the queue is requested.
const findFilesPlace = time.Second

// Errors of FindFiles.
var (
	// The text has no keyword.
	ErrFindFilesKeyword = errors.New("find files: the text has no keyword")

	ErrFindFilesStopped = errors.New("find files: stopped")
)

// FindFiles finds the file records whose names have every keyword of the text, see protocol.Keywords. found is called with each one as it is found, from the goroutine of the caller:
// the file record, whose OwnerPublicKey is the Peer ID of its blockchain, with the version of the blockchain and the number of the block that holds it. FileDownload takes the three.
// A file record is handed over once. It returns when the lookups have ended and the blocks are read. Closing stop ends the search: it returns ErrFindFilesStopped.
//
// The keywords of the text are looked up in DHT C, see FindKeyword, each lookup with the limit 20. Of a text with more than 5 keywords the 5 longest are looked up: the length is the count of code points,
// and of keywords of the same length the one that comes first in the text is taken. A peer that is reported for one of them is read: the blocks that its keyword records name, of every keyword
// that it is reported for. A peer announces the 5 longest keywords of a name only, so a peer is read without being reported for every keyword. A peer that several peers report for a keyword counts once,
// with its keyword record of the latest time. The peer itself counts as an announcing peer of the keywords that it announces: the keywords are read from its blockchain when the search starts.
//
// The blocks are read as the peers are reported. A block that the peer stores is read from there: its own blockchain, or the blockchain cache. The other ones are requested with Get Block from
// the announcing peer, after a lookup for it if it is not in the peer list: from at most 100 peers in one search, in the order they are reported. A request holds one of 5 places
// until it ends, at most for a second: the request to a peer that takes longer runs on, and the next peer is requested.
// Each block is checked: it is signed by the owner of the blockchain, and it is of the version and has the block number that the keyword record names. A block that the announcing peer does not send is not read.
// A block that is requested is stored in the blockchain cache, which keeps it for the time of the setting CacheKeywordHours if the setting CacheKeyword is on.
//
// A text without a keyword returns ErrFindFilesKeyword.
func (backend *Backend) FindFiles(text string, stop <-chan struct{}, found func(file blockchain.BlockRecordFile, version, blockNumber uint64)) (err error) {
	keywords := keywordsLongest(text, math.MaxInt)
	if len(keywords) == 0 {
		return ErrFindFilesKeyword
	}
	lookups := keywords[:min(len(keywords), findFilesKeywords)]

	search := &fileSearch{backend: backend, keywords: keywords, found: found, peers: make(map[string]*fileSearchPeer), handed: make(map[fileSearchHanded]struct{})}
	search.cancel, search.results = make(chan struct{}), make(chan fileSearchResult)
	search.released, search.ended = make(chan *fileSearchRequest), make(chan *fileSearchRequest)
	defer close(search.cancel)

	// The own blockchain.
	version, numbers := backend.keywordsOwnBlocks(lookups)
	search.readStored(backend.peerPublicKey, version, numbers)

	// The lookups. Each one hands its announcing peers over until it ends.
	reported, lookupEnded := make(chan fileSearchReport), make(chan struct{})

	for _, keyword := range lookups {
		lookup, err := backend.FindKeyword(keyword, findFilesLimit)
		if err != nil {
			return err
		}

		go func() {
			for {
				select {
				case result := <-lookup.Announcing:
					select {
					case reported <- fileSearchReport{keyword: keyword, announcing: result.AnnouncingNode.Info.(*KeywordAnnouncing)}:
					case <-search.cancel:
					}

				case <-lookup.TerminateSignal:
					select {
					case lookupEnded <- struct{}{}:
					case <-search.cancel:
					}
					return

				case <-search.cancel:
					lookup.Terminate()
					return
				}
			}
		}()
	}

	for running := len(lookups); running > 0 || search.requests > 0; search.start() {
		select {
		case <-stop:
			return ErrFindFilesStopped

		case report := <-reported:
			search.report(report.keyword, report.announcing)

		case <-lookupEnded:
			running--

		case result := <-search.results:
			search.hand(result)

		case request := <-search.released:
			search.release(request)

		case request := <-search.ended:
			search.requests--
			search.release(request)

			peer := request.peer
			if peer.isBusy = false; len(peer.pending) > 0 {
				search.queue = append(search.queue, peer)
			}
		}
	}

	return nil
}

// fileSearch is a search for the file records whose names have the keywords. Its fields are those of the goroutine of FindFiles, except the channels.
type fileSearch struct {
	backend  *Backend
	keywords []string                                                           // Every keyword of the text. A file record is found if its name has each of them.
	found    func(file blockchain.BlockRecordFile, version, blockNumber uint64) // Called with each file record that is found.
	peers    map[string]*fileSearchPeer                                         // The announcing peers that were reported, by their Peer ID.
	handed   map[fileSearchHanded]struct{}                                      // The file records that were handed over.
	counted  int                                                                // Count of peers that blocks are requested from.
	queue    []*fileSearchPeer                                                  // Peers with blocks to request that no request runs to, in the order they are requested.
	requests int                                                                // Count of requests that run.
	places   int                                                                // Count of requests that hold a place.
	cancel   chan struct{}                                                      // Closed when FindFiles returns: it ends the lookups and the requests.
	results  chan fileSearchResult                                              // File records that a request found.
	released chan *fileSearchRequest                                            // A request that ran for the time it holds its place.
	ended    chan *fileSearchRequest                                            // A request that ended.
}

// fileSearchPeer is an announcing peer of a search.
type fileSearchPeer struct {
	peer      *PeerInfo                    // The peer as the first lookup reported it.
	times     map[string]time.Time         // Time of its keyword record that was taken, by keyword.
	seen      map[fileSearchBlock]struct{} // Blocks that its keyword records named.
	pending   []fileSearchBlock            // Blocks that are to be requested from it.
	isCounted bool                         // Whether it is one of the peers that blocks are requested from.
	isBusy    bool                         // Whether a request to it runs.
}

// fileSearchRequest is a request for blocks to an announcing peer.
type fileSearchRequest struct {
	peer       *fileSearchPeer
	holdsPlace bool // Whether it holds one of the places.
}

// fileSearchBlock is a block of a blockchain in a version.
type fileSearchBlock struct {
	version, number uint64
}

// fileSearchReport is an announcing peer that the lookup for the keyword reported.
type fileSearchReport struct {
	keyword    string
	announcing *KeywordAnnouncing
}

// fileSearchResult is a file record that was found, with the version of its blockchain and the number of its block.
type fileSearchResult struct {
	file                 blockchain.BlockRecordFile
	version, blockNumber uint64
}

// fileSearchHanded identifies a file record: the Peer ID of its blockchain and its File ID.
type fileSearchHanded struct {
	publicKey [ed25519.PublicKeySize]byte
	id        uuid.UUID
}

// report takes an announcing peer that the lookup for the keyword reported. A keyword record of the peer for the keyword that is not later than the one taken before is ignored.
// The blocks that the keyword record names, and that no keyword record of the peer named before, are read if the peer stores them, and are otherwise to be requested from the announcing peer.
// The blocks of a peer above the maximum count of peers are not requested.
func (search *fileSearch) report(keyword string, announcing *KeywordAnnouncing) {
	publicKey := announcing.Peer.PublicKey

	peer := search.peers[string(publicKey)]
	if peer == nil {
		peer = &fileSearchPeer{peer: announcing.Peer, times: make(map[string]time.Time), seen: make(map[fileSearchBlock]struct{})}
		search.peers[string(publicKey)] = peer
	}

	if last, taken := peer.times[keyword]; taken && !announcing.Time.After(last) {
		return
	}
	peer.times[keyword] = announcing.Time

	var numbers []uint64
	for _, number := range announcing.Blocks {
		if _, seen := peer.seen[fileSearchBlock{announcing.Version, number}]; !seen {
			peer.seen[fileSearchBlock{announcing.Version, number}] = struct{}{}
			numbers = append(numbers, number)
		}
	}

	numbers = search.readStored(publicKey, announcing.Version, numbers)
	if len(numbers) == 0 {
		return
	}

	if !peer.isCounted {
		if search.counted == findFilesPeers {
			return
		}
		search.counted++
		peer.isCounted = true
	}

	if len(peer.pending) == 0 && !peer.isBusy {
		search.queue = append(search.queue, peer)
	}
	for _, number := range numbers {
		peer.pending = append(peer.pending, fileSearchBlock{announcing.Version, number})
	}
}

// readStored reads the blocks of the blockchain in the given version that the peer stores, in its own blockchain or in the blockchain cache, and hands over the file records found in them.
// It returns the numbers of the blocks that it does not store.
func (search *fileSearch) readStored(publicKey ed25519.PublicKey, version uint64, numbers []uint64) (missing []uint64) {
	_, read := search.backend.storedBlocks(publicKey, version)

	for _, number := range numbers {
		if read != nil {
			if raw, stored := read(number); stored {
				if block, valid := fileSearchBlockCheck(raw, publicKey, version, number); valid {
					for _, file := range fileSearchMatch(block, search.keywords) {
						search.hand(fileSearchResult{file: file, version: version, blockNumber: number})
					}
					continue
				}
			}
		}

		missing = append(missing, number)
	}

	return missing
}

// hand hands a file record over to the caller of FindFiles, unless it was handed over before.
func (search *fileSearch) hand(result fileSearchResult) {
	var handed fileSearchHanded
	copy(handed.publicKey[:], result.file.OwnerPublicKey)
	handed.id = result.file.ID

	if _, done := search.handed[handed]; done {
		return
	}
	search.handed[handed] = struct{}{}

	search.found(result.file, result.version, result.blockNumber)
}

// start starts requests to the peers of the queue while a place is free. A request is for the blocks of one version. It holds its place until it ends, at most for the time findFilesPlace.
func (search *fileSearch) start() {
	for search.places < findFilesRequests && len(search.queue) > 0 {
		peer := search.queue[0]
		search.queue = search.queue[1:]

		version := peer.pending[0].version
		var numbers []uint64
		var later []fileSearchBlock

		for _, block := range peer.pending {
			if block.version == version {
				numbers = append(numbers, block.number)
			} else {
				later = append(later, block)
			}
		}

		peer.pending, peer.isBusy = later, true
		request := &fileSearchRequest{peer: peer, holdsPlace: true}
		search.requests++
		search.places++

		go search.request(request, version, numbers)

		time.AfterFunc(findFilesPlace, func() {
			select {
			case search.released <- request:
			case <-search.cancel:
			}
		})
	}
}

// release frees the place of the request, if it holds one.
func (search *fileSearch) release(request *fileSearchRequest) {
	if request.holdsPlace {
		request.holdsPlace = false
		search.places--
	}
}

// errFindFilesEnd ends a transfer of blocks: a block of it is not valid, or the search has ended.
var errFindFilesEnd = errors.New("find files: the transfer of blocks is ended")

// request requests the blocks of the blockchain of the announcing peer, in the given version, from that peer. A peer that is not in the peer list and that is not reached via a relay
// was reported by another peer: it is looked up first. The transfer ends at a block that is not valid.
func (search *fileSearch) request(request *fileSearchRequest, version uint64, numbers []uint64) {
	defer func() {
		select {
		case search.ended <- request:
		case <-search.cancel:
		}
	}()

	backend, target := search.backend, request.peer.peer
	publicKey := target.PublicKey

	if target.isVirtual && target.relayPeer == nil {
		if _, target, _ = backend.FindNode(publicKey, backend.nodesDHT.TimeoutSearch); target == nil {
			return
		}
	}

	var blocks []protocol.BlockRange
	for _, number := range numbers {
		blocks = append(blocks, protocol.BlockRange{Offset: number, Limit: 1})
	}

	reader, _, err := target.BlockTransferRequest(publicKey, version, blocks)
	if err != nil {
		return
	}

	reader = closeOnCancel(reader, search.cancel)
	defer reader.Close()

	receiveBlocks(reader, blocks, func(data []byte, blockNumber uint64) error {
		return search.receive(publicKey, version, data, blockNumber)
	})
}

// receive takes a block that a peer sent as the block of the blockchain with the number, in the given version. It returns errFindFilesEnd for a block that is not valid, and if the search has ended.
// The file records found in the block are sent to the search, and the block is stored in the blockchain cache. Without a reason to keep blocks of the blockchain, and without room,
// it is not stored: it is then read for this search only.
func (search *fileSearch) receive(publicKey ed25519.PublicKey, version uint64, data []byte, blockNumber uint64) (err error) {
	block, valid := fileSearchBlockCheck(data, publicKey, version, blockNumber)
	if !valid {
		return errFindFilesEnd
	}

	for _, file := range fileSearchMatch(block, search.keywords) {
		select {
		case search.results <- fileSearchResult{file: file, version: version, blockNumber: blockNumber}:
		case <-search.cancel:
			return errFindFilesEnd
		}
	}

	if cache := search.backend.GlobalBlockchainCache; cache != nil {
		cache.storeBlock(publicKey, data, cacheReasonKeyword)
	}

	return nil
}

// fileSearchBlockCheck decodes a block and returns whether it is valid: it is signed by the owner of the blockchain, and it is of the version and has the block number given.
func fileSearchBlockCheck(raw []byte, publicKey ed25519.PublicKey, version, number uint64) (block *blockchain.BlockDecoded, valid bool) {
	block, _, err := blockchain.DecodeBlockRaw(raw, publicKey)

	return block, err == nil && block.BlockchainVersion == version && block.Number == number
}

// fileSearchMatch returns the file records of the block whose names have every one of the keywords.
func fileSearchMatch(block *blockchain.BlockDecoded, keywords []string) (files []blockchain.BlockRecordFile) {
	for _, record := range block.RecordsDecoded {
		// A record that is no file record has no name.
		file, _ := record.(blockchain.BlockRecordFile)

		tag := file.GetTag(blockchain.TagName)
		if tag == nil {
			continue
		}

		name := protocol.Keywords(tag.Text())
		if !slices.ContainsFunc(keywords, func(keyword string) bool { return !slices.Contains(name, keyword) }) {
			files = append(files, file)
		}
	}

	return files
}

// keywordsOwnBlocks returns the blocks of the own blockchain that the keyword records of the peer name for the keywords, and the version of the blockchain.
// The keywords that the peer announces are read from the blockchain before, if its version or height changed.
func (backend *Backend) keywordsOwnBlocks(keywords []string) (version uint64, numbers []uint64) {
	if err := backend.keywordsOwnRefresh(); err != nil {
		backend.LogError("keywordsOwnBlocks", "reading the keywords of the blockchain: %v\n", err)
		return 0, nil
	}

	backend.keywordsOwn.RLock()
	defer backend.keywordsOwn.RUnlock()

	for _, keyword := range keywords {
		var key [protocol.HashSize]byte
		copy(key[:], protocol.KeywordKey(keyword))

		if own := backend.keywordsOwn.keywords[key]; own != nil {
			numbers = append(numbers, own.blocks...)
		}
	}

	return backend.keywordsOwn.version, numbers
}
