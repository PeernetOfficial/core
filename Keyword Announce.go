/*
File Name:  Keyword Announce.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Announcing keywords of the own blockchain in DHT C (whitepaper § Protocol, § File Discovery): a C_STORE_KEYWORD request to the delta peers closest to the key of the keyword
and to the beta closest peers of the second path of the lookup for them, repeated every 12 hours, and sent after a change of the keyword record. The keywords are those of the names of the file records of the own blockchain.
*/

package core

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/protocol"
)

// keywordAnnounceFiles is the count of file records whose names the announced keywords are taken from: the newest ones of the own blockchain.
const keywordAnnounceFiles = 100

// keywordAnnounceName is the maximum count of keywords of one name that are announced: its longest ones.
const keywordAnnounceName = 5

// keywordAnnounceInterval is the interval at which a keyword is announced.
const keywordAnnounceInterval = 12 * time.Hour

// keywordAnnounceChangeInterval is the shortest time between two announces of a keyword when its keyword record changed.
const keywordAnnounceChangeInterval = 10 * time.Minute

// keywordAnnounceCheck is the interval at which it is checked which keywords are due for an announce.
const keywordAnnounceCheck = time.Minute

// keywordFile is the name of a file record and the number of its block.
type keywordFile struct {
	block uint64
	name  string
}

// keywordOwn is a keyword of the own blockchain that is announced.
type keywordOwn struct {
	keyword string
	key     [protocol.HashSize]byte // Key of the keyword
	blocks  []uint64                // The highest block numbers of the blocks that contain the keyword, at most 5, the highest first.
}

// keywordsOwn are the keywords of the own blockchain that are announced, as of a version and height of the blockchain.
type keywordsOwn struct {
	sync.RWMutex
	built    bool                                    // Whether the keywords were read from the blockchain.
	version  uint64                                  // Version of the blockchain the keywords were read from.
	height   uint64                                  // Height of the blockchain the keywords were read from.
	list     []*keywordOwn                           // The keywords in the order they are announced.
	keywords map[[protocol.HashSize]byte]*keywordOwn // The keywords by their key.
}

// keywordAnnounced is an announce of a keyword: the time it was sent, and the version and the block numbers in its keyword record.
type keywordAnnounced struct {
	time    time.Time
	version uint64
	blocks  []uint64
}

// keywordsOfName returns the keywords of the name that are announced: its 5 longest keywords, see keywordsLongest.
func keywordsOfName(name string) (keywords []string) {
	return keywordsLongest(name, keywordAnnounceName)
}

// keywordsLongest returns the keywords of the text, each one once and the longest first, at most the count given. The length is the count of code points.
// Of keywords of the same length the one that comes first in the text is first.
func keywordsLongest(text string, count int) (keywords []string) {
	for _, keyword := range protocol.Keywords(text) {
		if !slices.Contains(keywords, keyword) {
			keywords = append(keywords, keyword)
		}
	}

	sort.SliceStable(keywords, func(i, j int) bool {
		return utf8.RuneCountInString(keywords[i]) > utf8.RuneCountInString(keywords[j])
	})

	if len(keywords) > count {
		keywords = keywords[:count]
	}

	return keywords
}

// keywordsToAnnounce returns the keywords that are announced for the file records of a blockchain. files are the names of its file records in the order of the blockchain.
// The keywords are those of the names of the 100 newest file records, of each name its 5 longest ones. The keywords of the newest file record come first.
// The block numbers of a keyword are those of the blocks that contain it, the highest first, at most 5. Every file record of the blockchain counts for them.
func keywordsToAnnounce(files []keywordFile) (list []*keywordOwn) {
	selected := make(map[string]*keywordOwn)

	for n := len(files) - 1; n >= 0 && n >= len(files)-keywordAnnounceFiles; n-- {
		for _, keyword := range keywordsOfName(files[n].name) {
			if selected[keyword] == nil {
				own := &keywordOwn{keyword: keyword}
				copy(own.key[:], protocol.KeywordKey(keyword))

				selected[keyword] = own
				list = append(list, own)
			}
		}
	}

	for n := len(files) - 1; n >= 0; n-- {
		for _, keyword := range protocol.Keywords(files[n].name) {
			own := selected[keyword]
			if own == nil || len(own.blocks) == protocol.KeywordRecordBlocksMax || len(own.blocks) > 0 && own.blocks[len(own.blocks)-1] == files[n].block {
				continue
			}

			own.blocks = append(own.blocks, files[n].block)
		}
	}

	return list
}

// keywordFiles returns the names of the file records of the own blockchain up to the height, in the order of the blockchain.
func (backend *Backend) keywordFiles(height uint64) (files []keywordFile, err error) {
	for number := uint64(0); number < height; number++ {
		decoded, status, err := backend.UserBlockchain.Read(number)
		if err != nil {
			return nil, fmt.Errorf("reading block %d: status %d: %w", number, status, err)
		}

		for _, record := range decoded.RecordsDecoded {
			if file, ok := record.(blockchain.BlockRecordFile); ok {
				if tag := file.GetTag(blockchain.TagName); tag != nil {
					files = append(files, keywordFile{block: number, name: tag.Text()})
				}
			}
		}
	}

	return files, nil
}

// keywordsOwnRefresh reads the keywords that are announced from the own blockchain, if its version or height differ from those the keywords were read from.
func (backend *Backend) keywordsOwnRefresh() (err error) {
	_, height, version := backend.UserBlockchain.Header()

	backend.keywordsOwn.RLock()
	current := backend.keywordsOwn.built && backend.keywordsOwn.version == version && backend.keywordsOwn.height == height
	backend.keywordsOwn.RUnlock()

	if current {
		return nil
	}

	files, err := backend.keywordFiles(height)
	if err != nil {
		return err
	}

	list := keywordsToAnnounce(files)
	keywords := make(map[[protocol.HashSize]byte]*keywordOwn)
	for _, own := range list {
		keywords[own.key] = own
	}

	backend.keywordsOwn.Lock()
	backend.keywordsOwn.built, backend.keywordsOwn.version, backend.keywordsOwn.height = true, version, height
	backend.keywordsOwn.list, backend.keywordsOwn.keywords = list, keywords
	backend.keywordsOwn.Unlock()

	return nil
}

// keywordSelfAnnouncing returns self as announcing peer of the keyword of the key, if it is a keyword that this peer announces:
// the peer record of self and the keyword record, signed at the time now. It is returned while the blockchain has the version the keywords were read from.
func (backend *Backend) keywordSelfAnnouncing(key []byte, now time.Time) (result protocol.AnnouncingPeer, found bool) {
	var keywordKey [protocol.HashSize]byte
	copy(keywordKey[:], key)

	_, _, version := backend.UserBlockchain.Header()

	backend.keywordsOwn.RLock()
	own := backend.keywordsOwn.keywords[keywordKey]
	current := backend.keywordsOwn.version == version
	backend.keywordsOwn.RUnlock()

	if own == nil || !current {
		return result, false
	}

	record, err := protocol.KeywordRecordSign(backend.peerPrivateKey, own.key[:], version, uint32(now.Unix()), own.blocks)
	if err != nil {
		backend.LogError("keywordSelfAnnouncing", "keyword record of '%s': %v\n", own.keyword, err)
		return result, false
	}

	return protocol.AnnouncingPeer{PeerRecord: backend.selfPeerRecord(), KeywordRecord: record}, true
}

// announceKeyword announces a keyword of the own blockchain in the given version: it looks up the delta closest peers to the key of the keyword in DHT A
// and sends a C_STORE_KEYWORD request with the keyword record, signed at the current time, to those that answered and are in the peer list.
// The request is also sent to the beta closest peers that answered on the second path of the lookup, to each peer once.
// It returns the count of peers the request was sent to. Blocking until the lookup ended.
func (backend *Backend) announceKeyword(own *keywordOwn, version uint64) (sent int) {
	search, err := backend.nodesDHT.FindKeyword(own.key[:], 0)
	if err != nil {
		backend.LogError("announceKeyword", "lookup for '%s': %v\n", own.keyword, err)
		return 0
	}

	<-search.TerminateSignal

	record, err := protocol.KeywordRecordSign(backend.peerPrivateKey, own.key[:], version, uint32(time.Now().Unix()), own.blocks)
	if err != nil {
		backend.LogError("announceKeyword", "keyword record of '%s': %v\n", own.keyword, err)
		return 0
	}

	for _, peer := range backend.lookupClosest(search, delta) {
		peer.sendAnnouncement(false, &protocol.Requests{StoreKeyword: []protocol.KeywordRecord{record}}, nil)
		sent++
	}

	return sent
}

// announceKeywordsDue announces the keywords of the own blockchain that are due at the time now, one after the other: a keyword that was not announced yet,
// one whose last announce is 12 hours ago, and one whose version or block numbers differ from its last announce if that announce is 10 minutes ago.
// announced holds the last announce of each keyword by its key and is updated. An announce that was sent to no peer does not count: the next call announces again.
func (backend *Backend) announceKeywordsDue(announced map[[protocol.HashSize]byte]keywordAnnounced, now time.Time) {
	if err := backend.keywordsOwnRefresh(); err != nil {
		backend.LogError("announceKeywordsDue", "reading the keywords of the blockchain: %v\n", err)
		return
	}

	backend.keywordsOwn.RLock()
	version, list, keywords := backend.keywordsOwn.version, backend.keywordsOwn.list, backend.keywordsOwn.keywords
	backend.keywordsOwn.RUnlock()

	// A keyword that is no longer announced is forgotten.
	for key := range announced {
		if keywords[key] == nil {
			delete(announced, key)
		}
	}

	for _, own := range list {
		if last, ok := announced[own.key]; ok {
			interval := keywordAnnounceInterval
			if last.version != version || !slices.Equal(last.blocks, own.blocks) {
				interval = keywordAnnounceChangeInterval
			}

			if now.Sub(last.time) < interval {
				continue
			}
		}

		if backend.announceKeyword(own, version) > 0 {
			announced[own.key] = keywordAnnounced{time: now, version: version, blocks: own.blocks}
		}
	}
}

// autoAnnounceKeywords announces the keywords of the own blockchain every 12 hours, and after a change of their keyword record. Which keywords are due is checked every minute.
func (backend *Backend) autoAnnounceKeywords() {
	announced := make(map[[protocol.HashSize]byte]keywordAnnounced)

	for {
		backend.announceKeywordsDue(announced, time.Now())

		time.Sleep(keywordAnnounceCheck)
	}
}
