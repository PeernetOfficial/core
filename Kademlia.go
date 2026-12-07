/*
File Name:  Kademlia.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"math/rand"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

const alpha = 5       // Count of nodes to be contacted in parallel for finding a key (α in the whitepaper)
const beta = 5        // Count of closest nodes that must have answered for a lookup to end (β in the whitepaper)
const gamma = 20      // Count of closest nodes that must have answered for a lookup for a blockchain to end, and the limit of its requests in DHT A (γ in the whitepaper)
const delta = 20      // Count of closest nodes a keyword is announced to and that must have answered for a lookup for a keyword to end, and the limit of its requests in DHT A (δ in the whitepaper)
const bucketSize = 20 // Count of nodes per bucket (k in the whitepaper)

// limitFindBlockchain is the limit of B_FIND_BLOCKCHAIN in a lookup for a blockchain: the number of storing peers requested from each peer.
const limitFindBlockchain = 5

// bucketRefreshTime is the interval of the routing table refresh.
const bucketRefreshTime = 5 * time.Minute

func (backend *Backend) initKademlia() {
	backend.nodesDHT = dht.NewDHT(&dht.Node{ID: backend.peerPublicKey}, 256, bucketSize, alpha, beta, gamma, delta)

	// SendRequest sends the announcement matching the action of the information request to the nodes.
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			peer := node.Info.(*PeerInfo)

			switch request.Action {
			case dht.ActionFindNode:
				peer.sendAnnouncementFindPeer(request)

			case dht.ActionFindBlockchain:
				peer.sendAnnouncement(false, &protocol.Requests{FindPeer: []protocol.FindKey{{Key: request.Key, Limit: gamma}}, FindBlockchain: []protocol.FindKey{{Key: request.Key, Limit: limitFindBlockchain}}}, request)

			case dht.ActionFindKeyword:
				requests := &protocol.Requests{FindPeer: []protocol.FindKey{{Key: request.Key, Limit: delta}}}
				if request.Limit > 0 {
					requests.FindKeyword = []protocol.FindKey{{Key: request.Key, Limit: request.Limit}}
				}

				peer.sendAnnouncement(false, requests, request)
			}
		}
	}

	backend.nodesDHT.NewNodeAddresses = newNodeAddresses

	backend.nodesDHT.TrustNode = backend.trustNode

	backend.nodesDHT.FilterSearchStatus = backend.Filters.DHTSearchStatus
}

// newNodeAddresses is called when a response reports the peer searched for and it is known already. It returns the reported peer with the addresses that are not among those of the known ones,
// or nil if it has none. A peer of the peer list is connected, no further address is tried. Two addresses are equal if the IP and the ports are equal.
func newNodeAddresses(known []*dht.Node, reported *dht.Node) (node *dht.Node) {
	peer := reported.Info.(*PeerInfo)
	if !peer.isVirtual {
		return nil
	}

	var addresses []*peerAddress

addressLoop:
	for _, address := range peer.targetAddresses {
		for _, knownNode := range known {
			knownPeer := knownNode.Info.(*PeerInfo)
			if !knownPeer.isVirtual {
				return nil
			}

			for _, tried := range knownPeer.targetAddresses {
				if tried.IP.Equal(address.IP) && tried.Port == address.Port && tried.PortInternal == address.PortInternal && tried.PortExternal == address.PortExternal {
					continue addressLoop
				}
			}
		}

		addresses = append(addresses, address)
	}

	if len(addresses) == 0 {
		return nil
	}

	peer.targetAddresses = addresses

	return reported
}

// trustNode returns the peer of the trust list that a lookup for the peers that store a blockchain and a lookup for the peers that announced a keyword also ask (whitepaper § Protocol):
// a root peer of the peer list, picked at random. The trust list is the root peers of the seed list. Without a root peer in the peer list it returns nil, and the lookup has one path.
func (backend *Backend) trustNode() (node *dht.Node) {
	var peers []*PeerInfo

	for publicKey := range rootPeers {
		if peer := backend.PeerlistLookup(publicKey[:]); peer != nil {
			peers = append(peers, peer)
		}
	}

	if len(peers) == 0 {
		return nil
	}

	peer := peers[rand.Intn(len(peers))]

	return &dht.Node{ID: peer.PublicKey, Info: peer}
}

// lookupClosest returns the peers that a record is stored at after a lookup for its key: the count closest peers that answered on the first path of the lookup
// and the beta closest peers that answered on its second path, each peer once. A peer that is not in the peer list is left out. It is called when the lookup has ended.
func (backend *Backend) lookupClosest(search *dht.SearchClient, count int) (peers []*PeerInfo) {
	seen := make(map[[ed25519.PublicKeySize]byte]struct{})

	for _, node := range append(search.ClosestAnswered(count), search.ClosestAnsweredSecond(beta)...) {
		peerKey := publicKey2Array(node.ID)
		if _, ok := seen[peerKey]; ok {
			continue
		}
		seen[peerKey] = struct{}{}

		if peer := backend.PeerlistLookup(node.ID); peer != nil {
			peers = append(peers, peer)
		}
	}

	return peers
}

// refreshBuckets runs one refresh of the routing table: a lookup for the own Peer ID, and a lookup for a random ID in every bucket that holds fewer peers than the bucket size,
// from the bucket of the farthest peers to the bucket of the closest peer in the routing table.
func (backend *Backend) refreshBuckets() {
	if err := backend.nodesDHT.RefreshBuckets(); err != nil {
		backend.LogError("refreshBuckets", "error refreshing the routing table: %v\n", err)
	}
}

// autoBucketRefresh refreshes the routing table every 5 minutes.
func (backend *Backend) autoBucketRefresh() {
	for {
		time.Sleep(bucketRefreshTime)

		backend.refreshBuckets()
	}
}

// bootstrapKademlia bootstraps the Kademlia bucket list
func (backend *Backend) bootstrapKademlia() {
	// The channel keeps one peer that is added while this function is not waiting.
	monitor := make(chan *PeerInfo, 1)
	backend.registerPeerMonitor(monitor)

	// Wait until the routing table holds a peer. It may hold one already.
	for backend.nodesDHT.NumNodes() < 1 {
		<-monitor
	}

	backend.unregisterPeerMonitor(monitor)

	// Refresh every second 3 times
	for n := 0; n < 3; n++ {
		backend.refreshBuckets()

		time.Sleep(time.Second)
	}
}

// Future sendAnnouncementX: If it detects that announcements are sent out to the same peer within 50ms it should activate a wait-and-group scheme.

// sendAnnouncementFindPeer sends A_FIND_PEER for the requested key, or A_FIND_SELF if the key is self. The limit is the count of closest peers that the lookup accepts from a peer.
func (peer *PeerInfo) sendAnnouncementFindPeer(request *dht.InformationRequest) {
	if bytes.Equal(request.Key, peer.Backend.peerPublicKey) {
		peer.sendAnnouncement(false, &protocol.Requests{FindSelf: dht.MaxClosest}, request)
	} else {
		peer.sendAnnouncement(false, &protocol.Requests{FindPeer: []protocol.FindKey{{Key: request.Key, Limit: dht.MaxClosest}}}, request)
	}
}

// ---- CORE DATA FUNCTIONS ----

// Data2Hash returns the hash for the data
func Data2Hash(data []byte) (hash []byte) {
	return protocol.HashData(data)
}

// ---- NODE FUNCTIONS ----

// IsNodeContact checks if the peer is a contact in the local DHT routing table
func (backend *Backend) IsNodeContact(publicKey ed25519.PublicKey) (node *dht.Node, peer *PeerInfo) {
	node = backend.nodesDHT.IsNodeContact(publicKey)
	if node == nil {
		return nil, nil
	}

	return node, node.Info.(*PeerInfo)
}

// IsAmongClosest returns whether the own Peer ID is among the count Peer IDs closest to the public key, out of the own Peer ID and the peers in the routing table.
// The peer with the public key itself is left out.
func (backend *Backend) IsAmongClosest(publicKey ed25519.PublicKey, count int) bool {
	return backend.nodesDHT.IsAmongClosest(count, publicKey)
}

// FindNode finds a peer via the DHT. A peer that is found answered the lookup. If it answered via a relay only, it is not in the peer list and the returned peer is a virtual one that is reached via that relay.
func (backend *Backend) FindNode(publicKey ed25519.PublicKey, Timeout time.Duration) (node *dht.Node, peer *PeerInfo, err error) {
	// first check if in the peer list
	if peer = backend.PeerlistLookup(publicKey); peer != nil {
		return nil, peer, nil
	}

	// Search the peer via DHT.
	node, err = backend.nodesDHT.FindNode(publicKey)
	if node == nil {
		return nil, nil, err
	}

	if peer = backend.PeerlistLookup(publicKey); peer != nil {
		return node, peer, err
	}

	return node, node.Info.(*PeerInfo), err
}

// ---- Asynchronous Search ----

// BlockchainStoring is a peer that stores data of a blockchain, as a lookup in DHT B reports it. Its blockchain record is valid.
type BlockchainStoring struct {
	Peer           *PeerInfo // The peer that stores the data. A peer that is not in the peer list is a virtual one.
	Version        uint64    // Blockchain version stored
	Count          uint64    // Count of blocks stored of that version. They may be any blocks of the blockchain.
	CompleteBlocks bool      // COMPLETE_BLOCKS: the blocks the peer stores are the blocks 0 to Count - 1.
	CompleteFiles  bool      // COMPLETE_FILES: the peer stores every file of the file records of the blocks it stores.
	Time           time.Time // Time of its blockchain record
}

// FindBlockchain starts a lookup for the peers that store data of the blockchain of the Peer ID: a lookup of the Peer ID in DHT A with the limit gamma,
// and B_FIND_BLOCKCHAIN requests for it to the peers of that lookup. Both requests are sent in the same Announcement. Non-blocking.
// Each storing peer that a peer reports is handed over on the Storing channel of the search, the Info of its StoringNode is a *BlockchainStoring. A peer may be reported by several peers.
// The caller reads the channel until TerminateSignal of the search is closed. The lookup ends when the gamma closest peers known have all answered, or when no peer is left to ask;
// the caller may end it earlier by terminating the search.
// The lookup also asks one peer of the trust list, see trustNode. The peers that it reports, and the peers that they report in turn, are a second path: the lookup ends when
// the beta closest peers known on the second path have all answered as well, or when no peer is left to ask on it. The storing peers reported on the second path are handed over like those of the first.
func (backend *Backend) FindBlockchain(publicKey ed25519.PublicKey) (search *dht.SearchClient, err error) {
	return backend.nodesDHT.FindBlockchain(publicKey)
}

// KeywordAnnouncing is a peer that announced a keyword, as a lookup in DHT C reports it. Its keyword record is valid.
type KeywordAnnouncing struct {
	Peer    *PeerInfo // The peer that announced the keyword. A peer that is not in the peer list is a virtual one.
	Version uint64    // Version of its blockchain
	Blocks  []uint64  // Block numbers of blocks of its blockchain that contain the keyword, 1 to 5
	Time    time.Time // Time of its keyword record
}

// FindKeyword starts a lookup for the peers that announced the keyword: a lookup of the key of the keyword in DHT A with the limit delta,
// and C_FIND_KEYWORD requests for it to the peers of that lookup. Both requests are sent in the same Announcement. Non-blocking.
// keyword is a keyword as protocol.Keywords returns it. limit is the count of announcing peers requested from each peer, 1 to 255.
// Each announcing peer that a peer reports is handed over on the Announcing channel of the search, the Info of its AnnouncingNode is a *KeywordAnnouncing. A peer may be reported by several peers.
// The caller reads the channel until TerminateSignal of the search is closed. The lookup ends when the delta closest peers known have all answered, or when no peer is left to ask;
// the caller may end it earlier by terminating the search.
// The lookup also asks one peer of the trust list and follows a second path, as FindBlockchain describes it. The announcing peers reported on the second path are handed over like those of the first.
func (backend *Backend) FindKeyword(keyword string, limit uint8) (search *dht.SearchClient, err error) {
	if limit == 0 {
		return nil, errors.New("invalid limit")
	}

	return backend.nodesDHT.FindKeyword(protocol.KeywordKey(keyword), limit)
}

// AsyncSearch creates an async search for the given key in the DHT.
// Timeout is the total time the search may take, covering all information requests. TimeoutIR is the time an information request may take.
// Alpha is the number of concurrent requests that will be performed.
func (backend *Backend) AsyncSearch(Action int, Key []byte, Timeout, TimeoutIR time.Duration, Alpha int) (client *dht.SearchClient) {
	return backend.nodesDHT.NewSearch(Action, Key, Timeout, TimeoutIR, Alpha)
}
