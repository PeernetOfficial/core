/*
File Name:  Kademlia_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// TestFindNode checks the peer that FindNode returns. A peer of the peer list reports the peer searched for.
// The peer searched for answers directly and is returned from the peer list, it answers via a relay without entering the peer list and is returned as it answered, or it does not answer and is not found.
func TestFindNode(t *testing.T) {
	for _, test := range []string{"answers directly", "answers via a relay", "does not answer"} {
		backend, network := testBackendLoopback(t)
		backend.nodesDHT.TimeoutSearch = time.Second
		backend.nodesDHT.TimeoutIR = 100 * time.Millisecond

		reporter, _, _ := testPeerSocket(t, backend, network)

		publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
		address := &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 112}
		reported := &PeerInfo{Backend: backend, PublicKey: publicKey, isVirtual: true, targetAddresses: []*peerAddress{{IP: address.IP, Port: 112, PortInternal: 112}}}
		relayed := &PeerInfo{Backend: backend, PublicKey: publicKey, isVirtual: true, relayPeer: reporter}

		backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
			for _, node := range request.Nodes {
				switch {
				case bytes.Equal(node.ID, reporter.PublicKey):
					request.QueueResult(&dht.NodeMessage{SenderID: node.ID, Closest: []*dht.Node{{ID: publicKey, Info: reported}}})
					request.Done()

				case test == "does not answer":

				case bytes.Equal(node.ID, publicKey):
					// A direct answer adds the peer to the peer list before the response is handled.
					// An answer via a relay is processed for the peer as it is reached via the relay.
					if test == "answers directly" {
						peer, _ := backend.PeerlistAdd(publicKey, &Connection{backend: backend, Network: network, Address: address, PortInternal: 112})
						request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: peer})
					} else {
						request.QueueResult(&dht.NodeMessage{SenderID: node.ID, SenderInfo: relayed})
					}
					request.Done()
				}
			}
		}

		_, peer, err := backend.FindNode(publicKey, time.Second)
		if err != nil {
			t.Fatalf("peer %s: %v", test, err)
		}

		switch test {
		case "answers directly":
			if peer == nil || peer.IsVirtual() || peer != backend.PeerlistLookup(publicKey) {
				t.Errorf("peer %s: the peer of the peer list is not returned", test)
			}
		case "answers via a relay":
			if peer != relayed || peer.relayPeer != reporter {
				t.Errorf("peer %s: the peer as it is reached via the relay is not returned", test)
			}
		case "does not answer":
			if peer != nil {
				t.Errorf("peer %s: a peer is returned", test)
			}
		}
	}
}

// TestFindBlockchainRequest checks that a lookup for a blockchain sends an Announcement with an A_FIND_PEER request of the limit gamma and a B_FIND_BLOCKCHAIN request,
// both for the key, to the peers of the routing table.
func TestFindBlockchainRequest(t *testing.T) {
	backend, network := testBackendLoopback(t)
	backend.initKademlia()

	peer, _, _ := testPeerSocket(t, backend, network)

	type sent struct {
		receiver ed25519.PublicKey
		requests *protocol.Requests
	}
	out := make(chan sent, 10)
	backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		out <- sent{receiverPublicKey, requests}
	}

	key, _, _ := ed25519.GenerateKey(rand.Reader)

	backend.nodesDHT.TimeoutSearch = time.Second
	backend.nodesDHT.TimeoutIR = 200 * time.Millisecond

	search, err := backend.FindBlockchain(key)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case message := <-out:
		if !message.receiver.Equal(peer.PublicKey) || message.requests == nil || len(message.requests.FindBlockchain) != 1 || !bytes.Equal(message.requests.FindBlockchain[0].Key, key) || message.requests.FindBlockchain[0].Limit != limitFindBlockchain || limitFindBlockchain != 5 || message.requests.FindSelf != 0 || len(message.requests.FindPeer) != 1 || !bytes.Equal(message.requests.FindPeer[0].Key, key) || message.requests.FindPeer[0].Limit != gamma || gamma != 20 {
			t.Fatalf("unexpected Announcement: %+v", message.requests)
		}
	case <-time.After(time.Second):
		t.Fatal("no Announcement sent")
	}

	// The peer does not answer: no peer is left to ask, the lookup ends.
	select {
	case result := <-search.Storing:
		t.Fatalf("unexpected storing peer %x", result.StoringNode.ID)
	case <-search.TerminateSignal:
	case <-time.After(time.Second):
		t.Fatal("the lookup did not end")
	}
}

// TestTrustNode checks the peer of the trust list that a lookup asks: a root peer of the peer list, picked at random. Without a root peer in the peer list there is none.
func TestTrustNode(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLoopback(t)
	backend.initKademlia()

	testPeerSocket(t, backend, network)

	if node := backend.nodesDHT.TrustNode(); node != nil {
		t.Fatalf("no root peer: peer %x returned", node.ID)
	}

	// Three root peers. Two of them are in the peer list, one of the two is not in the routing table.
	root1, _, _ := testPeerSocket(t, backend, network)
	root2, _, _ := testPeerSocket(t, backend, network)
	root3, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, publicKey := range []ed25519.PublicKey{root1.PublicKey, root2.PublicKey, root3} {
		rootPeers[publicKey2Array(publicKey)] = &rootPeer{publicKey: publicKey, backend: backend}
	}
	backend.nodesDHT.RemoveNode(root2.PublicKey)

	picked := make(map[*PeerInfo]int)
	for n := 0; n < 200; n++ {
		node := backend.nodesDHT.TrustNode()
		if node == nil {
			t.Fatalf("two root peers in the peer list: no peer returned")
		}

		peer, ok := node.Info.(*PeerInfo)
		if !ok || !bytes.Equal(node.ID, peer.PublicKey) {
			t.Fatalf("two root peers in the peer list: node %x returned without its peer", node.ID)
		}
		picked[peer]++
	}
	if len(picked) != 2 || picked[root1] == 0 || picked[root2] == 0 {
		t.Fatalf("two root peers in the peer list: %d peers were picked in 200 calls, the first root peer %d times and the second %d times", len(picked), picked[root1], picked[root2])
	}

	backend.PeerlistRemove(root1)
	backend.PeerlistRemove(root2)

	if node := backend.nodesDHT.TrustNode(); node != nil {
		t.Fatalf("root peers removed from the peer list: peer %x returned", node.ID)
	}
}

// TestLookupTrustPeer checks that a lookup for a blockchain and a lookup for a keyword send their request to the peer of the trust list as well: a root peer of the peer list that is not in the routing table.
// A lookup for a peer sends its request to the peers of the routing table.
func TestLookupTrustPeer(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendLoopback(t)
	backend.initKademlia()
	backend.nodesDHT.TimeoutSearch, backend.nodesDHT.TimeoutIR = time.Second, 100*time.Millisecond

	peer, _, _ := testPeerSocket(t, backend, network)
	root, _, _ := testPeerSocket(t, backend, network)
	rootPeers[publicKey2Array(root.PublicKey)] = &rootPeer{publicKey: root.PublicKey, backend: backend}
	backend.nodesDHT.RemoveNode(root.PublicKey)

	type sent struct {
		receiver ed25519.PublicKey
		requests *protocol.Requests
	}
	out := make(chan sent, 10)
	backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		out <- sent{receiverPublicKey, requests}
	}

	// check fails the test unless one Announcement was sent to each of the receivers, each with an A_FIND_PEER request for the key with the limit.
	check := func(name string, key []byte, limit uint8, receivers ...*PeerInfo) (requests *protocol.Requests) {
		t.Helper()

		expected := make(map[string]int)
		for _, receiver := range receivers {
			expected[string(receiver.PublicKey)]++
		}

		for count := len(out); count > 0; count-- {
			message := <-out
			requests = message.requests
			if requests == nil || len(requests.FindPeer) != 1 || !bytes.Equal(requests.FindPeer[0].Key, key) || requests.FindPeer[0].Limit != limit || requests.FindSelf != 0 || len(requests.StoreKeyword) != 0 {
				t.Fatalf("%s: unexpected Announcement: %+v", name, requests)
			}
			expected[string(message.receiver)]--
		}
		for receiver, count := range expected {
			if count != 0 {
				t.Fatalf("%s: the count of Announcements to peer %x is off by %d", name, receiver, -count)
			}
		}

		return requests
	}

	// The peers do not answer: each lookup ends when its requests timed out.
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	search, err := backend.FindBlockchain(key)
	if err != nil {
		t.Fatal(err)
	}
	<-search.TerminateSignal

	if requests := check("lookup for a blockchain", key, gamma, peer, root); len(requests.FindBlockchain) != 1 || !bytes.Equal(requests.FindBlockchain[0].Key, key) || len(requests.FindKeyword) != 0 {
		t.Fatalf("lookup for a blockchain: unexpected Announcement: %+v", requests)
	}

	if search, err = backend.FindKeyword("bitcoin", 30); err != nil {
		t.Fatal(err)
	}
	<-search.TerminateSignal

	if requests := check("lookup for a keyword", protocol.KeywordKey("bitcoin"), delta, peer, root); len(requests.FindKeyword) != 1 || requests.FindKeyword[0].Limit != 30 || len(requests.FindBlockchain) != 0 {
		t.Fatalf("lookup for a keyword: unexpected Announcement: %+v", requests)
	}

	if _, found, err := backend.FindNode(key, time.Second); err != nil || found != nil {
		t.Fatalf("lookup for a peer: unexpected result: %v", err)
	}

	if requests := check("lookup for a peer", key, dht.MaxClosest, peer); len(requests.FindBlockchain) != 0 || len(requests.FindKeyword) != 0 {
		t.Fatalf("lookup for a peer: unexpected Announcement: %+v", requests)
	}
}

// testSecondPath sets up the lookups of a backend for the key with a second path. The routing table of the backend holds more than 20 peers: each one answers a lookup without reporting a peer.
// A further peer of the peer list is the peer of the trust list. It reports the closest peer of the routing table and 6 further peers of the peer list that are farther from the key than that peer.
// They answer without reporting a peer. It returns the Peer IDs of the peers that a record for the key is stored at after a lookup, in the order of lookupClosest: the 20 closest peers of the routing table,
// then the 4 closest of the 6 further peers, which are with the closest peer of the routing table the 5 closest peers of the second path. It returns the peer of the trust list as well.
func testSecondPath(t *testing.T, backend *Backend, key []byte) (expected [][]byte, trust *PeerInfo) {
	network := backend.networks.networks4[0]
	sorted := testSwarmSorted(backend, key)
	if len(sorted) <= 20 {
		t.Fatalf("the routing table holds %d peers, expected more than 20", len(sorted))
	}

	// further adds a peer to the peer list that is not in the routing table.
	further := func() (peer *PeerInfo) {
		peer, _, _ = testPeerSocket(t, backend, network)
		backend.nodesDHT.RemoveNode(peer.PublicKey)
		return peer
	}

	trust = further()

	reported := []*dht.Node{{ID: sorted[0], Info: backend.PeerlistLookup(sorted[0])}}
	for len(reported) < 7 {
		if peer := further(); isCloser(sorted[0], peer.PublicKey, key) {
			reported = append(reported, &dht.Node{ID: peer.PublicKey, Info: peer})
		}
	}

	backend.nodesDHT.TrustNode = func() *dht.Node { return &dht.Node{ID: trust.PublicKey, Info: trust} }
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		for _, node := range request.Nodes {
			message := &dht.NodeMessage{SenderID: node.ID}
			if bytes.Equal(node.ID, trust.PublicKey) {
				message.Closest = reported
			}

			request.QueueResult(message)
			request.Done()
		}
	}

	// The peers of the second path, the closest to the key first: the closest peer of the routing table, then the further peers.
	second := append([]*dht.Node{}, reported...)
	sort.Slice(second, func(i, j int) bool { return isCloser(second[i].ID, second[j].ID, key) })

	expected = append(expected, sorted[:20]...)
	for _, node := range second[1:5] {
		expected = append(expected, node.ID)
	}

	return expected, trust
}

// TestFindPeerLimit checks the limit of the requests that a lookup for a peer sends: the count of closest peers that the lookup accepts from a peer.
func TestFindPeerLimit(t *testing.T) {
	backend, network := testBackendLoopback(t)

	var out []*protocol.Requests
	backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		out = append(out, requests)
	}

	peer, _, _ := testPeerSocket(t, backend, network)
	key, _, _ := ed25519.GenerateKey(rand.Reader)

	peer.sendAnnouncementFindPeer(&dht.InformationRequest{Key: key})
	peer.sendAnnouncementFindPeer(&dht.InformationRequest{Key: backend.peerPublicKey})

	if len(out) != 2 {
		t.Fatalf("%d Announcements, expected 2", len(out))
	}
	if out[0].FindSelf != 0 || len(out[0].FindPeer) != 1 || !bytes.Equal(out[0].FindPeer[0].Key, key) || out[0].FindPeer[0].Limit != dht.MaxClosest || dht.MaxClosest != 5 {
		t.Fatalf("lookup for a peer: requests %+v", out[0])
	}
	if out[1].FindSelf != dht.MaxClosest || len(out[1].FindPeer) != 0 {
		t.Fatalf("lookup for the own Peer ID: requests %+v", out[1])
	}
}

// TestResponseBlockchain checks what a lookup takes from a Response: the response records of the type that answers the request,
// and of B_RESPONSE_BLOCKCHAIN the storing peers whose blockchain record is valid. The records of a response message are one result.
// Until the last response message arrived, the result indicates that more follow.
func TestResponseBlockchain(t *testing.T) {
	backend, network := testBackendLoopback(t)

	sender, senderPrivateKey, _ := testPeerSocket(t, backend, network)
	known, knownPrivateKey, _ := testPeerSocket(t, backend, network)

	blockchainKey, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _, _ := ed25519.GenerateKey(rand.Reader)
	now := uint32(time.Now().Unix())

	// storing returns a storing peer record for the blockchain with a time relative to now, signed by the key. The peer has the addresses given.
	// The flags of the record are the low 2 bits of the height, and bit 6, which has no meaning.
	storing := func(publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, signedBlockchain ed25519.PublicKey, height uint64, timeOffset int64, ips ...string) (record protocol.StoringPeer) {
		record = protocol.StoringPeer{PeerRecord: protocol.PeerRecord{PublicKey: publicKey, IPv4: testRecordAddresses(112, ips...)}}
		record.Record = protocol.BlockchainRecordSign(privateKey, signedBlockchain, 1, height, uint8(height&3|1<<6), uint32(int64(now)+timeOffset))
		return record
	}

	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		return publicKey, privateKey
	}

	reportedKey, reportedPrivateKey := newKey()
	wrongSignatureKey, _ := newKey()
	_, wrongPrivateKey := newKey()
	expiredKey, expiredPrivateKey := newKey()
	otherBlockchainKey, otherBlockchainPrivateKey := newKey()
	noAddressKey, noAddressPrivateKey := newKey()

	changedHeight := storing(reportedKey, reportedPrivateKey, blockchainKey, 20, 0, "203.0.113.20")
	changedHeight.Record.Count++

	closest := []protocol.PeerRecord{{PublicKey: otherKey, IPv4: testRecordAddresses(112, "203.0.113.9")}}
	closeKey, _ := newKey()
	closestPeer := []protocol.PeerRecord{{PublicKey: closeKey, IPv4: testRecordAddresses(112, "203.0.113.10")}}

	recordBlockchain := protocol.ResponseRecord{Type: protocol.ResponseBBlockchain, Key: blockchainKey, IsLast: true, Storing: []protocol.StoringPeer{
		storing(sender.PublicKey, senderPrivateKey, blockchainKey, 1, 0),                           // the sender itself, without an address
		storing(reportedKey, reportedPrivateKey, blockchainKey, 2, -3600, "203.0.113.2"),           // a peer that is not in the peer list
		storing(known.PublicKey, knownPrivateKey, blockchainKey, 3, 0, "203.0.113.3"),              // a peer of the peer list
		storing(wrongSignatureKey, wrongPrivateKey, blockchainKey, 4, 0, "203.0.113.4"),            // signed by another key
		storing(expiredKey, expiredPrivateKey, blockchainKey, 5, -25*3600, "203.0.113.5"),          // 25 hours in the past
		storing(otherBlockchainKey, otherBlockchainPrivateKey, otherKey, 6, 0, "203.0.113.6"),      // signed for another blockchain
		storing(noAddressKey, noAddressPrivateKey, blockchainKey, 7, 0),                            // valid, without an address
		storing(backend.peerPublicKey, backend.peerPrivateKey, blockchainKey, 8, 0, "203.0.113.8"), // self
		changedHeight, // height changed after signing
	}}
	recordPeer := protocol.ResponseRecord{Type: protocol.ResponseAPeer, Key: blockchainKey, Closest: closestPeer, IsLast: true}
	recordPeerOtherKey := protocol.ResponseRecord{Type: protocol.ResponseAPeer, Key: otherKey, Closest: closest, IsLast: true}
	recordSelf := protocol.ResponseRecord{Type: protocol.ResponseASelf, Closest: closest, IsLast: true}
	recordOtherKey := protocol.ResponseRecord{Type: protocol.ResponseBBlockchain, Key: otherKey, IsLast: true}

	// responseKey hands the records to cmdResponse as a response message to an information request of the action for the key, and returns the results queued.
	// last is whether it is the last response message.
	responseKey := func(action int, key []byte, last bool, records ...protocol.ResponseRecord) (results []*dht.NodeMessage, done bool) {
		info := backend.nodesDHT.NewInformationRequest(action, key, []*dht.Node{{ID: sender.PublicKey, Info: sender}})

		msg := &protocol.MessageResponse{MessageRaw: &protocol.MessageRaw{SequenceInfo: &protocol.SequenceExpiry{Data: info}}, SequenceLast: last}
		msg.Records = records
		sender.cmdResponse(msg, nil)

		info.Terminate()
		for result := range info.ResultChan {
			results = append(results, result)
		}
		return results, last && info.ActiveNodes == 0
	}
	response := func(action int, last bool, records ...protocol.ResponseRecord) (results []*dht.NodeMessage, done bool) {
		return responseKey(action, blockchainKey, last, records...)
	}

	// A lookup for a blockchain takes the A_RESPONSE_PEER record and the B_RESPONSE_BLOCKCHAIN record for the key, as one result.
	results, done := response(dht.ActionFindBlockchain, true, recordPeer, recordPeerOtherKey, recordSelf, recordOtherKey, recordBlockchain)
	if len(results) != 1 || !done || results[0].More {
		t.Fatalf("lookup for a blockchain: %d results, done %t, expected 1 result", len(results), done)
	}
	if len(results[0].Closest) != 1 || !bytes.Equal(results[0].Closest[0].ID, closeKey) {
		t.Fatalf("lookup for a blockchain: %d closest peers, expected the one of the A_RESPONSE_PEER record", len(results[0].Closest))
	}

	expected := []struct {
		publicKey ed25519.PublicKey
		height    uint64
		timeAgo   int64
		peer      *PeerInfo // nil for a peer that is not in the peer list
	}{
		{sender.PublicKey, 1, 0, sender},
		{reportedKey, 2, 3600, nil},
		{known.PublicKey, 3, 0, known},
	}

	if len(results[0].Storing) != len(expected) {
		t.Fatalf("lookup in DHT B: %d storing peers, expected %d", len(results[0].Storing), len(expected))
	}
	for n, node := range results[0].Storing {
		info, ok := node.Info.(*BlockchainStoring)
		if !ok || !bytes.Equal(node.ID, expected[n].publicKey) || !info.Peer.PublicKey.Equal(expected[n].publicKey) {
			t.Fatalf("lookup in DHT B: storing peer %d is %x", n, node.ID)
		}
		if info.Version != 1 || info.Count != expected[n].height || info.Time.Unix() != int64(now)-expected[n].timeAgo {
			t.Errorf("lookup in DHT B: storing peer %d with version %d, count %d, time %s", n, info.Version, info.Count, info.Time)
		}
		if info.CompleteBlocks != (expected[n].height&protocol.BlockchainFlagCompleteBlocks > 0) || info.CompleteFiles != (expected[n].height&protocol.BlockchainFlagCompleteFiles > 0) {
			t.Errorf("lookup in DHT B: storing peer %d with COMPLETE_BLOCKS %t and COMPLETE_FILES %t, flags %#x", n, info.CompleteBlocks, info.CompleteFiles, expected[n].height&3)
		}
		if expected[n].peer != nil && info.Peer != expected[n].peer {
			t.Errorf("lookup in DHT B: storing peer %d is not the peer of the peer list", n)
		}
		if expected[n].peer == nil && (!info.Peer.IsVirtual() || len(info.Peer.targetAddresses) != 1 || !info.Peer.targetAddresses[0].IP.Equal(net.ParseIP("203.0.113.2"))) {
			t.Errorf("lookup in DHT B: storing peer %d is not a virtual peer with the address reported", n)
		}
	}

	// A response message that is not the last one: the result indicates that more follow, the peer is not done.
	results, done = response(dht.ActionFindBlockchain, false, recordPeer)
	if len(results) != 1 || done || !results[0].More || len(results[0].Closest) != 1 || len(results[0].Storing) != 0 {
		t.Fatalf("lookup for a blockchain, first response message: %d results, done %t", len(results), done)
	}
	results, done = response(dht.ActionFindBlockchain, true, recordBlockchain)
	if len(results) != 1 || !done || results[0].More || len(results[0].Closest) != 0 || len(results[0].Storing) != len(expected) {
		t.Fatalf("lookup for a blockchain, last response message: %d results, done %t", len(results), done)
	}

	// A response message without a record for the request is no result.
	results, done = response(dht.ActionFindBlockchain, true, recordPeerOtherKey, recordSelf, recordOtherKey)
	if len(results) != 0 || !done {
		t.Fatalf("lookup for a blockchain, no record for the key: %d results, done %t", len(results), done)
	}

	// A_RESPONSE_SELF answers the lookup for the own Peer ID. A lookup for the own blockchain sends A_FIND_PEER and takes no A_RESPONSE_SELF record.
	results, done = responseKey(dht.ActionFindNode, backend.peerPublicKey, true, recordSelf)
	if len(results) != 1 || !done || len(results[0].Closest) != 1 || !bytes.Equal(results[0].Closest[0].ID, otherKey) {
		t.Fatalf("lookup for the own Peer ID: %d results, done %t, expected 1 result with the peer of the A_RESPONSE_SELF record", len(results), done)
	}
	results, done = responseKey(dht.ActionFindBlockchain, backend.peerPublicKey, true, recordSelf)
	if len(results) != 0 || !done {
		t.Fatalf("lookup for the own blockchain: %d results, done %t, expected no result", len(results), done)
	}

	// A lookup for a peer takes the A_RESPONSE_PEER record for the key.
	results, done = response(dht.ActionFindNode, true, recordPeer, recordPeerOtherKey, recordSelf, recordOtherKey, recordBlockchain)
	if len(results) != 1 || !done || results[0].More || len(results[0].Closest) != 1 || !bytes.Equal(results[0].Closest[0].ID, closeKey) || len(results[0].Storing) != 0 || results[0].SenderInfo != sender {
		t.Fatalf("lookup for a peer: %d results, done %t, expected 1 result without storing peers", len(results), done)
	}
}

// TestBootstrapKademlia checks that the routing table refresh at startup runs once the routing table holds a peer:
// a peer that is added while bootstrapKademlia waits for new peers, and a peer that is in the routing table before it starts.
func TestBootstrapKademlia(t *testing.T) {
	for _, test := range []string{"peer added while waiting", "peer added before the start"} {
		backend, network := testBackendLoopback(t)
		backend.nodesDHT.TimeoutSearch = time.Second
		backend.nodesDHT.TimeoutIR = 100 * time.Millisecond

		// Every node asked answers without reporting a peer.
		requests := make(chan []byte, 100)
		backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
			for _, node := range request.Nodes {
				select {
				case requests <- node.ID:
				default:
				}

				request.QueueResult(&dht.NodeMessage{SenderID: node.ID})
				request.Done()
			}
		}

		var peer *PeerInfo
		if test == "peer added before the start" {
			peer = testPeerLoopback(t, backend, network, 1)
		}

		go backend.bootstrapKademlia()

		if test == "peer added while waiting" {
			for n := 0; ; n++ {
				backend.peerlistMutex.Lock()
				registered := len(backend.peerMonitor) > 0
				backend.peerlistMutex.Unlock()

				if registered {
					break
				} else if n == 100 {
					t.Fatalf("%s: bootstrapKademlia does not wait for new peers", test)
				}
				time.Sleep(10 * time.Millisecond)
			}

			peer = testPeerLoopback(t, backend, network, 1)
		}

		select {
		case nodeID := <-requests:
			if !bytes.Equal(nodeID, peer.PublicKey) {
				t.Errorf("%s: the lookup asks a node that is not the peer in the routing table", test)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: no refresh runs with one peer in the routing table", test)
		}
	}
}

// TestNewNodeAddresses checks which addresses of a peer that is reported again are not yet tried.
func TestNewNodeAddresses(t *testing.T) {
	address := func(ip string, port, portInternal, portExternal uint16) *peerAddress {
		return &peerAddress{IP: net.ParseIP(ip), Port: port, PortInternal: portInternal, PortExternal: portExternal}
	}
	virtual := func(addresses ...*peerAddress) *dht.Node {
		return &dht.Node{Info: &PeerInfo{isVirtual: true, targetAddresses: addresses}}
	}
	connected := &dht.Node{Info: &PeerInfo{}}

	a1 := address("203.0.113.1", 112, 112, 0)
	a2 := address("2001:db8::1", 112, 112, 0)
	a3 := address("203.0.113.3", 112, 112, 0)

	tests := []struct {
		name     string
		known    []*dht.Node
		reported *dht.Node
		expected []*peerAddress // nil = no address is new
	}{
		{"same address", []*dht.Node{virtual(a1, a2)}, virtual(address("203.0.113.1", 112, 112, 0)), nil},
		{"same addresses in two known peers", []*dht.Node{virtual(a1), virtual(a2)}, virtual(a2, a1), nil},
		{"one new address", []*dht.Node{virtual(a1, a2)}, virtual(a1, a3), []*peerAddress{a3}},
		{"new address in the second known peer", []*dht.Node{virtual(a1), virtual(a3)}, virtual(a3, a2), []*peerAddress{a2}},
		{"other port", []*dht.Node{virtual(a1)}, virtual(address("203.0.113.1", 5455, 112, 0)), []*peerAddress{address("203.0.113.1", 5455, 112, 0)}},
		{"other internal port", []*dht.Node{virtual(a1)}, virtual(address("203.0.113.1", 112, 113, 0)), []*peerAddress{address("203.0.113.1", 112, 113, 0)}},
		{"other external port", []*dht.Node{virtual(a1)}, virtual(address("203.0.113.1", 112, 112, 5455)), []*peerAddress{address("203.0.113.1", 112, 112, 5455)}},
		{"reported peer is in the peer list", []*dht.Node{virtual(a1)}, connected, nil},
		{"known peer is in the peer list", []*dht.Node{connected}, virtual(a3), nil},
	}

	for _, test := range tests {
		node := newNodeAddresses(test.known, test.reported)

		if test.expected == nil {
			if node != nil {
				t.Errorf("%s: a peer is returned", test.name)
			}
			continue
		}

		if node != test.reported {
			t.Errorf("%s: the reported peer is not returned", test.name)
			continue
		}

		addresses := node.Info.(*PeerInfo).targetAddresses
		if len(addresses) != len(test.expected) {
			t.Errorf("%s: %d addresses returned, expected %d", test.name, len(addresses), len(test.expected))
			continue
		}
		for n := range addresses {
			if !addresses[n].IP.Equal(test.expected[n].IP) || addresses[n].Port != test.expected[n].Port || addresses[n].PortInternal != test.expected[n].PortInternal || addresses[n].PortExternal != test.expected[n].PortExternal {
				t.Errorf("%s: address %d is %v", test.name, n, *addresses[n])
			}
		}
	}
}

// TestFindKeywordRequest checks that a lookup for a keyword sends an Announcement with an A_FIND_PEER request of the limit delta and a C_FIND_KEYWORD request of the limit of the lookup,
// both for the key of the keyword, to the peers of the routing table. A lookup with the limit 0 sends the A_FIND_PEER request only.
func TestFindKeywordRequest(t *testing.T) {
	backend, network := testBackendLoopback(t)
	backend.initKademlia()

	peer, _, _ := testPeerSocket(t, backend, network)

	type sent struct {
		receiver ed25519.PublicKey
		requests *protocol.Requests
	}
	out := make(chan sent, 10)
	backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		out <- sent{receiverPublicKey, requests}
	}

	key := protocol.KeywordKey("bitcoin")

	backend.nodesDHT.TimeoutSearch = time.Second
	backend.nodesDHT.TimeoutIR = 200 * time.Millisecond

	if _, err := backend.FindKeyword("bitcoin", 0); err == nil {
		t.Fatal("lookup for a keyword with the limit 0 started")
	}

	for _, limit := range []uint8{30, 255, 0} {
		var search *dht.SearchClient
		var err error
		if limit > 0 {
			search, err = backend.FindKeyword("bitcoin", limit)
		} else {
			search, err = backend.nodesDHT.FindKeyword(key, 0)
		}
		if err != nil {
			t.Fatal(err)
		}

		select {
		case message := <-out:
			if !message.receiver.Equal(peer.PublicKey) || message.requests == nil || message.requests.FindSelf != 0 || len(message.requests.FindBlockchain) != 0 || len(message.requests.StoreKeyword) != 0 ||
				len(message.requests.FindPeer) != 1 || !bytes.Equal(message.requests.FindPeer[0].Key, key) || message.requests.FindPeer[0].Limit != delta || delta != 20 {
				t.Fatalf("limit %d: unexpected Announcement: %+v", limit, message.requests)
			}
			if limit > 0 && (len(message.requests.FindKeyword) != 1 || !bytes.Equal(message.requests.FindKeyword[0].Key, key) || message.requests.FindKeyword[0].Limit != limit) || limit == 0 && len(message.requests.FindKeyword) != 0 {
				t.Fatalf("limit %d: unexpected C_FIND_KEYWORD request: %+v", limit, message.requests.FindKeyword)
			}
		case <-time.After(time.Second):
			t.Fatalf("limit %d: no Announcement sent", limit)
		}

		// The peer does not answer: no peer is left to ask, the lookup ends.
		select {
		case result := <-search.Announcing:
			t.Fatalf("limit %d: unexpected announcing peer %x", limit, result.AnnouncingNode.ID)
		case <-search.TerminateSignal:
		case <-time.After(time.Second):
			t.Fatalf("limit %d: the lookup did not end", limit)
		}
	}
}

// TestResponseKeyword checks what a lookup for a keyword takes from a Response: the A_RESPONSE_PEER record and the C_RESPONSE_KEYWORD record for the key,
// and of C_RESPONSE_KEYWORD the announcing peers whose keyword record is valid.
func TestResponseKeyword(t *testing.T) {
	backend, network := testBackendLoopback(t)

	sender, senderPrivateKey, _ := testPeerSocket(t, backend, network)
	known, knownPrivateKey, _ := testPeerSocket(t, backend, network)

	key, otherKey := protocol.KeywordKey("bitcoin"), protocol.KeywordKey("pdf")
	now := time.Now()

	// announcing returns an announcing peer record for the key with a keyword record of a time relative to now, signed by the key for signedKey. The peer has the addresses given.
	announcing := func(publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, signedKey []byte, timeOffset time.Duration, blocks []uint64, ips ...string) (record protocol.AnnouncingPeer) {
		record = protocol.AnnouncingPeer{PeerRecord: protocol.PeerRecord{PublicKey: publicKey, IPv4: testRecordAddresses(112, ips...)}, KeywordRecord: testKeywordRecord(t, privateKey, signedKey, 3, now.Add(timeOffset), blocks...)}
		copy(record.Key[:], key)
		return record
	}

	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
		return publicKey, privateKey
	}

	reportedKey, reportedPrivateKey := newKey()
	wrongSignatureKey, _ := newKey()
	_, wrongPrivateKey := newKey()
	expiredKey, expiredPrivateKey := newKey()
	otherKeywordKey, otherKeywordPrivateKey := newKey()
	noAddressKey, noAddressPrivateKey := newKey()

	changedBlock := announcing(reportedKey, reportedPrivateKey, key, 0, []uint64{20}, "203.0.113.20")
	changedBlock.Blocks[0]++

	closeKey, _ := newKey()
	closestPeer := []protocol.PeerRecord{{PublicKey: closeKey, IPv4: testRecordAddresses(112, "203.0.113.10")}}

	recordKeyword := protocol.ResponseRecord{Type: protocol.ResponseCKeyword, Key: key, IsLast: true, Announcing: []protocol.AnnouncingPeer{
		announcing(sender.PublicKey, senderPrivateKey, key, 0, []uint64{1}),                                  // the sender itself, without an address
		announcing(reportedKey, reportedPrivateKey, key, -time.Hour, []uint64{2, 3, 4, 5, 6}, "203.0.113.2"), // a peer that is not in the peer list
		announcing(known.PublicKey, knownPrivateKey, key, 0, []uint64{3}, "203.0.113.3"),                     // a peer of the peer list
		announcing(wrongSignatureKey, wrongPrivateKey, key, 0, []uint64{4}, "203.0.113.4"),                   // signed by another key
		announcing(expiredKey, expiredPrivateKey, key, -25*time.Hour, []uint64{5}, "203.0.113.5"),            // 25 hours in the past
		announcing(otherKeywordKey, otherKeywordPrivateKey, otherKey, 0, []uint64{6}, "203.0.113.6"),         // signed for another key
		announcing(noAddressKey, noAddressPrivateKey, key, 0, []uint64{7}),                                   // valid, without an address
		announcing(backend.peerPublicKey, backend.peerPrivateKey, key, 0, []uint64{8}, "203.0.113.8"),        // self
		changedBlock, // block number changed after signing
	}}
	recordPeer := protocol.ResponseRecord{Type: protocol.ResponseAPeer, Key: key, Closest: closestPeer, IsLast: true}
	recordKeywordOtherKey := protocol.ResponseRecord{Type: protocol.ResponseCKeyword, Key: otherKey, IsLast: true, Announcing: []protocol.AnnouncingPeer{{PeerRecord: protocol.PeerRecord{PublicKey: reportedKey, IPv4: testRecordAddresses(112, "203.0.113.2")}, KeywordRecord: testKeywordRecord(t, reportedPrivateKey, otherKey, 3, now, 9)}}}
	recordBlockchain := protocol.ResponseRecord{Type: protocol.ResponseBBlockchain, Key: key, IsLast: true}

	// response hands the records to cmdResponse as the last response message to an information request of the action for the key, and returns the results queued.
	response := func(action int, records ...protocol.ResponseRecord) (results []*dht.NodeMessage) {
		info := backend.nodesDHT.NewInformationRequest(action, key, []*dht.Node{{ID: sender.PublicKey, Info: sender}})

		msg := &protocol.MessageResponse{MessageRaw: &protocol.MessageRaw{SequenceInfo: &protocol.SequenceExpiry{Data: info}}, SequenceLast: true}
		msg.Records = records
		sender.cmdResponse(msg, nil)

		info.Terminate()
		for result := range info.ResultChan {
			results = append(results, result)
		}
		return results
	}

	results := response(dht.ActionFindKeyword, recordPeer, recordKeywordOtherKey, recordBlockchain, recordKeyword)
	if len(results) != 1 || results[0].More {
		t.Fatalf("lookup for a keyword: %d results, expected 1", len(results))
	}
	if len(results[0].Closest) != 1 || !bytes.Equal(results[0].Closest[0].ID, closeKey) || len(results[0].Storing) != 0 {
		t.Fatalf("lookup for a keyword: %d closest peers, expected the one of the A_RESPONSE_PEER record", len(results[0].Closest))
	}

	expected := []struct {
		publicKey ed25519.PublicKey
		blocks    []uint64
		timeAgo   time.Duration
		peer      *PeerInfo // nil for a peer that is not in the peer list
	}{
		{sender.PublicKey, []uint64{1}, 0, sender},
		{reportedKey, []uint64{2, 3, 4, 5, 6}, time.Hour, nil},
		{known.PublicKey, []uint64{3}, 0, known},
	}

	if len(results[0].Announcing) != len(expected) {
		t.Fatalf("lookup for a keyword: %d announcing peers, expected %d", len(results[0].Announcing), len(expected))
	}
	for n, node := range results[0].Announcing {
		info, ok := node.Info.(*KeywordAnnouncing)
		if !ok || !bytes.Equal(node.ID, expected[n].publicKey) || !info.Peer.PublicKey.Equal(expected[n].publicKey) {
			t.Fatalf("lookup for a keyword: announcing peer %d is %x", n, node.ID)
		}
		if info.Version != 3 || !slices.Equal(info.Blocks, expected[n].blocks) || info.Time.Unix() != now.Add(-expected[n].timeAgo).Unix() {
			t.Errorf("lookup for a keyword: announcing peer %d with version %d, blocks %v, time %s", n, info.Version, info.Blocks, info.Time)
		}
		if expected[n].peer != nil && info.Peer != expected[n].peer {
			t.Errorf("lookup for a keyword: announcing peer %d is not the peer of the peer list", n)
		}
		if expected[n].peer == nil && (!info.Peer.IsVirtual() || len(info.Peer.targetAddresses) != 1 || !info.Peer.targetAddresses[0].IP.Equal(net.ParseIP("203.0.113.2"))) {
			t.Errorf("lookup for a keyword: announcing peer %d is not a virtual peer with the address reported", n)
		}
	}

	// A response message without a record for the request is no result.
	if results = response(dht.ActionFindKeyword, recordKeywordOtherKey, recordBlockchain); len(results) != 0 {
		t.Fatalf("lookup for a keyword, no record for the key: %d results", len(results))
	}

	// A lookup for a blockchain or for a peer takes no C_RESPONSE_KEYWORD record.
	for _, action := range []int{dht.ActionFindBlockchain, dht.ActionFindNode} {
		if results = response(action, recordKeyword); len(results) != 0 {
			t.Fatalf("action %d: %d results from a C_RESPONSE_KEYWORD record", action, len(results))
		}
		if results = response(action, recordPeer, recordKeyword); len(results) != 1 || len(results[0].Announcing) != 0 || len(results[0].Closest) != 1 {
			t.Fatalf("action %d: %d results from an A_RESPONSE_PEER and a C_RESPONSE_KEYWORD record, expected 1 without announcing peers", action, len(results))
		}
	}
}
