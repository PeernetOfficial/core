/*
File Name:  Lookup Second Path_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package dht

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestLookupSecondPathFake searches for the nodes that store a blockchain and for the nodes that announced a keyword from a node whose routing table holds only fake nodes, in a simulated network of 2000 nodes:
// with nodes that answer at once and nodes that answer delayed, one at a time in random order. Each fake node reports 20 fake nodes that are closer to the key than every node of the network.
// The node of the trust list is a node of the network. One of the 5 closest nodes of the network to the key reports two storing nodes or two announcing nodes.
// The first path ends at fake nodes once 100 of them were sent the request. The second path ends at the 5 closest nodes of the network: they are its nodes that answered, the closest first,
// and what they report is handed over. The search must not wait for a timeout: it runs in a synctest bubble and the clock of the bubble does not advance.
func TestLookupSecondPathFake(t *testing.T) {
	network := testNetwork2000(t)
	defer func() { network.storing, network.announcing, network.limit, network.trust = nil, nil, 0, nil }()
	network.limit = 5
	random := testRandom(4)

	for _, test := range []struct {
		action  int
		delayed bool
	}{{ActionFindBlockchain, false}, {ActionFindBlockchain, true}, {ActionFindKeyword, false}, {ActionFindKeyword, true}} {
		lookups := 50
		if test.delayed {
			lookups = 20
		}

		run := func(t *testing.T) {
			for n := 0; n < lookups; n++ {
				key := testIDRandom(random)
				network.trust = network.ids[random.Intn(len(network.ids))]

				// The searching node is not a node of the network. Its routing table holds 8 fake nodes.
				dht := NewDHT(&Node{ID: testIDRandom(random)}, 256, 20, 5, 5, 20, 20)
				for distance := uint32(1<<30 + 8); distance > 1<<30; distance-- {
					dht.AddNode(&Node{ID: testIDDistance(key, distance)})
				}

				closest := testClosest(network.all, key, 5, func(node *Node) bool { return true })

				keeper := closest[n%5]
				found := []*Node{{ID: testIDRandom(random)}, {ID: testIDRandom(random)}}
				network.storing, network.announcing = map[string][]*Node{string(keeper.ID): found}, nil
				if test.action == ActionFindKeyword {
					network.storing, network.announcing = nil, map[string][]*Node{string(keeper.ID): found}
				}

				timeStart := time.Now()
				lookup := network.startFrom(dht, test.action, key, 5, test.delayed)

				var handed []*SearchResult
				switch {
				case test.delayed:
					handed = lookup.run(t, random)
				case test.action == ActionFindBlockchain:
					handed = testCollectStoring(lookup.search)
				default:
					handed = testCollectAnnouncing(lookup.search)
				}

				if result, ok := <-lookup.search.Results; ok {
					t.Fatalf("action %d, lookup %d: unexpected result from %x", test.action, n, result.SenderID)
				}
				if elapsed := time.Since(timeStart); elapsed != 0 {
					t.Fatalf("action %d, lookup %d: search ended after %s", test.action, n, elapsed)
				}

				lookup.checkPaths(t, key)
				lookup.checkEndPath(t, key, 1)

				// The requests: 100 to fake nodes on the first path, and on the second path one to the node of the trust list and one to each of the 5 closest nodes it reports.
				fake, real := 0, 0
				for id, count := range lookup.sent {
					if network.nodes[id] == nil {
						fake += count
					} else {
						real += count
					}
				}
				if fake != MaxRequests || real != 6 {
					t.Fatalf("action %d, lookup %d: %d requests sent to fake nodes and %d to nodes of the network, expected %d and 6", test.action, n, fake, real, MaxRequests)
				}

				first := lookup.search.ClosestAnswered(20)
				if len(first) != 20 {
					t.Fatalf("action %d, lookup %d: %d nodes answered on the first path, expected 20 at least", test.action, n, len(first))
				}
				for _, node := range first {
					if network.nodes[string(node.ID)] != nil {
						t.Fatalf("action %d, lookup %d: node %x of the network is among the 20 closest nodes that answered on the first path", test.action, n, node.ID)
					}
				}

				testCompareNodes(t, fmt.Sprintf("action %d, lookup %d: second path", test.action, n), lookup.search.ClosestAnsweredSecond(5), closest)

				if len(handed) != 2 {
					t.Fatalf("action %d, lookup %d: %d nodes handed over, expected 2", test.action, n, len(handed))
				}
				for number, result := range handed {
					node := result.StoringNode
					if test.action == ActionFindKeyword {
						node = result.AnnouncingNode
					}
					if node != found[number] || !bytes.Equal(result.SenderID, keeper.ID) || !bytes.Equal(result.Key, key) || result.Action != test.action {
						t.Fatalf("action %d, lookup %d: unexpected node handed over, reported by %x", test.action, n, result.SenderID)
					}
				}
			}
		}

		synctest.Test(t, run)
	}
}

// testReply is a message that a node sends in answer to a request, after the delay. A message with more is followed by a further one.
type testReply struct {
	delay   time.Duration
	closest []*Node
	storing []*Node
	more    bool
}

// testDistance returns the XOR distance of an ID that testIDDistance returned to its key.
func testDistance(key, id []byte) uint32 {
	return binary.BigEndian.Uint32(key[len(key)-4:]) ^ binary.BigEndian.Uint32(id[len(id)-4:])
}

// testLookupSecond runs a search for the nodes that store the blockchain of key. The routing table of the searching node holds the nodes of table, trust is the node of the trust list.
// A node that is sent the request answers with the messages that answer returns for it, each after its delay, or does not answer if there is none.
// It returns the search, the storing nodes that were handed over, the count of requests each node was sent and the time the search took.
func testLookupSecond(t *testing.T, key []byte, table []*Node, trust *Node, timeoutIR time.Duration, answer func(node *Node) []testReply) (search *SearchClient, storing []*SearchResult, requests map[string]int, elapsed time.Duration) {
	dht := NewDHT(&Node{ID: testID(t)}, 256, 20, 5, 5, 20, 20)
	for _, node := range table {
		dht.AddNode(node)
	}
	dht.TrustNode = func() *Node { return trust }
	dht.TimeoutSearch, dht.TimeoutIR = 2*time.Second, timeoutIR

	requests = make(map[string]int)

	var answers sync.WaitGroup

	dht.SendRequest = func(request *InformationRequest) {
		for _, node := range request.Nodes {
			requests[string(node.ID)]++

			replies, delayed := answer(node), false
			for _, reply := range replies {
				delayed = delayed || reply.delay > 0
			}

			send := func() {
				for _, reply := range replies {
					time.Sleep(reply.delay)
					request.QueueResult(&NodeMessage{SenderID: node.ID, Closest: reply.closest, Storing: reply.storing, More: reply.more})
				}
				request.Done()
			}

			switch {
			case len(replies) == 0:
			case delayed:
				answers.Go(send)
			default:
				send()
			}
		}
	}

	timeStart := time.Now()

	search, err := dht.FindBlockchain(key)
	if err != nil {
		t.Fatal(err)
	}

	storing = testCollectStoring(search)
	elapsed = time.Since(timeStart)

	// The answers that are under way when the search ends are waited for: a synctest bubble ends with a panic if a goroutine is left.
	answers.Wait()

	return search, storing, requests, elapsed
}

// testSecondCheck checks the count of requests that each of the nodes was sent, and the nodes that answered on the first and on the second path, the closest to the key first.
func testSecondCheck(t *testing.T, name string, search *SearchClient, requests map[string]int, sent map[*Node]int, first, second []*Node) {
	t.Helper()

	for node, expected := range sent {
		if count := requests[string(node.ID)]; count != expected {
			t.Errorf("%s: the node at distance %d was sent %d requests, expected %d", name, testDistance(search.Key, node.ID), count, expected)
		}
	}

	for number, expected := range [][]*Node{first, second} {
		answered := search.closestAnswered(number, 20)
		if len(answered) != len(expected) {
			t.Fatalf("%s: %d nodes answered on path %d, expected %d", name, len(answered), number+1, len(expected))
		}
		for n, node := range answered {
			if node != expected[n] {
				t.Fatalf("%s: number %d of the nodes that answered on path %d is the node at distance %d, expected the one at distance %d", name, n+1, number+1, testDistance(search.Key, node.ID), testDistance(search.Key, expected[n].ID))
			}
		}
	}
}

// TestLookupSecondPath checks the second path of a search for the nodes that store a blockchain: the nodes that the node of the trust list reports, and the nodes that they report in turn.
// It runs in a synctest bubble: the delays of the answers and the timeouts pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupSecondPath(t *testing.T) {
	synctest.Test(t, testLookupSecondPath)
}

func testLookupSecondPath(t *testing.T) {
	key := testID(t)
	at := func(distance uint32) *Node { return &Node{ID: testIDDistance(key, distance)} }

	// Node T is the node of the trust list. Nodes A and B are far from the key. Nodes H1 to H20 are close to the key and report each other, H3 reports a storing node.
	nodeT, nodeA, nodeB := at(1<<28), at(1<<26), at(1<<26+1)
	storingNode := &Node{ID: testID(t)}

	var nodesH []*Node
	for distance := uint32(1<<24 + 1); distance <= 1<<24+20; distance++ {
		nodesH = append(nodesH, at(distance))
	}
	isH := func(node *Node) bool {
		distance := testDistance(key, node.ID)
		return distance > 1<<24 && distance <= 1<<24+20
	}
	replyH := func(node *Node) []testReply {
		reply := testReply{}
		for _, other := range nodesH {
			if other != node {
				reply.closest = append(reply.closest, other)
			}
		}
		if node == nodesH[2] {
			reply.storing = []*Node{storingNode}
		}
		return []testReply{reply}
	}

	// The routing table holds 5 fake nodes. Each fake node reports 20 fake nodes that are closer to the key than every node before. Node T reports nodes H1 to H20.
	// The first path ends once 100 fake nodes were sent the request. The second path ends when H1 to H5 have answered: H6 to H20 are not sent the request.
	fakeDistance := uint32(1 << 20)
	fakeNodes := func(count int) (nodes []*Node) {
		for n := 0; n < count; n++ {
			fakeDistance--
			nodes = append(nodes, at(fakeDistance))
		}
		return nodes
	}

	search, storing, requests, elapsed := testLookupSecond(t, key, fakeNodes(5), nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		switch {
		case node == nodeT:
			return []testReply{{closest: nodesH}}
		case isH(node):
			return replyH(node)
		}
		return []testReply{{closest: fakeNodes(20)}}
	})

	fake := 0
	for id, count := range requests {
		if testDistance(key, []byte(id)) < 1<<20 {
			fake += count
		}
	}
	if fake != MaxRequests || len(requests) != MaxRequests+6 {
		t.Errorf("fake nodes: %d requests sent to fake nodes and %d nodes were sent the request, expected %d and %d", fake, len(requests), MaxRequests, MaxRequests+6)
	}
	first := search.ClosestAnswered(20)
	for _, node := range first {
		if testDistance(key, node.ID) >= 1<<20 {
			t.Errorf("fake nodes: the node at distance %d is among the 20 closest nodes that answered on the first path", testDistance(key, node.ID))
		}
	}
	testSecondCheck(t, "fake nodes", search, requests, map[*Node]int{nodeT: 1, nodesH[0]: 1, nodesH[4]: 1, nodesH[5]: 0, nodesH[19]: 0}, first, nodesH[:5])
	if len(first) != 20 || len(storing) != 1 || storing[0].StoringNode != storingNode || !bytes.Equal(storing[0].SenderID, nodesH[2].ID) {
		t.Errorf("fake nodes: %d nodes answered on the first path and %d storing nodes were handed over, expected 20 and the one that H3 reports", len(first), len(storing))
	}
	if elapsed != 0 {
		t.Errorf("fake nodes: search ended after %s", elapsed)
	}

	// The routing table holds node A, which reports no node. H2 does not answer: H6 takes its place among the beta closest nodes of the second path.
	// It is sent the request in the next information request with the 4 closest nodes not yet contacted, H7 to H10.
	search, storing, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		switch {
		case node == nodeT:
			return []testReply{{closest: nodesH}}
		case node == nodesH[1]:
			return nil
		case isH(node):
			return replyH(node)
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "node of the second path does not answer", search, requests, map[*Node]int{nodeA: 1, nodeT: 1, nodesH[1]: 1, nodesH[5]: 1, nodesH[9]: 1, nodesH[10]: 0},
		[]*Node{nodeA}, append([]*Node{nodesH[0]}, nodesH[2:10]...))
	testCompareNodes(t, "node of the second path does not answer", search.ClosestAnsweredSecond(5), []*Node{nodesH[0], nodesH[2], nodesH[3], nodesH[4], nodesH[5]})
	if len(storing) != 1 || len(requests) != 12 || !search.unanswered[string(nodesH[1].ID)] || len(search.unanswered) != 1 {
		t.Errorf("node of the second path does not answer: %d storing nodes handed over, %d nodes were sent the request, %d nodes are recorded as not answering", len(storing), len(requests), len(search.unanswered))
	}
	// The search waits for H2 until the information request to H1 to H5 times out. H6 to H10 answer at once.
	if expected := 100 * time.Millisecond; elapsed != expected {
		t.Errorf("node of the second path does not answer: search ended after %s, expected %s", elapsed, expected)
	}

	// Node T does not answer: the search ends with the first path once the request to T timed out.
	search, _, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		if node == nodeT {
			return nil
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "node of the trust list does not answer", search, requests, map[*Node]int{nodeA: 1, nodeT: 1}, []*Node{nodeA}, nil)
	if expected := 100 * time.Millisecond; elapsed != expected || len(requests) != 2 {
		t.Errorf("node of the trust list does not answer: search ended after %s and %d nodes were sent the request, expected %s and 2", elapsed, len(requests), expected)
	}

	// Node T does not answer, and neither does node 23 of the first path, which is sent the request 50 ms after T. The routing table holds nodes 3 to 22 by their distance to the key.
	// Node 3 answers after 50 ms and reports nodes 1 and 23: both are sent the request, and the first path has ended when node 1 has answered.
	// The search ends when the request to T timed out, while the request to node 23 is under way.
	search, _, requests, elapsed = testLookupSecond(t, key, func() (table []*Node) {
		for distance := uint32(3); distance <= 22; distance++ {
			table = append(table, at(distance))
		}
		return table
	}(), nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		switch testDistance(key, node.ID) {
		case 3:
			return []testReply{{closest: []*Node{at(1), at(23)}, delay: 50 * time.Millisecond}}
		case 23, 1 << 28:
			return nil
		}
		return []testReply{{}}
	})

	if expected := 100 * time.Millisecond; elapsed != expected || len(requests) != 23 || requests[string(at(23).ID)] != 1 || len(search.ClosestAnswered(30)) != 21 || len(search.ClosestAnsweredSecond(5)) != 0 {
		t.Errorf("node of the trust list and a far node of the first path do not answer: search ended after %s, %d nodes were sent the request and %d answered on the first path, expected %s, 23 and 21", elapsed, len(requests), len(search.ClosestAnswered(30)), expected)
	}

	// A result on the second path starts no level of the first path. The routing table holds nodes 1 to 10 by their distance to the key, which answer after 50 ms.
	// T reports H1 at once, and H1 answers at once: the first path has nodes that are not yet contacted then, and they are sent the request when the first 5 nodes have answered.
	search, _, requests, elapsed = testLookupSecond(t, key, func() (table []*Node) {
		for distance := uint32(1); distance <= 10; distance++ {
			table = append(table, at(distance))
		}
		return table
	}(), nodeT, 200*time.Millisecond, func(node *Node) []testReply {
		switch {
		case node == nodeT:
			return []testReply{{closest: nodesH[:1]}}
		case node == nodesH[0]:
			return []testReply{{}}
		}
		return []testReply{{delay: 50 * time.Millisecond}}
	})

	// Two levels of the first path, each answered after 50 ms.
	if expected := 100 * time.Millisecond; elapsed != expected || len(requests) != 12 || len(search.ClosestAnswered(20)) != 10 || len(search.ClosestAnsweredSecond(5)) != 1 {
		t.Errorf("result on the second path while the first path has nodes not yet contacted: search ended after %s and %d nodes were sent the request, expected %s and 12", elapsed, len(requests), expected)
	}

	// Node T answers in two messages: with H2 to H6 at once, and with H1 after 30 ms. H2 to H6 answer at once and report no node.
	// The second path has not ended before the last message of T arrived: H1 is sent the request.
	search, _, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		if node == nodeT {
			return []testReply{{closest: nodesH[1:6], more: true}, {closest: nodesH[:1], delay: 30 * time.Millisecond}}
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "node of the trust list answers in two messages", search, requests, map[*Node]int{nodeA: 1, nodeT: 1, nodesH[0]: 1, nodesH[5]: 1}, []*Node{nodeA}, nodesH[:6])
	if expected := 30 * time.Millisecond; elapsed != expected {
		t.Errorf("node of the trust list answers in two messages: search ended after %s, expected %s", elapsed, expected)
	}

	// Node T is in the routing table: it is sent the request once, and the nodes that it reports are on both paths.
	search, _, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA, nodeT}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		if node == nodeT {
			return []testReply{{closest: nodesH[:2]}}
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "node of the trust list is in the routing table", search, requests, map[*Node]int{nodeA: 1, nodeT: 1, nodesH[0]: 1, nodesH[1]: 1}, []*Node{nodesH[0], nodesH[1], nodeA, nodeT}, nodesH[:2])
	if elapsed != 0 || len(requests) != 4 {
		t.Errorf("node of the trust list is in the routing table: search ended after %s and %d nodes were sent the request", elapsed, len(requests))
	}

	// The routing table is empty: the search has the second path only.
	search, _, requests, elapsed = testLookupSecond(t, key, nil, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		if node == nodeT {
			return []testReply{{closest: nodesH[:2]}}
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "empty routing table", search, requests, map[*Node]int{nodeT: 1, nodesH[0]: 1, nodesH[1]: 1}, nil, nodesH[:2])
	if elapsed != 0 || len(requests) != 3 {
		t.Errorf("empty routing table: search ended after %s and %d nodes were sent the request", elapsed, len(requests))
	}

	// There is no node of the trust list: the search has one path.
	search, _, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA, nodeB}, nil, 100*time.Millisecond, func(node *Node) []testReply {
		return []testReply{{}}
	})

	testSecondCheck(t, "no node of the trust list", search, requests, map[*Node]int{nodeA: 1, nodeB: 1}, []*Node{nodeA, nodeB}, nil)
	if elapsed != 0 || len(requests) != 2 || len(search.paths) != 1 {
		t.Errorf("no node of the trust list: search ended after %s, %d nodes were sent the request, the search has %d paths", elapsed, len(requests), len(search.paths))
	}
}

// TestLookupSecondPathBoth checks a node that is on both paths of a search: it is sent the request once, and the nodes that it reports are on both paths, whichever path it was on first.
// It runs in a synctest bubble: the delays of the answers pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupSecondPathBoth(t *testing.T) {
	synctest.Test(t, testLookupSecondPathBoth)
}

func testLookupSecondPathBoth(t *testing.T) {
	key := testID(t)
	at := func(distance uint32) *Node { return &Node{ID: testIDDistance(key, distance)} }

	// Node T is the node of the trust list. The routing table holds nodes A and B. The nodes by their distance to the key: E, C, G, A, D, B.
	nodeT, nodeE, nodeC, nodeG, nodeA, nodeD, nodeB := at(1<<28), at(1), at(2), at(3), at(4), at(5), at(6)
	all := map[*Node]int{nodeT: 1, nodeA: 1, nodeB: 1, nodeC: 1, nodeD: 1, nodeE: 1, nodeG: 1}

	// A reports C, which reports E. They have answered when T reports A and D after 30 ms: A is on the second path from then on, and with it C and E.
	// D is sent the request and reports G, which is on the second path only. T reports A as a node of its own: the node of the search is the one that was sent the request.
	search, _, requests, elapsed := testLookupSecond(t, key, []*Node{nodeA, nodeB}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		switch node {
		case nodeT:
			return []testReply{{closest: []*Node{{ID: nodeA.ID}, nodeD}, delay: 30 * time.Millisecond}}
		case nodeA:
			return []testReply{{closest: []*Node{nodeC}}}
		case nodeC:
			return []testReply{{closest: []*Node{nodeE}}}
		case nodeD:
			return []testReply{{closest: []*Node{nodeG}}}
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "on the first path first", search, requests, all, []*Node{nodeE, nodeC, nodeA, nodeB}, []*Node{nodeE, nodeC, nodeG, nodeA, nodeD})
	// The first path has ended at once. The search waits for the answer of T, the nodes that follow answer at once.
	if expected := 30 * time.Millisecond; elapsed != expected || len(requests) != len(all) {
		t.Errorf("on the first path first: search ended after %s and %d nodes were sent the request, expected %s and %d", elapsed, len(requests), expected, len(all))
	}

	// T reports D, which reports G. They have answered when A reports D and C after 30 ms: D is on the first path from then on, and with it G. C is sent the request and reports E.
	// A reports D as a node of its own.
	search, _, requests, elapsed = testLookupSecond(t, key, []*Node{nodeA, nodeB}, nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		switch node {
		case nodeT:
			return []testReply{{closest: []*Node{nodeD}}}
		case nodeA:
			return []testReply{{closest: []*Node{{ID: nodeD.ID}, nodeC}, delay: 30 * time.Millisecond}}
		case nodeC:
			return []testReply{{closest: []*Node{nodeE}}}
		case nodeD:
			return []testReply{{closest: []*Node{nodeG}}}
		}
		return []testReply{{}}
	})

	testSecondCheck(t, "on the second path first", search, requests, all, []*Node{nodeE, nodeC, nodeG, nodeA, nodeD, nodeB}, []*Node{nodeG, nodeD})
	if expected := 30 * time.Millisecond; elapsed != expected || len(requests) != len(all) {
		t.Errorf("on the second path first: search ended after %s and %d nodes were sent the request, expected %s and %d", elapsed, len(requests), expected, len(all))
	}
}

// TestLookupSecondPathMaxRequests checks the limit of the requests of a search with two paths: on each path 100 nodes are sent the request, the request to the node of the trust list counts on the second path.
// On both paths every node reports 20 nodes that are closer to the key than all nodes of the path before.
func TestLookupSecondPathMaxRequests(t *testing.T) {
	synctest.Test(t, testLookupSecondPathMaxRequests)
}

func testLookupSecondPathMaxRequests(t *testing.T) {
	key := testID(t)
	nodeT := &Node{ID: testIDDistance(key, 1<<28)}

	// The nodes of the first path are at a distance below 1<<20, the nodes of the second path at a distance from 1<<20 on.
	distance := []uint32{1 << 20, 1 << 24}
	next := func(path, count int) (nodes []*Node) {
		for n := 0; n < count; n++ {
			distance[path]--
			nodes = append(nodes, &Node{ID: testIDDistance(key, distance[path])})
		}
		return nodes
	}

	_, _, requests, elapsed := testLookupSecond(t, key, next(0, 3), nodeT, 100*time.Millisecond, func(node *Node) []testReply {
		if node == nodeT || testDistance(key, node.ID) >= 1<<20 {
			return []testReply{{closest: next(1, 20)}}
		}
		return []testReply{{closest: next(0, 20)}}
	})

	count := []int{0, 0}
	for id, sent := range requests {
		if testDistance(key, []byte(id)) < 1<<20 {
			count[0] += sent
		} else {
			count[1] += sent
		}
	}

	if count[0] != MaxRequests || count[1] != MaxRequests || requests[string(nodeT.ID)] != 1 || len(requests) != 2*MaxRequests {
		t.Errorf("%d requests sent on the first path and %d on the second, %d to the node of the trust list, expected %d on each path and 1", count[0], count[1], requests[string(nodeT.ID)], MaxRequests)
	}
	if elapsed != 0 {
		t.Errorf("search ended after %s", elapsed)
	}
}

// TestLookupTrustNode checks which searches send the request to the node of the trust list: a search for the nodes that store a blockchain and a search for the nodes that announced a keyword.
// A search for a node has one path.
func TestLookupTrustNode(t *testing.T) {
	key := testID(t)
	nodeT, nodeA := &Node{ID: testIDDistance(key, 1<<28)}, &Node{ID: testIDDistance(key, 8)}

	dht := NewDHT(&Node{ID: testID(t)}, 256, 20, 5, 5, 20, 20)
	dht.AddNode(nodeA)
	dht.TrustNode = func() *Node { return nodeT }

	requests := make(map[string]int)

	dht.SendRequest = func(request *InformationRequest) {
		for _, node := range request.Nodes {
			requests[string(node.ID)]++
			request.QueueResult(&NodeMessage{SenderID: node.ID})
			request.Done()
		}
	}

	if node, err := dht.FindNode(key); err != nil || node != nil {
		t.Fatalf("search for a node: unexpected result: %v", err)
	}
	if len(requests) != 1 || requests[string(nodeA.ID)] != 1 {
		t.Fatalf("search for a node: %d nodes were sent the request, expected the node of the routing table only", len(requests))
	}

	search, err := dht.FindBlockchain(key)
	if err != nil {
		t.Fatal(err)
	}
	testCollectStoring(search)

	if len(requests) != 2 || requests[string(nodeA.ID)] != 2 || requests[string(nodeT.ID)] != 1 {
		t.Fatalf("search for a blockchain: node A was sent %d requests and node T %d, expected 2 and 1", requests[string(nodeA.ID)], requests[string(nodeT.ID)])
	}

	if search, err = dht.FindKeyword(key, 5); err != nil {
		t.Fatal(err)
	}
	testCollectAnnouncing(search)

	if len(requests) != 2 || requests[string(nodeA.ID)] != 3 || requests[string(nodeT.ID)] != 2 {
		t.Fatalf("search for a keyword: node A was sent %d requests and node T %d, expected 3 and 2", requests[string(nodeA.ID)], requests[string(nodeT.ID)])
	}
}

// TestLookupAnswered checks whether a node answered a search: a node of the routing table, or the node of the trust list, which is on no path of the search unless a node reports it.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble.
func TestLookupAnswered(t *testing.T) {
	synctest.Test(t, testLookupAnswered)
}

func testLookupAnswered(t *testing.T) {
	key := testID(t)
	nodeA, nodeB, nodeT := &Node{ID: testIDDistance(key, 8)}, &Node{ID: testIDDistance(key, 9)}, &Node{ID: testIDDistance(key, 1<<28)}

	for _, test := range []struct {
		name     string
		table    []*Node // Nodes of the routing table
		trust    *Node   // Node of the trust list
		answers  []*Node // Nodes that answer the request
		answered bool
		paths    int // Count of nodes that answered on the two paths
	}{
		{"no node to ask", nil, nil, nil, false, 0},
		{"no node answers", []*Node{nodeA, nodeB}, nil, nil, false, 0},
		{"no node answers, with a node of the trust list", []*Node{nodeA, nodeB}, nodeT, nil, false, 0},
		{"a node of the routing table answers", []*Node{nodeA, nodeB}, nil, []*Node{nodeB}, true, 1},
		{"each node answers", []*Node{nodeA, nodeB}, nodeT, []*Node{nodeA, nodeB, nodeT}, true, 2},
		{"the node of the trust list answers", []*Node{nodeA, nodeB}, nodeT, []*Node{nodeT}, true, 0},
		{"the node of the trust list answers, without a node in the routing table", nil, nodeT, []*Node{nodeT}, true, 0},
	} {
		search, _, _, _ := testLookupSecond(t, key, test.table, test.trust, 100*time.Millisecond, func(node *Node) []testReply {
			for _, answering := range test.answers {
				if bytes.Equal(answering.ID, node.ID) {
					return []testReply{{}}
				}
			}
			return nil
		})

		if answered := search.Answered(); answered != test.answered {
			t.Errorf("%s: a node answered %t, expected %t", test.name, answered, test.answered)
		}
		if paths := len(search.ClosestAnswered(20)) + len(search.ClosestAnsweredSecond(20)); paths != test.paths {
			t.Errorf("%s: %d nodes answered on the paths, expected %d", test.name, paths, test.paths)
		}
	}
}
