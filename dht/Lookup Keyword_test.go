/*
File Name:  Lookup Keyword_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package dht

import (
	"bytes"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

// testCollectAnnouncing reads the announcing nodes that a search hands over until the search is terminated.
func testCollectAnnouncing(search *SearchClient) (announcing []*SearchResult) {
	for {
		select {
		case result := <-search.Announcing:
			announcing = append(announcing, result)
		case <-search.TerminateSignal:
			return announcing
		}
	}
}

// TestLookupKeyword searches for the nodes that announced a keyword in a simulated network of 2000 nodes, with nodes that answer at once and nodes that answer delayed, one at a time in random order.
// Two of the delta closest nodes to the key report announcing nodes: one of them two, the other one a third and one of the two again.
// The search must end when the delta closest nodes have all answered and hand over every announcing node, without waiting for a timeout: it runs in a synctest bubble and the clock of the bubble does not advance.
// The nodes that answered, the closest first, start with the delta closest nodes of the network.
// The searches are run with one path, and with a second path through a node of the trust list, which is a node of the network that reports the closest nodes of the whole network.
// The nodes of the second path that answered, the closest first, start with the beta closest nodes of the network.
func TestLookupKeyword(t *testing.T) {
	network := testNetwork2000(t)
	defer func() { network.announcing, network.limit, network.trust = nil, 0, nil }()
	network.limit = 5
	random := testRandom(3)

	for _, test := range []struct{ second, delayed bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		delayed, paths := test.delayed, "one path"
		network.trust = nil
		if test.second {
			network.trust, paths = network.ids[1000], "a second path"
		}

		lookups, requests := 200, 0
		newID := func() []byte { return testID(t) }
		if delayed {
			lookups = 80
			newID = func() []byte { return testIDRandom(random) }
		}

		run := func(t *testing.T) {
			for n := 0; n < lookups; n++ {
				self, key := network.ids[n], newID()

				// The delta closest nodes of the network to the key, the searching node left out.
				closest := testClosest(network.all, key, 20, func(node *Node) bool { return !bytes.Equal(node.ID, self) })

				keeper1, keeper2 := closest[[]int{5, 12, 19, 0}[n%4]], closest[[]int{1, 18, 7}[n%3]]
				announcingNodes := []*Node{{ID: newID()}, {ID: newID()}, {ID: newID()}}
				network.announcing = map[string][]*Node{string(keeper1.ID): announcingNodes[:2], string(keeper2.ID): announcingNodes[1:]}

				expected := map[string]int{string(announcingNodes[0].ID) + string(keeper1.ID): 1, string(announcingNodes[1].ID) + string(keeper1.ID): 1, string(announcingNodes[1].ID) + string(keeper2.ID): 1, string(announcingNodes[2].ID) + string(keeper2.ID): 1}

				timeStart := time.Now()
				lookup := network.start(self, ActionFindKeyword, key, 5, delayed)

				var announcing []*SearchResult
				if delayed {
					announcing = lookup.run(t, random)
				} else {
					announcing = testCollectAnnouncing(lookup.search)
				}

				if result, ok := <-lookup.search.Results; ok {
					t.Fatalf("lookup %d: unexpected result from %x", n, result.SenderID)
				}
				if elapsed := time.Since(timeStart); elapsed != 0 {
					t.Fatalf("lookup %d: search ended after %s", n, elapsed)
				}

				lookup.checkEnd(t, key)

				answered := lookup.search.ClosestAnswered(20)
				if len(answered) != 20 {
					t.Fatalf("lookup %d: %d nodes that answered, expected 20", n, len(answered))
				}
				for rank, node := range closest {
					if !lookup.search.answered[string(node.ID)] {
						t.Fatalf("lookup %d: search ended after %d requests while node %x, number %d of the closest nodes to the key, did not answer", n, lookup.requests, node.ID, rank+1)
					}
					if !bytes.Equal(answered[rank].ID, node.ID) {
						t.Fatalf("lookup %d: number %d of the nodes that answered is %x, expected %x", n, rank+1, answered[rank].ID, node.ID)
					}
				}

				if second := lookup.search.ClosestAnsweredSecond(20); test.second {
					testCompareNodes(t, fmt.Sprintf("lookup %d: second path", n), second[:min(5, len(second))], closest[:5])
				} else if len(second) != 0 {
					t.Fatalf("lookup %d: %d nodes answered on a second path, the search has one path", n, len(second))
				}

				if len(announcing) != len(expected) {
					t.Fatalf("lookup %d: %d announcing nodes handed over, expected %d", n, len(announcing), len(expected))
				}
				for _, result := range announcing {
					id := string(result.AnnouncingNode.ID) + string(result.SenderID)
					if expected[id] != 1 || !bytes.Equal(result.Key, key) || result.Action != ActionFindKeyword || result.StoringNode != nil || result.TargetNode != nil {
						t.Fatalf("lookup %d: unexpected announcing node %x reported by %x", n, result.AnnouncingNode.ID, result.SenderID)
					}
					expected[id]--
				}

				if max := len(lookup.search.paths) * MaxRequests; lookup.requests > max {
					t.Fatalf("lookup %d: %d requests sent, expected at most %d", n, lookup.requests, max)
				}

				requests += lookup.requests
			}
		}

		synctest.Test(t, run)

		if delayed {
			t.Logf("%s: %d lookups with delayed answers, %.1f requests per lookup", paths, lookups, float64(requests)/float64(lookups))
		} else {
			t.Logf("%s: %d lookups, %.1f requests per lookup", paths, lookups, float64(requests)/float64(lookups))
		}
	}
}

// testLookupKeywordNodes runs a search with the limit for the nodes that announced the keyword of key. The routing table of the searching node holds the nodes of table.
// A node that is sent the request answers with the messages that answer returns for it, or does not answer if there is none.
// It returns the search, the announcing nodes that were handed over and the limit of each request that was sent.
func testLookupKeywordNodes(t *testing.T, key []byte, limit uint8, table []*Node, answer func(node *Node) (messages []*NodeMessage)) (search *SearchClient, announcing []*SearchResult, limits []uint8) {
	dht := NewDHT(&Node{ID: testID(t)}, 256, 20, 5, 5, 20, 20)
	for _, node := range table {
		dht.AddNode(node)
	}

	dht.SendRequest = func(request *InformationRequest) {
		for _, node := range request.Nodes {
			limits = append(limits, request.Limit)

			messages := answer(node)
			for _, message := range messages {
				request.QueueResult(message)
			}
			if len(messages) > 0 {
				request.Done()
			}
		}
	}
	dht.TimeoutSearch, dht.TimeoutIR = 2*time.Second, 200*time.Millisecond

	search, err := dht.FindKeyword(key, limit)
	if err != nil {
		t.Fatal(err)
	}

	return search, testCollectAnnouncing(search), limits
}

// TestLookupKeywordLimit checks that a search for a keyword hands over at most as many announcing nodes of a node as its limit, over all messages of that node,
// and that each request carries the limit. With the limit 0 no announcing node is handed over.
func TestLookupKeywordLimit(t *testing.T) {
	key := testID(t)
	node1, node2 := &Node{ID: testIDDistance(key, 1)}, &Node{ID: testIDDistance(key, 2)}

	var reported []*Node
	for n := 0; n < 16; n++ {
		reported = append(reported, &Node{ID: testID(t)})
	}

	// Each of the two nodes reports 8 announcing nodes, 4 in each of two messages.
	answer := func(node *Node) (messages []*NodeMessage) {
		nodes := reported[:8]
		if bytes.Equal(node.ID, node2.ID) {
			nodes = reported[8:]
		}
		return []*NodeMessage{{SenderID: node.ID, Announcing: nodes[:4], More: true}, {SenderID: node.ID, Announcing: nodes[4:]}}
	}

	for _, test := range []struct {
		limit    uint8
		expected int // announcing nodes handed over per node
	}{{0, 0}, {1, 1}, {4, 4}, {5, 5}, {8, 8}, {9, 8}, {255, 8}} {
		search, announcing, limits := testLookupKeywordNodes(t, key, test.limit, []*Node{node1, node2}, answer)

		if len(limits) != 2 || limits[0] != test.limit || limits[1] != test.limit {
			t.Fatalf("limit %d: requests with the limits %v", test.limit, limits)
		}
		if len(announcing) != 2*test.expected {
			t.Fatalf("limit %d: %d announcing nodes handed over, expected %d", test.limit, len(announcing), 2*test.expected)
		}

		// The first ones that a node reports are handed over, in the order it reports them.
		count := map[string]int{}
		for _, result := range announcing {
			nodes := reported[:8]
			if bytes.Equal(result.SenderID, node2.ID) {
				nodes = reported[8:]
			}
			if !bytes.Equal(result.AnnouncingNode.ID, nodes[count[string(result.SenderID)]].ID) {
				t.Fatalf("limit %d: unexpected announcing node %x of %x", test.limit, result.AnnouncingNode.ID, result.SenderID)
			}
			count[string(result.SenderID)]++
		}

		if answered := search.ClosestAnswered(20); len(answered) != 2 || answered[0] != node1 || answered[1] != node2 {
			t.Fatalf("limit %d: %d nodes that answered, expected the 2 nodes", test.limit, len(answered))
		}
	}

	// a key of another size than the IDs
	dht := NewDHT(&Node{ID: testID(t)}, 256, 20, 5, 5, 20, 20)
	if _, err := dht.FindKeyword(key[:31], 5); err == nil {
		t.Fatal("search for a key of 31 bytes started")
	}
}

// TestLookupKeywordClosestAnswered checks the nodes that answered a search, the closest to the key first: a node that does not answer is left out.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble.
func TestLookupKeywordClosestAnswered(t *testing.T) {
	synctest.Test(t, testLookupKeywordClosestAnswered)
}

func testLookupKeywordClosestAnswered(t *testing.T) {
	key := testID(t)

	// Nodes 1 to 15 by their distance to the key, added to the routing table from the farthest one on. Nodes 3 and 7 do not answer.
	var nodes, table []*Node
	for distance := uint32(1); distance <= 15; distance++ {
		nodes = append(nodes, &Node{ID: testIDDistance(key, distance)})
		table = append([]*Node{nodes[distance-1]}, table...)
	}

	search, announcing, _ := testLookupKeywordNodes(t, key, 0, table, func(node *Node) (messages []*NodeMessage) {
		if bytes.Equal(node.ID, nodes[2].ID) || bytes.Equal(node.ID, nodes[6].ID) {
			return nil
		}
		return []*NodeMessage{{SenderID: node.ID}}
	})
	if len(announcing) != 0 {
		t.Fatalf("%d announcing nodes handed over", len(announcing))
	}

	expected := []int{1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15}

	for _, count := range []int{20, 13, 5, 1, 0} {
		answered := search.ClosestAnswered(count)
		if len(answered) != min(count, len(expected)) {
			t.Fatalf("%d nodes that answered for the count %d, expected %d", len(answered), count, min(count, len(expected)))
		}
		for n, node := range answered {
			if node != nodes[expected[n]-1] {
				t.Fatalf("count %d: number %d of the nodes that answered is not node %d", count, n+1, expected[n])
			}
		}
	}
}
