/*
File Name:  Lookup_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package dht

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// testSeed is the seed of the simulated network of 2000 nodes and of the searches with delayed answers: the IDs of the nodes, the keys searched for and the order of the answers.
// It is random in each run and logged by every test that uses the network. Set it here to repeat a run.
var testSeed = time.Now().UnixNano()

// testRandom returns the random generator of a test. Each test uses a stream of its own, the network uses stream 0.
func testRandom(stream int64) *rand.Rand {
	return rand.New(rand.NewSource(testSeed + stream))
}

// testIDRandom returns an ID from the random generator.
func testIDRandom(random *rand.Rand) []byte {
	id := make([]byte, 32)
	random.Read(id)
	return id
}

// testNetwork is a simulated network. Every node has its own routing table and answers a request with the closest nodes of that table.
type testNetwork struct {
	ids     [][]byte
	nodes   map[string]*DHT
	all     []*Node            // All nodes of the network.
	storing map[string][]*Node // Search for a blockchain: the storing nodes that a node reports, by the ID of the node that reports them.

	announcing map[string][]*Node // Search for a keyword: the announcing nodes that a node reports, by the ID of the node that reports them.
	limit      uint8              // Search for a keyword: the limit of the search.

	trust []byte // Search for a blockchain or a keyword: the ID of the node of the trust list. If it is set, the search has a second path. The node answers with the closest nodes of the whole network.
}

// newTestNetwork creates a network of count nodes with IDs from the random generator. Every node is added to the routing table of every other node.
func newTestNetwork(count int, random *rand.Rand) (network *testNetwork) {
	network = &testNetwork{nodes: make(map[string]*DHT)}

	for n := 0; n < count; n++ {
		id := testIDRandom(random)
		node := NewDHT(&Node{ID: id}, 256, 20, 5, 5, 20, 20)

		network.ids = append(network.ids, id)
		network.nodes[string(id)] = node
		network.all = append(network.all, &Node{ID: id})
	}

	for _, node := range network.nodes {
		for _, id := range network.ids {
			if !bytes.Equal(id, node.GetSelfID()) {
				node.AddNode(&Node{ID: id})
			}
		}
	}

	return network
}

var testNetworkLarge *testNetwork
var testNetworkLargeOnce sync.Once

// testNetwork2000 returns a network of 2000 nodes that is shared by the tests, and logs the seed.
func testNetwork2000(t *testing.T) *testNetwork {
	t.Logf("seed %d", testSeed)

	testNetworkLargeOnce.Do(func() {
		testNetworkLarge = newTestNetwork(2000, testRandom(0))
	})
	return testNetworkLarge
}

// testLookup is a single search started by one node of the simulated network.
type testLookup struct {
	search   *SearchClient
	dht      *DHT               // The searching node.
	requests int                // Count of nodes that were sent the request.
	sent     map[string]int     // Count of requests that each node was sent.
	answers  map[string][]*Node // The nodes that each node reported in the messages that were delivered.
	failed   string             // Set if a request was sent that checkRequest does not accept.

	fakeDistance uint32 // Distance to the key of the last fake node that a fake node reported.

	pending   []testAnswer // Delayed answers: the nodes that were sent the request and did not answer yet.
	activeMax int          // Delayed answers: highest count of such nodes during the search.
}

// testAnswer is the answer of one node to an information request.
type testAnswer struct {
	request  *InformationRequest
	messages []*NodeMessage
}

// start runs a search from the node with the given ID. Every node that is sent the request answers with the 5 closest nodes of its routing table, the requesting node excluded.
// In a search for a blockchain it answers with the 20 closest nodes in two messages of 10, and reports the storing nodes that network.storing holds for it in the last one.
// In a search for a keyword it answers the same way and reports the announcing nodes that network.announcing holds for it in the last one.
// It answers at once. If delayed is set, the answers are kept until run delivers them.
// If network.trust is set, a search for a blockchain and a search for a keyword have a second path that starts with the node of that ID.
// Each information request is checked, see checkRequest.
func (network *testNetwork) start(self []byte, action int, key []byte, alpha int, delayed bool) (lookup *testLookup) {
	return network.startFrom(network.nodes[string(self)], action, key, alpha, delayed)
}

// startFrom is start with the searching node given. Its routing table may hold nodes that are not nodes of the network: such a node is a fake node.
// A fake node answers with fake nodes that are closer to the key than every node of the network and every fake node before, as many as the search requests.
func (network *testNetwork) startFrom(dht *DHT, action int, key []byte, alpha int, delayed bool) (lookup *testLookup) {
	lookup = &testLookup{dht: dht, sent: make(map[string]int), answers: make(map[string][]*Node), fakeDistance: 1 << 30}
	self := dht.GetSelfID()

	dht.SendRequest = func(request *InformationRequest) {
		lookup.checkRequest(request, key, alpha)

		for _, node := range request.Nodes {
			lookup.requests++

			count := 5
			if action != ActionFindNode {
				count = 20
			}

			var closest []*Node
			switch {
			case network.nodes[string(node.ID)] == nil:
				for n := 0; n < count; n++ {
					lookup.fakeDistance--
					closest = append(closest, &Node{ID: testIDDistance(key, lookup.fakeDistance)})
				}

			case bytes.Equal(node.ID, network.trust):
				closest = testClosest(network.all, key, count, func(other *Node) bool { return !bytes.Equal(other.ID, self) && !bytes.Equal(other.ID, node.ID) })

			default:
				closest = network.nodes[string(node.ID)].GetClosestContacts(count, key, self)
			}

			messages := []*NodeMessage{{SenderID: node.ID, Closest: closest}}
			if action != ActionFindNode {
				first := len(closest)
				if first > 10 {
					first = 10
				}
				messages = []*NodeMessage{{SenderID: node.ID, Closest: closest[:first], More: true}, {SenderID: node.ID, Closest: closest[first:], Storing: network.storing[string(node.ID)], Announcing: network.announcing[string(node.ID)]}}
			}

			if delayed {
				lookup.pending = append(lookup.pending, testAnswer{request: request, messages: messages})
			} else {
				lookup.answers[string(node.ID)] = append(lookup.answers[string(node.ID)], closest...)
				for _, message := range messages {
					request.QueueResult(message)
				}
				request.Done()
			}
		}
	}

	lookup.search = dht.NewSearch(action, key, dht.TimeoutSearch, dht.TimeoutIR, alpha)
	lookup.search.limit = network.limit
	if network.trust != nil && action != ActionFindNode {
		lookup.search.second = &Node{ID: network.trust}
	}
	lookup.search.SearchAway()

	return lookup
}

// checkRequest checks an information request that the search sends. On one of the paths of the search its nodes are nodes of the path, they are closer to the key than every node of the path
// that is not yet contacted, and they are alpha nodes unless no node of the path is left to contact or the path reached MaxRequests.
// The node searched for is sent a request alone as soon as it is reported, and the node of the trust list is sent the request alone.
// No node is sent the request twice, the node searched for left out.
func (lookup *testLookup) checkRequest(request *InformationRequest, key []byte, alpha int) {
	search := lookup.search

	for _, node := range request.Nodes {
		if lookup.sent[string(node.ID)]++; lookup.sent[string(node.ID)] > 1 && !bytes.Equal(node.ID, key) && lookup.failed == "" {
			lookup.failed = "a node was sent the request twice"
		}
	}

	isTarget := len(request.Nodes) == 1 && bytes.Equal(request.Nodes[0].ID, key)
	if len(request.Nodes) == 1 && search.second != nil && bytes.Equal(request.Nodes[0].ID, search.second.ID) {
		return
	}

	for _, path := range search.paths {
		valid, uncontacted := true, 0

		for _, node := range request.Nodes {
			if !path.isMember[string(node.ID)] {
				valid = false
			}
		}

		for _, candidate := range path.list.Nodes {
			if path.list.Contacted[string(candidate.ID)] {
				continue
			}
			uncontacted++

			for _, node := range request.Nodes {
				if testXorCompare(node.ID, candidate.ID, key) > 0 {
					valid = false
				}
			}
		}

		if valid && (len(request.Nodes) == alpha || uncontacted == 0 || isTarget || path.requests+len(request.Nodes) == MaxRequests) {
			return
		}
	}

	if lookup.failed == "" {
		lookup.failed = "request sent to nodes that are not the alpha closest nodes of a path that are not yet contacted"
	}
}

// run delivers the delayed answers of a search until the search ended: one node at a time, picked by the random generator. It returns the storing nodes and the announcing nodes that the search handed over.
// It is called inside a synctest bubble. The search has handled each message of an answer before the next one is delivered, and has handled the results of a node before the node is done.
// The search must end while answers are under way or with the last one, without waiting for a timeout: the clock of the bubble does not advance.
func (lookup *testLookup) run(t *testing.T, random *rand.Rand) (storing []*SearchResult) {
	t.Helper()
	search := lookup.search
	timeStart := time.Now()

	// handled waits until the search has handled everything delivered and reads the storing nodes and the announcing nodes it hands over. It returns false if the search ended.
	handled := func() bool {
		for {
			synctest.Wait()

			select {
			case result := <-search.Storing:
				storing = append(storing, result)
				continue
			case result := <-search.Announcing:
				storing = append(storing, result)
				continue
			default:
			}

			select {
			case <-search.TerminateSignal:
				return false
			default:
				return true
			}
		}
	}

	for handled() {
		if len(lookup.pending) == 0 {
			search.Terminate()
			t.Fatalf("search did not end after all %d nodes that were sent the request answered", lookup.requests)
		}
		if len(lookup.pending) > lookup.activeMax {
			lookup.activeMax = len(lookup.pending)
		}

		number := random.Intn(len(lookup.pending))
		answer := lookup.pending[number]
		lookup.pending = append(lookup.pending[:number], lookup.pending[number+1:]...)

		ended := false
		for _, message := range answer.messages {
			lookup.answers[string(message.SenderID)] = append(lookup.answers[string(message.SenderID)], message.Closest...)
			answer.request.QueueResult(message)

			if ended = !handled(); ended {
				break
			}
		}
		if ended {
			break
		}

		answer.request.Done()
	}

	if elapsed := time.Since(timeStart); elapsed != 0 {
		t.Fatalf("search ended after %s on the clock of the bubble, expected no waiting", elapsed)
	}

	return storing
}

// checkEnd checks a search that ended without result: the nodes of each path, see checkPaths, and that each path has ended, see checkEndPath.
func (lookup *testLookup) checkEnd(t *testing.T, key []byte) {
	t.Helper()

	lookup.checkPaths(t, key)

	for number := range lookup.search.paths {
		lookup.checkEndPath(t, key, number)
	}
}

// checkPaths checks the requests and the nodes of each path of a search that ended without result. The nodes of the first path are the closest nodes of the routing table and the nodes that they report in turn,
// the nodes of the second path are the nodes that the node of the trust list reports and the nodes that they report in turn. The answer of a node counts on each path the node is on.
func (lookup *testLookup) checkPaths(t *testing.T, key []byte) {
	t.Helper()
	search := lookup.search

	if lookup.failed != "" {
		t.Fatal(lookup.failed)
	}

	for number, path := range search.paths {
		queue := lookup.dht.GetClosestContacts(20, key)
		if number == 1 {
			queue = append([]*Node{}, lookup.answers[string(search.second.ID)]...)
		}

		expected := make(map[string]bool)
		for len(queue) > 0 {
			node := queue[0]
			queue = queue[1:]

			if !expected[string(node.ID)] {
				expected[string(node.ID)] = true
				queue = append(queue, lookup.answers[string(node.ID)]...)
			}
		}

		if len(path.list.Nodes) != len(expected) {
			t.Fatalf("path %d holds %d nodes, expected %d", number+1, len(path.list.Nodes), len(expected))
		}
		for _, node := range path.list.Nodes {
			if !expected[string(node.ID)] {
				t.Fatalf("node %x is on path %d, no node of the path reported it", node.ID, number+1)
			}
		}
	}
}

// checkEndPath checks that the path with the number has ended: its closest nodes have all answered, the nodes that did not answer left out.
// They are the beta closest nodes of the first path (gamma in a search for a blockchain, delta in a search for a keyword) and the beta closest nodes of the second path.
func (lookup *testLookup) checkEndPath(t *testing.T, key []byte, number int) {
	t.Helper()
	search := lookup.search
	path := search.paths[number]

	if end := []int{search.closestEnd(), 5}[number]; path.end != end {
		t.Fatalf("path %d ends when its %d closest nodes have answered, expected %d", number+1, path.end, end)
	}

	closest := testClosest(path.list.Nodes, key, path.end, func(node *Node) bool { return !search.unanswered[string(node.ID)] })
	for _, node := range closest {
		if !search.answered[string(node.ID)] {
			t.Fatalf("search ended while node %x, one of the %d closest nodes of path %d, did not answer", node.ID, path.end, number+1)
		}
	}
}

// TestLookupFound searches for nodes that exist in a simulated network of 2000 nodes.
// Every request must go to the closest nodes not yet contacted, and the node must be found.
func TestLookupFound(t *testing.T) {
	network := testNetwork2000(t)
	requests := 0

	const lookups = 500

	for n := 0; n < lookups; n++ {
		self, key := network.ids[n], network.ids[len(network.ids)-1-n]

		lookup := network.start(self, ActionFindNode, key, 5, false)

		result, ok := <-lookup.search.Results
		if !ok {
			t.Fatalf("lookup %d: node %x not found after %d requests", n, key, lookup.requests)
		} else if !bytes.Equal(result.TargetNode.ID, key) {
			t.Fatalf("lookup %d: result is node %x, searched for %x", n, result.TargetNode.ID, key)
		}

		if lookup.failed != "" {
			t.Fatalf("lookup %d: %s", n, lookup.failed)
		}

		requests += lookup.requests
	}

	t.Logf("%d lookups for existing nodes, %.1f requests per lookup", lookups, float64(requests)/lookups)
}

// TestLookupNotFound searches for IDs that no node has in a simulated network of 2000 nodes, and for the own ID.
// The search must end when the beta closest nodes of the search list have all answered, without waiting for a timeout: it runs in a synctest bubble and the clock of the bubble does not advance.
func TestLookupNotFound(t *testing.T) {
	network := testNetwork2000(t)
	requests := 0

	const lookups = 500

	synctest.Test(t, func(t *testing.T) {
		for n := 0; n < lookups; n++ {
			self, key := network.ids[n], testID(t)
			if n%10 == 0 {
				key = self
			}

			timeStart := time.Now()
			lookup := network.start(self, ActionFindNode, key, 5, false)

			if result, ok := <-lookup.search.Results; ok {
				t.Fatalf("lookup %d: unexpected result from %x", n, result.SenderID)
			}

			if elapsed := time.Since(timeStart); elapsed != 0 {
				t.Fatalf("lookup %d: search ended after %s", n, elapsed)
			}

			lookup.checkEnd(t, key)

			if max := MaxRequests; lookup.requests > max {
				t.Fatalf("lookup %d: %d requests sent, expected at most %d", n, lookup.requests, max)
			}

			requests += lookup.requests
		}
	})

	t.Logf("%d lookups for IDs that no node has, %.1f requests per lookup", lookups, float64(requests)/lookups)
}

// TestLookupDelayed searches in a simulated network of 2000 nodes in which the nodes answer delayed, one at a time in random order: for nodes that exist, and for IDs that no node has.
func TestLookupDelayed(t *testing.T) {
	network := testNetwork2000(t)
	random := testRandom(1)
	requestsFound, requestsNotFound := 0, 0

	const lookups = 100

	synctest.Test(t, func(t *testing.T) {
		for n := 0; n < lookups; n++ {
			self, key := network.ids[n], network.ids[len(network.ids)-1-n]

			lookup := network.start(self, ActionFindNode, key, 5, true)
			lookup.run(t, random)

			result, ok := <-lookup.search.Results
			if !ok {
				t.Fatalf("lookup %d: node %x not found after %d requests", n, key, lookup.requests)
			} else if !bytes.Equal(result.TargetNode.ID, key) {
				t.Fatalf("lookup %d: result is node %x, searched for %x", n, result.TargetNode.ID, key)
			}

			if lookup.failed != "" {
				t.Fatalf("lookup %d: %s", n, lookup.failed)
			}

			requestsFound += lookup.requests
		}

		for n := 0; n < lookups; n++ {
			self, key := network.ids[n], testIDRandom(random)

			lookup := network.start(self, ActionFindNode, key, 5, true)
			lookup.run(t, random)

			if result, ok := <-lookup.search.Results; ok {
				t.Fatalf("lookup %d: unexpected result from %x", n, result.SenderID)
			}

			lookup.checkEnd(t, key)

			requestsNotFound += lookup.requests
		}
	})

	t.Logf("%d lookups each: %.1f requests per lookup for existing nodes, %.1f for IDs that no node has", lookups, float64(requestsFound)/lookups, float64(requestsNotFound)/lookups)
}

// testIDDistance returns the ID at the given XOR distance to the key.
func testIDDistance(key []byte, distance uint32) (id []byte) {
	id = append([]byte{}, key...)
	binary.BigEndian.PutUint32(id[len(id)-4:], binary.BigEndian.Uint32(id[len(id)-4:])^distance)
	return id
}

// testLookupNodes runs a search for the node with the ID key. The routing table of the searching node holds the nodes of table.
// A node that is sent the request answers at once with the nodes that answer returns for it, or does not answer if ok is false.
// It returns the node found, the count of requests each node was sent and the time the search took.
func testLookupNodes(t *testing.T, key []byte, table []*Node, timeoutIR time.Duration, answer func(node *Node) (closest []*Node, ok bool)) (search *SearchClient, found *Node, requests map[string]int, elapsed time.Duration) {
	return testLookupNodesDelay(t, key, table, timeoutIR, func(node *Node) (closest []*Node, ok bool, delay time.Duration) {
		closest, ok = answer(node)
		return closest, ok, 0
	})
}

// testNewNodeAddresses takes the Info of a node as its address: a reported node has a new address if no known node has the same Info.
func testNewNodeAddresses(known []*Node, reported *Node) (node *Node) {
	for _, knownNode := range known {
		if knownNode.Info == reported.Info {
			return nil
		}
	}
	return reported
}

// testLookupNodesDelay is testLookupNodes with nodes that answer after the delay that answer returns for them.
func testLookupNodesDelay(t *testing.T, key []byte, table []*Node, timeoutIR time.Duration, answer func(node *Node) (closest []*Node, ok bool, delay time.Duration)) (search *SearchClient, found *Node, requests map[string]int, elapsed time.Duration) {
	dht := NewDHT(&Node{ID: testID(t)}, 256, 20, 5, 5, 20, 20)
	dht.NewNodeAddresses = testNewNodeAddresses
	for _, node := range table {
		dht.AddNode(node)
	}

	requests = make(map[string]int)

	var answers sync.WaitGroup

	dht.SendRequest = func(request *InformationRequest) {
		for _, node := range request.Nodes {
			requests[string(node.ID)]++

			closest, ok, delay := answer(node)
			if !ok {
				continue
			}

			message := &NodeMessage{SenderID: node.ID, Closest: closest}

			if delay > 0 {
				answers.Go(func() {
					time.Sleep(delay)
					request.QueueResult(message)
					request.Done()
				})
			} else {
				request.QueueResult(message)
				request.Done()
			}
		}
	}

	timeStart := time.Now()

	search = dht.NewSearch(ActionFindNode, key, 2*time.Second, timeoutIR, 5)
	search.SearchAway()

	if result, ok := <-search.Results; ok {
		found = result.TargetNode
	}
	<-search.TerminateSignal
	elapsed = time.Since(timeStart)

	// The answers that are under way when the search ends are waited for: a synctest bubble ends with a panic if a goroutine is left.
	answers.Wait()

	return search, found, requests, elapsed
}

// TestLookupClosestNode searches for a node that only node N knows. N is reported by node A and is not the closest node to the key:
// the closest node S does not answer, answers without any node, or answers with nodes it knows. The node must be found in each case.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupClosestNode(t *testing.T) {
	synctest.Test(t, testLookupClosestNode)
}

func testLookupClosestNode(t *testing.T) {
	for _, test := range []string{"does not answer", "answers without any node", "answers with nodes it knows"} {
		key := testID(t)
		target := &Node{ID: key}
		nodeS := &Node{ID: testIDDistance(key, 1)}
		nodeN := &Node{ID: testIDDistance(key, 2)}
		nodeA := &Node{ID: testIDDistance(key, 8)}
		nodeB := &Node{ID: testIDDistance(key, 9)}
		nodeC := &Node{ID: testIDDistance(key, 10)}
		nodeD := &Node{ID: testIDDistance(key, 11)}

		_, found, requests, _ := testLookupNodes(t, key, []*Node{nodeS, nodeA, nodeB, nodeC, nodeD}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
			switch string(node.ID) {
			case string(nodeS.ID):
				switch test {
				case "does not answer":
					return nil, false
				case "answers without any node":
					return nil, true
				}
				return []*Node{nodeA, nodeB}, true
			case string(nodeN.ID):
				return []*Node{target, nodeS}, true
			case string(nodeA.ID):
				return []*Node{nodeN, nodeB}, true
			}
			return []*Node{nodeA}, true
		})

		if found == nil {
			t.Errorf("closest node %s: node not found, node N was sent %d requests", test, requests[string(nodeN.ID)])
		} else if !bytes.Equal(found.ID, key) {
			t.Errorf("closest node %s: result is node %x, searched for %x", test, found.ID, key)
		}
	}
}

// TestLookupTargetAnswers checks that a node is found when it answers, and only then.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupTargetAnswers(t *testing.T) {
	synctest.Test(t, testLookupTargetAnswers)
}

func testLookupTargetAnswers(t *testing.T) {
	key := testID(t)
	target := &Node{ID: key}
	nodeA := &Node{ID: testIDDistance(key, 8)}
	nodeB := &Node{ID: testIDDistance(key, 9)}

	// A and B report the node, it does not answer: it is sent the request once and is not found.
	_, found, requests, elapsed := testLookupNodes(t, key, []*Node{nodeA, nodeB}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return []*Node{target, nodeA, nodeB}, !bytes.Equal(node.ID, key)
	})

	if found != nil {
		t.Errorf("node is reported and does not answer: node found")
	}
	if count := requests[string(key)]; count != 1 {
		t.Errorf("node is reported and does not answer: it was sent %d requests, expected 1", count)
	}
	// The search waits for the node until the request to it times out.
	if expected := 100 * time.Millisecond; elapsed != expected {
		t.Errorf("node is reported and does not answer: search ended after %s, expected %s", elapsed, expected)
	}

	// A and B report the node, it answers.
	_, found, requests, _ = testLookupNodes(t, key, []*Node{nodeA, nodeB}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return []*Node{target, nodeA, nodeB}, true
	})

	if found != target {
		t.Errorf("node is reported and answers: node not found")
	}
	if count := requests[string(key)]; count != 1 {
		t.Errorf("node is reported and answers: it was sent %d requests, expected 1", count)
	}

	// The node is in the routing table and answers. No node reports it.
	_, found, _, _ = testLookupNodes(t, key, []*Node{nodeA, nodeB, target}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return []*Node{nodeA, nodeB}, true
	})

	if found != target {
		t.Errorf("node is in the routing table and answers: node not found")
	}
}

// TestLookupTargetAddresses checks a search for a node that is reported with different addresses. The Info of a node stands for its address.
// It runs in a synctest bubble: the delays of the answers and the timeouts pass on the clock of the bubble.
func TestLookupTargetAddresses(t *testing.T) {
	synctest.Test(t, testLookupTargetAddresses)
}

func testLookupTargetAddresses(t *testing.T) {
	key := testID(t)
	targetWrong := &Node{ID: key, Info: "X:1234"}
	targetWrong2 := &Node{ID: key, Info: "X:1234"}
	targetRight := &Node{ID: key, Info: "Y:5455"}
	nodeA := &Node{ID: testIDDistance(key, 8)}
	nodeB := &Node{ID: testIDDistance(key, 9)}
	nodeN := &Node{ID: testIDDistance(key, 4)}
	nodeM := &Node{ID: testIDDistance(key, 2)}

	// A reports the node at an address where it does not answer, B at an address where it answers. Both addresses are sent the request once and the node is found at the second.
	sent := make(map[*Node]int)
	_, found, _, _ := testLookupNodes(t, key, []*Node{nodeA, nodeB}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		sent[node]++
		switch node {
		case nodeA:
			return []*Node{targetWrong, nodeB}, true
		case nodeB:
			return []*Node{targetRight, nodeA}, true
		}
		return nil, node == targetRight
	})

	if found != targetRight {
		t.Errorf("different addresses: the node that answered is not the result")
	}
	if sent[targetWrong] != 1 || sent[targetRight] != 1 {
		t.Errorf("different addresses: %d requests sent to the first address and %d to the second, expected 1 each", sent[targetWrong], sent[targetRight])
	}

	// A and B report the node at the same address, it does not answer. The address is sent the request once.
	_, found, requests, _ := testLookupNodes(t, key, []*Node{nodeA, nodeB}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		switch node {
		case nodeA:
			return []*Node{targetWrong, nodeB}, true
		case nodeB:
			return []*Node{targetWrong2, nodeA}, true
		}
		return nil, false
	})

	if found != nil {
		t.Errorf("same address: node found")
	}
	if count := requests[string(key)]; count != 1 {
		t.Errorf("same address: the node was sent %d requests, expected 1", count)
	}

	// A reports the node at an address where it does not answer, and node N. N reports the second address after 200 ms, while the request to the first address is under way.
	// The node answers at the second address after the request to the first address ended.
	_, found, _, _ = testLookupNodesDelay(t, key, []*Node{nodeA, nodeB}, 300*time.Millisecond, func(node *Node) (closest []*Node, ok bool, delay time.Duration) {
		switch node {
		case nodeA:
			return []*Node{targetWrong, nodeN}, true, 0
		case nodeB:
			return []*Node{nodeA}, true, 0
		case nodeN:
			return []*Node{targetRight}, true, 200 * time.Millisecond
		case targetRight:
			return nil, true, 200 * time.Millisecond
		}
		return nil, false, 0
	})

	if found != targetRight {
		t.Errorf("second address reported while the first request is under way: node not found")
	}

	// As before, but the second address is reported by node M after the request to the first address ended.
	_, found, _, _ = testLookupNodesDelay(t, key, []*Node{nodeA, nodeB}, 300*time.Millisecond, func(node *Node) (closest []*Node, ok bool, delay time.Duration) {
		switch node {
		case nodeA:
			return []*Node{targetWrong, nodeN}, true, 0
		case nodeB:
			return []*Node{nodeA}, true, 0
		case nodeN:
			return []*Node{nodeM}, true, 200 * time.Millisecond
		case nodeM:
			return []*Node{targetRight}, true, 200 * time.Millisecond
		case targetRight:
			return nil, true, 50 * time.Millisecond
		}
		return nil, false, 0
	})

	if found != targetRight {
		t.Errorf("second address reported after the first request ended: node not found")
	}
}

// TestLookupNotAnswered searches for an ID that no node has, with nodes that do not answer.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupNotAnswered(t *testing.T) {
	synctest.Test(t, testLookupNotAnswered)
}

func testLookupNotAnswered(t *testing.T) {
	key := testID(t)
	nodeS := &Node{ID: testIDDistance(key, 1)}
	nodeA := &Node{ID: testIDDistance(key, 8)}
	nodeB := &Node{ID: testIDDistance(key, 9)}
	nodeC := &Node{ID: testIDDistance(key, 10)}
	nodeD := &Node{ID: testIDDistance(key, 11)}
	nodeF := &Node{ID: testIDDistance(key, 16)}
	nodeG := &Node{ID: testIDDistance(key, 17)}

	// The closest node S does not answer. The next closest node of the routing table, F, takes its place among the beta closest nodes and is sent the request.
	search, found, requests, elapsed := testLookupNodes(t, key, []*Node{nodeS, nodeA, nodeB, nodeC, nodeD, nodeF, nodeG}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return []*Node{nodeA, nodeB}, !bytes.Equal(node.ID, nodeS.ID)
	})

	if found != nil {
		t.Fatalf("closest node does not answer: unexpected result %x", found.ID)
	}
	for name, node := range map[string]*Node{"S": nodeS, "A": nodeA, "B": nodeB, "C": nodeC, "D": nodeD, "F": nodeF} {
		if count := requests[string(node.ID)]; count != 1 {
			t.Errorf("closest node does not answer: node %s was sent %d requests, expected 1", name, count)
		}
	}
	if !search.unanswered[string(nodeS.ID)] || len(search.unanswered) != 1 {
		t.Errorf("closest node does not answer: %d nodes are recorded as not answering, expected node S only", len(search.unanswered))
	}
	for name, node := range map[string]*Node{"A": nodeA, "B": nodeB, "C": nodeC, "D": nodeD, "F": nodeF} {
		if !search.answered[string(node.ID)] {
			t.Errorf("closest node does not answer: node %s is not recorded as answered", name)
		}
	}
	// The search waits for S until the first information request times out. F answers at once.
	if expected := 100 * time.Millisecond; elapsed != expected {
		t.Errorf("closest node does not answer: search ended after %s, expected %s", elapsed, expected)
	}

	// No node answers. Every node of the routing table is sent the request, then no node is left to ask.
	_, found, requests, elapsed = testLookupNodes(t, key, []*Node{nodeS, nodeA, nodeB, nodeC, nodeD, nodeF, nodeG}, 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return nil, false
	})

	if found != nil {
		t.Fatalf("no node answers: unexpected result %x", found.ID)
	}
	if len(requests) != 7 {
		t.Errorf("no node answers: %d nodes were sent the request, expected 7", len(requests))
	}
	// Two information requests, to 5 and to 2 nodes: the second one starts when the first one times out.
	if expected := 200 * time.Millisecond; elapsed != expected {
		t.Errorf("no node answers: search ended after %s, expected %s", elapsed, expected)
	}

	// Node G does not answer and is not one of the beta closest nodes once A reports S and F. The search ends while the request to G is under way.
	_, found, requests, elapsed = testLookupNodes(t, key, []*Node{nodeA, nodeB, nodeC, nodeD, nodeG}, time.Second, func(node *Node) (closest []*Node, ok bool) {
		return []*Node{nodeS, nodeF}, !bytes.Equal(node.ID, nodeG.ID)
	})

	if found != nil {
		t.Fatalf("far node does not answer: unexpected result %x", found.ID)
	}
	if len(requests) != 7 {
		t.Errorf("far node does not answer: %d nodes were sent the request, expected 7", len(requests))
	}
	if elapsed != 0 {
		t.Errorf("far node does not answer: search ended after %s", elapsed)
	}
}

// TestLookupMaxRequests searches for an ID that no node has, while every node answers with 5 nodes that are closer to the key than all nodes before.
// The search ends once 100 nodes were sent the request. The routing table holds 3 nodes: the last information request goes to the 2 nodes that are left to 100.
// It runs in a synctest bubble: the timeouts pass on the clock of the bubble, and the time a search takes is exact.
func TestLookupMaxRequests(t *testing.T) {
	synctest.Test(t, testLookupMaxRequests)
}

func testLookupMaxRequests(t *testing.T) {
	key := testID(t)
	distance := uint32(1 << 30)

	next := func() (nodes []*Node) {
		for n := 0; n < 5; n++ {
			distance--
			nodes = append(nodes, &Node{ID: testIDDistance(key, distance)})
		}
		return nodes
	}

	_, found, requests, elapsed := testLookupNodes(t, key, next()[:3], 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		return next(), true
	})

	if found != nil {
		t.Fatalf("unexpected result %x", found.ID)
	}
	if expected := 100; len(requests) != expected {
		t.Errorf("%d nodes were sent the request, expected %d", len(requests), expected)
	}
	if elapsed != 0 {
		t.Errorf("search ended after %s", elapsed)
	}

	// Every node also reports the node searched for at a new address, where it does not answer.
	target := 0

	_, found, requests, _ = testLookupNodes(t, key, next()[:3], 100*time.Millisecond, func(node *Node) (closest []*Node, ok bool) {
		if bytes.Equal(node.ID, key) {
			return nil, false
		}

		target++
		return append(next()[:4], &Node{ID: key, Info: target}), true
	})

	if found != nil {
		t.Fatalf("node reported at new addresses: unexpected result %x", found.ID)
	}
	// Each request to the node searched for counts like a request to another node.
	total := 0
	for _, count := range requests {
		total += count
	}
	if count := requests[string(key)]; count == 0 || total != 100 {
		t.Errorf("node reported at new addresses: it was sent %d requests of %d in total, expected 100 in total", count, total)
	}
}
