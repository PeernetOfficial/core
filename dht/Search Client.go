/*
File Name:  Search Client.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

A search client runs concurrent information requests for a single query. It solves the query efficiently by using levels.
Any result that is closer to the target gets pushed down into a new lower level, which contacts nodes closer to the result.
Level are running concurrently.

A search follows a path: the closest nodes of the routing table, and the nodes that they report in turn.
A search for the nodes that store a blockchain and a search for the nodes that announced a keyword also send the request to a node of the trust list, if the DHT provides one.
The nodes that it reports, and the nodes that they report in turn, are a second path.
*/

package dht

import (
	"bytes"
	"encoding/hex"
	"slices"
	"sort"
	"sync"
	"time"
)

// MaxClosest is maximum number of closest peers accepted from a node in a search for a node, in total over its messages. It is the limit to request from a node.
// In a search for the nodes that store a blockchain, gamma closest peers are requested and accepted from a node, in a search for the nodes that announced a keyword delta.
const MaxClosest = 5

// MaxRequests is the maximum count of nodes a search sends the request to on one path. It bounds a search in which nodes keep reporting closer nodes.
const MaxRequests = 100

// SearchClient defines a search in the distributed hash table involving multiple information requests.
type SearchClient struct {
	Action          int                                             // ActionX
	Key             []byte                                          // Key that is being queried
	IsTerminated    bool                                            // If true, it was signaled for termination
	TerminateSignal chan struct{}                                   // gets closed on termination signal, can be used in select via "case _ = <- TerminateSignal:"
	sync.Mutex                                                      // for sychronized closing
	timeStart       time.Time                                       // When the search started.
	timeEnd         time.Time                                       // When the search ended.
	dht             *DHT                                            // DHT used
	timeoutTotal    time.Duration                                   // Timeout after the entire search will be terminated client-side.
	timeoutIR       time.Duration                                   // Timeout for information requests (entire roundtrip).
	alpha           int                                             // Count of concurrent information requests per level.
	beta            int                                             // ActionFindNode: Count of closest nodes that must have answered for the search to end. Second path: Count of its closest nodes that must have answered for it to end.
	gamma           int                                             // ActionFindBlockchain: Count of closest nodes that must have answered for the search to end.
	delta           int                                             // ActionFindKeyword: Count of closest nodes that must have answered for the search to end.
	limit           uint8                                           // ActionFindKeyword: Count of announcing nodes requested from each node and accepted from it in total.
	second          *Node                                           // Node of the trust list that the second path starts with. Without it the search has one path.
	paths           []*searchPath                                   // Paths of the search. The first one starts with the closest nodes of the routing table.
	known           map[string]*Node                                // Nodes of the search by their ID. A node that is reported again is the node known.
	answered        map[string]bool                                 // Nodes that answered.
	answeredMutex   sync.Mutex                                      // Sync access to the nodes that answered, and to those of each path
	announcingCount map[string]int                                  // ActionFindKeyword: Count of announcing nodes accepted from each node.
	accepted        map[string][]*Node                              // Closest nodes accepted from each node.
	unanswered      map[string]bool                                 // Nodes that did not answer by the end of their information request.
	target          []*Node                                         // ActionFindNode: The node searched for, as known from the routing table or reported in a result. Each one after the first holds addresses the ones before do not.
	targetActive    int                                             // ActionFindNode: Count of information requests to the node searched for that are under way.
	Results         chan *SearchResult                              // Result channel. It is closed when the search is terminated.
	Storing         chan *SearchResult                              // ActionFindBlockchain: Each storing node that a node reports. The search waits until the caller has read it; after TerminateSignal no more follow.
	Announcing      chan *SearchResult                              // ActionFindKeyword: Each announcing node that a node reports. The search waits until the caller has read it; after TerminateSignal no more follow.
	LogStatus       func(function, format string, v ...interface{}) // Filter function for status output
}

// searchPath is a path of a search: the nodes it starts with, and the nodes that the nodes of the path report in turn.
// The nodes of a path that are not yet contacted are sent the request, the closest to the key first. A path has ended when its closest nodes have all answered, or when no node is left to ask on it.
// A node that does not answer is not counted among the closest nodes. A node on two paths is sent the request once, and its answer counts on both.
type searchPath struct {
	list     *shortList      // Nodes of the path, the closest to the key first. The lists of the paths share the nodes that are contacted.
	isMember map[string]bool // Nodes of the path by their ID.
	origin   *Node           // Second path: the node of the trust list. The path starts with the nodes that it reports. It is a node of the path only if a node of the path reports it.
	end      int             // Count of closest nodes of the path that must have answered for the path to end.
	requests int             // Count of nodes that were sent the request for the path.
	changed  bool            // Whether a node of the path sent a result, or a level with a node of the path ended, since the search was last continued.
	answered []*Node         // Nodes of the path that answered.
}

// SearchResult is a single result to the search. Depending on the search type and parameters, multiple results may be sent.
type SearchResult struct {
	Key      []byte // Original key that was searched for
	Action   int    // Original action
	SenderID []byte // Sender node ID of the result

	// data for ActionFindNode
	TargetNode *Node // The node that was requested. It answered the request.

	// data for ActionFindBlockchain
	StoringNode *Node // A node that stores the blockchain of the key, as reported by the sender.

	// data for ActionFindKeyword
	AnnouncingNode *Node // A node that announced the keyword of the key, as reported by the sender.
}

// NewSearch creates a new search client.
// Action indicates the action to take (from ActionX constants).
// Timeout is the total time the search may take, covering all information requests. TimeoutIR is the time an information request may take.
// Alpha is the number of concurrent requests that will be performed.
func (dht *DHT) NewSearch(Action int, Key []byte, Timeout, TimeoutIR time.Duration, Alpha int) (client *SearchClient) {
	client = &SearchClient{
		Action:          Action,
		Key:             Key,
		dht:             dht,
		timeoutTotal:    Timeout,
		timeoutIR:       TimeoutIR,
		alpha:           Alpha,
		beta:            dht.beta,
		gamma:           dht.gamma,
		delta:           dht.delta,
		known:           make(map[string]*Node),
		answered:        make(map[string]bool),
		announcingCount: make(map[string]int),
		accepted:        make(map[string][]*Node),
		unanswered:      make(map[string]bool),
		TerminateSignal: make(chan struct{}),
		Results:         make(chan *SearchResult, 1),
		Storing:         make(chan *SearchResult),
		Announcing:      make(chan *SearchResult),
		LogStatus:       func(function, format string, v ...interface{}) {},
	}

	return
}

// Terminate sends the termination signal to all workers. It is safe to call Terminate multiple times.
func (client *SearchClient) Terminate() {
	client.Lock()
	defer client.Unlock()

	client.terminate()
}

// terminate sends the termination signal to all workers. The caller holds the lock.
func (client *SearchClient) terminate() {
	if client.IsTerminated {
		return
	}

	// set the termination signal
	client.IsTerminated = true
	close(client.TerminateSignal) // safety guaranteed via lock

	client.timeEnd = time.Now()

	close(client.Results)
}

// sendResult queues the result and terminates the search. A search has one result: if the search is terminated already, the result is discarded.
func (client *SearchClient) sendResult(result *SearchResult) {
	client.Lock()
	defer client.Unlock()

	if client.IsTerminated {
		return
	}

	client.Results <- result
	client.terminate()
}

// sendStoring hands a storing node to the caller and waits until it is read or the search is terminated.
func (client *SearchClient) sendStoring(result *SearchResult) {
	select {
	case client.Storing <- result:
	case <-client.TerminateSignal:
	}
}

// sendAnnouncing hands an announcing node to the caller and waits until it is read or the search is terminated.
func (client *SearchClient) sendAnnouncing(result *SearchResult) {
	select {
	case client.Announcing <- result:
	case <-client.TerminateSignal:
	}
}

// ClosestAnswered returns the nodes of the first path that answered the search, the closest to the key first, at most count.
func (client *SearchClient) ClosestAnswered(count int) (nodes []*Node) {
	return client.closestAnswered(0, count)
}

// ClosestAnsweredSecond returns the nodes of the second path that answered the search, the closest to the key first, at most count. A search with one path has none.
func (client *SearchClient) ClosestAnsweredSecond(count int) (nodes []*Node) {
	return client.closestAnswered(1, count)
}

// Answered returns whether a node answered the search: a node of a path, or the node of the trust list, which is on no path unless a node reports it.
func (client *SearchClient) Answered() bool {
	client.answeredMutex.Lock()
	defer client.answeredMutex.Unlock()

	return len(client.answered) > 0
}

// closestAnswered returns the nodes of the path with the number that answered the search, the closest to the key first, at most count.
func (client *SearchClient) closestAnswered(number, count int) (nodes []*Node) {
	if number >= len(client.paths) {
		return nil
	}

	client.answeredMutex.Lock()
	list := &shortList{Nodes: append([]*Node{}, client.paths[number].answered...), Comparator: client.Key}
	client.answeredMutex.Unlock()

	sort.Sort(list)

	if len(list.Nodes) > count {
		list.Nodes = list.Nodes[:count]
	}

	return list.Nodes
}

// closestLimit returns the count of closest nodes that are requested from a node and accepted from it in total.
func (client *SearchClient) closestLimit() int {
	switch client.Action {
	case ActionFindBlockchain:
		return client.gamma
	case ActionFindKeyword:
		return client.delta
	}

	return MaxClosest
}

// closestEnd returns the count of closest nodes of the first path that must have answered for the path to end.
func (client *SearchClient) closestEnd() int {
	switch client.Action {
	case ActionFindBlockchain:
		return client.gamma
	case ActionFindKeyword:
		return client.delta
	}

	return client.beta
}

// knownNode returns the node of the search that has the ID of the node. A node whose ID is not yet known becomes it.
func (client *SearchClient) knownNode(node *Node) *Node {
	if known := client.known[string(node.ID)]; known != nil {
		return known
	}

	client.known[string(node.ID)] = node
	return node
}

// pathAdd adds the nodes to the path. The nodes that an added node reported are added in turn: the answer of a node counts on each path the node is on.
func (client *SearchClient) pathAdd(path *searchPath, nodes ...*Node) {
	queue := append([]*Node{}, nodes...)

	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]

		if path.isMember[string(node.ID)] {
			continue
		}

		path.isMember[string(node.ID)] = true

		// The list is ordered by distance to the key, closest first.
		distance := getDistance(node.ID, client.Key)
		index := sort.Search(len(path.list.Nodes), func(n int) bool { return getDistance(path.list.Nodes[n].ID, client.Key).Cmp(distance) > 0 })
		path.list.Nodes = slices.Insert(path.list.Nodes, index, node)

		if client.answered[string(node.ID)] {
			client.answeredMutex.Lock()
			path.answered = append(path.answered, node)
			client.answeredMutex.Unlock()
		}

		queue = append(queue, client.accepted[string(node.ID)]...)
	}
}

// SearchAway starts the search. Non-blocking!
func (client *SearchClient) SearchAway() {
	client.timeStart = time.Now()

	// The first path starts with a full bucket size of the closest nodes of the routing table:
	// a node that does not answer is replaced by the next closest one.
	first := &searchPath{list: client.dht.ht.getClosestContacts(client.dht.ht.bSize, client.Key), isMember: make(map[string]bool), end: client.closestEnd()}
	for _, node := range first.list.Nodes {
		client.known[string(node.ID)] = node
		first.isMember[string(node.ID)] = true
	}
	client.paths = []*searchPath{first}

	if len(first.list.Nodes) == 0 && client.second == nil {
		client.Terminate()
		return
	}

	if len(first.list.Nodes) > 0 && bytes.Equal(first.list.Nodes[0].ID, client.Key) {
		client.target = append(client.target, first.list.Nodes[0])
	}

	// The second path starts with the nodes that the node of the trust list reports. It ends when its beta closest nodes have all answered.
	if client.second != nil {
		list := &shortList{Comparator: client.Key, Contacted: first.list.Contacted}
		client.paths = append(client.paths, &searchPath{list: list, isMember: make(map[string]bool), origin: client.knownNode(client.second), end: client.beta})
	}

	// start the first information request
	go client.startSearch()

	// start an automated termination function for the timeout
	go func(client *SearchClient) {
		// sleep + watch for closing
		select {
		case <-client.TerminateSignal: // exit the function on other signal
			return
		case <-time.After(client.timeoutTotal):
			client.Terminate()
		}
	}(client)
}

// sendInfoRequest sends out a new info request to the nodes
func (client *SearchClient) sendInfoRequest(nodes []*Node, resultChan chan *NodeMessage) (info *InformationRequest) {
	if client.IsTerminated {
		return nil
	}

	for _, node := range nodes {
		client.LogStatus("search.sendInfoRequest", "contact node %s\n", hex.EncodeToString(node.ID))
	}

	info = client.dht.NewInformationRequest(client.Action, client.Key, nodes)
	info.Limit = client.limit
	info.ResultChanExt = resultChan

	client.dht.SendRequest(info)

	go func() {
		select {
		case <-client.TerminateSignal:
		case <-time.After(client.timeoutIR):
		}
		info.Terminate()
	}()

	return info
}

// startSearch runs the search. Each level sends an information request to the alpha closest nodes of a path that are not yet contacted.
// A search for a node starts the next level as soon as one of the beta closest nodes is not yet contacted, and ends when they have all answered.
// A node that does not answer is not counted among the beta. The node searched for is sent the request as soon as a result reports it, and is found when it answers.
// If a later result reports it with addresses that are not yet tried, it is sent the request at those.
// A search for the nodes that store a blockchain proceeds the same way with the gamma closest nodes. It hands over each storing node that a result reports and ends when the gamma closest nodes have all answered.
// A search for the nodes that announced a keyword proceeds the same way with the delta closest nodes. It hands over each announcing node that a result reports, of each node at most as many as the limit.
// A node has answered when its last message for the request arrived.
// A search with a second path sends the request to the node of the trust list with the first level. The second path proceeds the same way with its beta closest nodes, and the search ends when both paths have ended.
func (client *SearchClient) startSearch() {
	results := make(chan *NodeMessage, messageChannelSize)
	levelEnd := make(chan []*Node)
	level, activeLevels := 0, 0
	first := client.paths[0]

	// startRequest sends an information request to the nodes. It counts on the path.
	startRequest := func(path *searchPath, nodes []*Node) (started bool) {
		client.LogStatus("search.startSearch", "start search in level %d contacting %d nodes\n", level, len(nodes))

		info := client.sendInfoRequest(nodes, results)
		if info == nil {
			return false
		}

		activeLevels++
		path.requests += len(nodes)

		for _, node := range nodes {
			if bytes.Equal(node.ID, client.Key) {
				client.targetActive++
			}
		}

		go func() {
			<-info.TerminateSignal

			select {
			case levelEnd <- nodes:
			case <-client.TerminateSignal:
			}
		}()

		return true
	}

	// startLevel sends an information request to the closest nodes of the path that are not yet contacted, to at most alpha and to as many as MaxRequests leaves on the path.
	startLevel := func(path *searchPath) (started bool) {
		count := client.alpha
		if count > MaxRequests-path.requests {
			count = MaxRequests - path.requests
		}
		nodes := path.list.GetUncontacted(count, true)
		if len(nodes) == 0 {
			return false
		}

		return startRequest(path, nodes)
	}

	// handleResult handles the result of a node. It returns true if the search is terminated.
	handleResult := func(result *NodeMessage) (terminated bool) {
		sender := string(result.SenderID)

		// search for node and it answered?
		if client.Action == ActionFindNode && result.Node != nil && bytes.Equal(result.SenderID, client.Key) {
			client.LogStatus("search.startSearch", "result: sender %s: node found!\n", hex.EncodeToString(result.SenderID))

			// The node is returned as it answered, if the sender is provided with the message.
			target := result.Node
			if result.SenderInfo != nil {
				target = &Node{ID: result.Node.ID, LastSeen: result.Node.LastSeen, Info: result.SenderInfo}
			}

			client.sendResult(&SearchResult{Key: client.Key, Action: client.Action, SenderID: result.SenderID, TargetNode: target})
			return true
		}

		if !result.More && !client.answered[string(result.SenderID)] {
			client.answeredMutex.Lock()
			client.answered[string(result.SenderID)] = true

			if node := client.known[sender]; node != nil {
				for _, path := range client.paths {
					if path.isMember[sender] {
						path.answered = append(path.answered, node)
					}
				}
			}
			client.answeredMutex.Unlock()
		}

		// The storing nodes that are reported are handed over.
		if client.Action == ActionFindBlockchain {
			for _, storing := range result.Storing {
				client.LogStatus("search.startSearch", "result: sender %s: node %s stores the blockchain\n", hex.EncodeToString(result.SenderID), hex.EncodeToString(storing.ID))
				client.sendStoring(&SearchResult{Key: client.Key, Action: client.Action, SenderID: result.SenderID, StoringNode: storing})
			}
		}

		// The announcing nodes that are reported are handed over, of each node at most as many as the limit of the search.
		for _, announcing := range result.Announcing {
			if client.announcingCount[string(result.SenderID)] >= int(client.limit) {
				break
			}
			client.announcingCount[string(result.SenderID)]++

			client.LogStatus("search.startSearch", "result: sender %s: node %s announced the keyword\n", hex.EncodeToString(result.SenderID), hex.EncodeToString(announcing.ID))
			client.sendAnnouncing(&SearchResult{Key: client.Key, Action: client.Action, SenderID: result.SenderID, AnnouncingNode: announcing})
		}

		// The node searched for is reported: it is sent the request at once. If it is known already, it is sent the request at the addresses that are not yet tried.
		for _, closePeer := range result.Closest {
			if client.Action != ActionFindNode || !bytes.Equal(closePeer.ID, client.Key) || first.requests >= MaxRequests {
				continue
			}

			if len(client.target) == 0 {
				client.pathAdd(first, closePeer)
				first.list.Contacted[string(closePeer.ID)] = true
			} else if closePeer = client.dht.NewNodeAddresses(client.target, closePeer); closePeer == nil {
				continue
			}

			client.target = append(client.target, closePeer)
			delete(client.unanswered, string(client.Key))

			level++
			startRequest(first, []*Node{closePeer})
		}

		// A node reports at most as many closest nodes as the limit of the request, in one or more results: the first ones that it reports are accepted.
		var closest []*Node
		for _, node := range result.Closest {
			if len(client.accepted[sender]) >= client.closestLimit() {
				break
			}

			node = client.knownNode(node)
			client.accepted[sender] = append(client.accepted[sender], node)
			closest = append(closest, node)
		}

		client.LogStatus("search.startSearch", "find node: sender %s: %d nodes are close to value\n", hex.EncodeToString(result.SenderID), len(closest))

		// The nodes are added to each path the sender is on, and to the second path if the sender is the node of the trust list.
		for _, path := range client.paths {
			if path.isMember[sender] || path.origin != nil && bytes.Equal(path.origin.ID, result.SenderID) {
				client.pathAdd(path, closest...)
				path.changed = true
			}
		}

		return false
	}

	// findNodeNext continues the search after a result or the end of a level. It returns true if the search is terminated.
	findNodeNext := func() (terminated bool) {
		ended := true

		for _, path := range client.paths {
			// Check the closest nodes of the path, without the nodes that did not answer: the beta closest nodes (gamma in a search for the nodes that store a blockchain,
			// delta in a search for the nodes that announced a keyword), on the second path the beta closest nodes.
			count, allAnswered, allContacted := 0, true, true

			for _, node := range path.list.Nodes {
				if client.unanswered[string(node.ID)] {
					continue
				}

				if !client.answered[string(node.ID)] {
					allAnswered = false
				}
				if !path.list.Contacted[string(node.ID)] {
					allContacted = false
				}

				if count++; count == path.end {
					break
				}
			}

			// The second path has not ended while the answer of the node of the trust list is under way.
			if path.origin != nil && !client.answered[string(path.origin.ID)] && !client.unanswered[string(path.origin.ID)] {
				allAnswered = false
			}

			// The next level of a path starts after a result of one of its nodes, or after the end of a level with one of its nodes.
			changed := path.changed
			path.changed = false

			if allAnswered {
				continue
			}
			ended = false

			if !allContacted && changed {
				level++
				startLevel(path)
			}
		}

		if ended {
			client.LogStatus("search.startSearch", "the closest nodes have all answered, terminate search\n")
			client.Terminate()
			return true
		}

		if activeLevels == 0 {
			client.LogStatus("search.startSearch", "last active level ended, terminate search\n")
			client.Terminate()
			return true
		}

		return false
	}

	// The first level of the first path, and the request to the node of the trust list unless that level contacts it.
	started := startLevel(first)

	for _, path := range client.paths {
		if path.origin != nil && !path.list.Contacted[string(path.origin.ID)] {
			path.list.Contacted[string(path.origin.ID)] = true
			started = startRequest(path, []*Node{path.origin}) || started
		}
	}

	if !started {
		client.Terminate()
		return
	}

	for {
		select {
		case <-client.TerminateSignal:
			client.LogStatus("search.startSearch", "search aborted, search client termination signal\n")
			return

		case result := <-results:
			if handleResult(result) {
				return
			}

			// The search continues once the results that arrived are all handled.
			if len(results) == 0 && findNodeNext() {
				return
			}

		case nodes := <-levelEnd:
			activeLevels--

			// Results that were queued before the information request ended are handled first.
		resultsLoop:
			for {
				select {
				case result := <-results:
					if handleResult(result) {
						return
					}
				default:
					break resultsLoop
				}
			}

			// The nodes of the level that did not answer are not counted among the beta closest nodes.
			// The node searched for did not answer once no information request to it is under way.
			for _, node := range nodes {
				if bytes.Equal(node.ID, client.Key) {
					if client.targetActive--; client.targetActive > 0 {
						continue
					}
				}

				if !client.answered[string(node.ID)] {
					client.unanswered[string(node.ID)] = true
				}

				for _, path := range client.paths {
					if path.isMember[string(node.ID)] || path.origin != nil && bytes.Equal(path.origin.ID, node.ID) {
						path.changed = true
					}
				}
			}

			if findNodeNext() {
				return
			}
		}
	}
}
