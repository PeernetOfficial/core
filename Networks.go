/*
File Name:  Networks.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"hash/maphash"
	"net"
	"sync"

	"github.com/PeernetOfficial/core/protocol"
)

// Networks is the collection of all connected networks
type Networks struct {
	// networks is a list of all connected networks
	networks4, networks6 []*Network

	// Mutex for both network lists. Higher granularity currently not needed.
	sync.RWMutex

	// countListenX is the number of networks listened to, excluding link-local only listeners. This number might be different than len(networksN).
	// This is useful to determine if there are any IPv4 or IPv6 listeners for potential external connections. This can be used to determine IPv4_LISTEN and IPv6_LISTEN.
	countListen4, countListen6 int64

	// Incoming packets are processed by workers, across all networks. Each worker has its own queue, see workerQueue.
	rawPacketsIncoming  []chan networkWire
	litePacketsIncoming []chan networkWire
	workerSeed          maphash.Seed

	// Sequences keeps track of all message sequence number, regardless of the network connection.
	Sequences *protocol.SequenceManager

	// Keep track of valid IDs for lite packets.
	LiteRouter *protocol.LiteRouter

	// ipListen keeps a simple list of IPs listened to. This allows quickly identifying if an IP matches with a listened one.
	ipListen *ipList

	// UPnP data
	upnpListInterfaces map[string]struct{}
	upnpMutex          sync.RWMutex

	// backend
	backend *Backend
}

//  ReplyTimeout is the round-trip timeout for message sequences.
const ReplyTimeout = 20

func (backend *Backend) initMessageSequence() {
	backend.networks = &Networks{backend: backend}

	backend.networks.Sequences = protocol.NewSequenceManager(ReplyTimeout)
	backend.networks.LiteRouter = protocol.NewLiteRouter()

	backend.networks.ipListen = NewIPList()
}

// List of all lite sessions
func (backend *Backend) LiteSessions() (sessions []*protocol.LiteSession) {
	return backend.networks.LiteRouter.All()
}

// workerQueueSize is the count of packets that the queue of a worker holds before they get buffered by the OS network stack and eventually dropped.
const workerQueueSize = 1000

// startWorkers starts the workers that process the incoming packets: count for command packets and countLite for lite packets. Each count is 1 at least.
func (nets *Networks) startWorkers(count, countLite int) {
	nets.workerSeed = maphash.MakeSeed()

	for n := 0; n < count; n++ {
		queue := make(chan networkWire, workerQueueSize)
		nets.rawPacketsIncoming = append(nets.rawPacketsIncoming, queue)
		go nets.packetWorker(queue)
	}

	for n := 0; n < countLite; n++ {
		queue := make(chan networkWire, workerQueueSize)
		nets.litePacketsIncoming = append(nets.litePacketsIncoming, queue)
		go nets.packetWorkerLite(queue)
	}
}

// workerQueue returns the queue of the worker that processes the packets of the sender. All packets from one address go to the same worker, which processes them in the order they arrived.
// A peer that processed them in another order would change the order of the data packets of a transfer, and that of the lite packets it forwards as a relay.
// The worker follows from a hash of the IP address and the port. The seed of the hash is random per start, so a sender does not know which addresses share a worker.
func (nets *Networks) workerQueue(queues []chan networkWire, sender *net.UDPAddr) (queue chan networkWire) {
	var key [net.IPv6len + 2]byte

	// An IPv4 address is hashed in its 4 byte form.
	ip := sender.IP
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	copy(key[:net.IPv6len], ip)
	key[net.IPv6len], key[net.IPv6len+1] = byte(sender.Port>>8), byte(sender.Port)

	return queues[maphash.Bytes(nets.workerSeed, key[:])%uint64(len(queues))]
}
