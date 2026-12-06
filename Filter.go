/*
File Name:  Filter.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Filters allow the caller to intercept events. The filter functions must not modify any data.
*/

package core

import (
	"crypto/ed25519"
	"io"
	"sync"
	"uuid"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// Filters contains all functions to install the hook. Use nil for unused.
// The functions are called sequentially and block execution; if the filter takes a long time it should start a Go routine.
type Filters struct {
	// NewPeer is called every time a new peer, that is one that is not currently in the peer list.
	// Note that peers might be removed from peer lists and reappear quickly, i.e. this function may be called multiple times for the same peers.
	// The filter must maintain its own map of unique peer IDs if actual uniqueness of new peers is desired.
	NewPeer func(peer *PeerInfo, connection *Connection)

	// NewPeerConnection is called for each new established connection to a peer. Note that connections might be dropped and reconnected at anytime.
	NewPeerConnection func(peer *PeerInfo, connection *Connection)

	// LogError is called for any error.
	LogError func(function, format string, v ...interface{})

	// DHTSearchStatus is called with updates of searches in the DHT. It allows to see the live progress of searches.
	DHTSearchStatus func(client *dht.SearchClient, function, format string, v ...interface{})

	// IncomingRequest receives all incoming request records of announcements. RequestType is the protocol.RequestX record type.
	// Info is *protocol.KeywordRecord for C_STORE_KEYWORD, nil otherwise.
	IncomingRequest func(peer *PeerInfo, RequestType int, Key []byte, Info interface{})

	// PacketIn is a low-level filter for incoming packets after they are decrypted.
	// Traverse messages are not covered.
	PacketIn func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection)

	// PacketOut is a low-level filter for outgoing packets before they are encrypted.
	// IPv4 broadcast, IPv6 multicast, and Traverse messages are not covered.
	PacketOut func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, connection *Connection)

	// MessageIn is a high-level filter for decoded incoming messages. message is of type nil, MessageAnnouncement, MessageResponse, MessageTraverse, MessageRelay, or MessageSwarm.
	// A Swarm message is passed before the blockchain record of a Join is verified.
	MessageIn func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{})

	// MessageOutAnnouncement is a high-level filter for outgoing announcements. Peer is nil on first contact.
	// Broadcast and Multicast messages are not covered.
	MessageOutAnnouncement func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests)

	// MessageOutResponse is a high-level filter for outgoing responses. The records are those of the whole response, which may span multiple packets.
	MessageOutResponse func(peer *PeerInfo, packet *protocol.PacketRaw, records []protocol.ResponseRecord)

	// MessageOutTraverse is a high-level filter for outgoing traverse messages.
	MessageOutTraverse func(peer *PeerInfo, packet *protocol.PacketRaw, embeddedPacket *protocol.PacketRaw, receiverEnd ed25519.PublicKey)

	// MessageOutSwarm is a high-level filter for outgoing Swarm messages. The payload of the packet is the encoded Swarm message.
	MessageOutSwarm func(peer *PeerInfo, packet *protocol.PacketRaw)

	// MessageOutPing is a high-level filter for outgoing pings.
	MessageOutPing func(peer *PeerInfo, packet *protocol.PacketRaw, connection *Connection)

	// MessageOutPong is a high-level filter for outgoing pongs.
	MessageOutPong func(peer *PeerInfo, packet *protocol.PacketRaw)

	// Called when the statistics change of a single blockchain in the cache. Must be set on init.
	GlobalBlockchainCacheStatistic func(multi *blockchain.MultiStore, header *blockchain.MultiBlockchainHeader, statsOld blockchain.BlockchainStats)

	// Called after a blockchain is deleted from the blockchain cache. The header reflects the status before deletion. Must be set on init.
	GlobalBlockchainCacheDelete func(multi *blockchain.MultiStore, header *blockchain.MultiBlockchainHeader)

	// BlockchainReported is called when a peer reports the version and height of its blockchain in an Announcement, Response or Local Discovery message:
	// at once when the version or height changed, otherwise when the last call for the peer was 10 minutes ago or longer.
	// The version and height are peer.BlockchainVersion and peer.BlockchainHeight. A blockchain is reported once its version or height is above 0.
	// The blockchain cache keeps a copy of the blockchain while a reason is set for it, see BlockchainCache.Keep. It is called if the blockchain cache is enabled.
	BlockchainReported func(peer *PeerInfo)
}

func (backend *Backend) initFilters() {
	// Set default filters to blank functions so they can be safely called without constant nil checks.
	// Only if not already set before init.

	if backend.Filters.NewPeer == nil {
		backend.Filters.NewPeer = func(peer *PeerInfo, connection *Connection) {}
	}
	if backend.Filters.NewPeerConnection == nil {
		backend.Filters.NewPeerConnection = func(peer *PeerInfo, connection *Connection) {}
	}
	if backend.Filters.DHTSearchStatus == nil {
		backend.Filters.DHTSearchStatus = func(client *dht.SearchClient, function, format string, v ...interface{}) {}
	}
	if backend.Filters.LogError == nil {
		backend.Filters.LogError = func(function, format string, v ...interface{}) {}
	}
	if backend.Filters.IncomingRequest == nil {
		backend.Filters.IncomingRequest = func(peer *PeerInfo, RequestType int, Key []byte, Info interface{}) {}
	}
	if backend.Filters.PacketIn == nil {
		backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, c *Connection) {}
	}
	if backend.Filters.PacketOut == nil {
		backend.Filters.PacketOut = func(packet *protocol.PacketRaw, receiverPublicKey ed25519.PublicKey, c *Connection) {}
	}
	if backend.Filters.MessageIn == nil {
		backend.Filters.MessageIn = func(peer *PeerInfo, raw *protocol.MessageRaw, message interface{}) {}
	}
	if backend.Filters.MessageOutAnnouncement == nil {
		backend.Filters.MessageOutAnnouncement = func(receiverPublicKey ed25519.PublicKey, peer *PeerInfo, packet *protocol.PacketRaw, requests *protocol.Requests) {
		}
	}
	if backend.Filters.MessageOutResponse == nil {
		backend.Filters.MessageOutResponse = func(peer *PeerInfo, packet *protocol.PacketRaw, records []protocol.ResponseRecord) {
		}
	}
	if backend.Filters.MessageOutTraverse == nil {
		backend.Filters.MessageOutTraverse = func(peer *PeerInfo, packet *protocol.PacketRaw, embeddedPacket *protocol.PacketRaw, receiverEnd ed25519.PublicKey) {
		}
	}
	if backend.Filters.MessageOutSwarm == nil {
		backend.Filters.MessageOutSwarm = func(peer *PeerInfo, packet *protocol.PacketRaw) {}
	}
	if backend.Filters.MessageOutPing == nil {
		backend.Filters.MessageOutPing = func(peer *PeerInfo, packet *protocol.PacketRaw, connection *Connection) {}
	}
	if backend.Filters.MessageOutPong == nil {
		backend.Filters.MessageOutPong = func(peer *PeerInfo, packet *protocol.PacketRaw) {}
	}
	if backend.Filters.BlockchainReported == nil {
		backend.Filters.BlockchainReported = func(peer *PeerInfo) {}
	}
}

// MultiWriter code that allows to subscribe/unsubscribe.
type multiWriter struct {
	writers map[uuid.UUID]io.Writer
	sync.Mutex
}

// Creates a new writer that duplicates its writes to all the subscribed writers.
// Each write is written to each subscribed writer, one at a time. If any writer returns an error, the entire write operation continues.
func newMultiWriter() *multiWriter {
	return &multiWriter{writers: make(map[uuid.UUID]io.Writer)}
}

// Subscribe a new writer to the list of writers
func (m *multiWriter) Subscribe(writer io.Writer) (id uuid.UUID) {
	m.Lock()
	defer m.Unlock()

	id = uuid.New()
	m.writers[id] = writer

	return id
}

// Unsubscribe a writer from the list of writers
func (m *multiWriter) Unsubscribe(id uuid.UUID) {
	m.Lock()
	defer m.Unlock()

	delete(m.writers, id)
}

// Write a slice of byte to each of the subscribed writers. It will not return any errors.
func (m *multiWriter) Write(p []byte) (n int, err error) {
	m.Lock()
	defer m.Unlock()

	for _, w := range m.writers {
		w.Write(p)
	}
	return len(p), nil
}
