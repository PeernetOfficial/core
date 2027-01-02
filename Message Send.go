/*
File Name:  Message Send.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// pingConnection sends a ping to the target peer via the specified connection
func (peer *PeerInfo) pingConnection(connection *Connection) {
	raw := &protocol.PacketRaw{Command: protocol.CommandPing, Sequence: peer.Backend.networks.Sequences.NewSequence(peer.PublicKey, &peer.messageSequence, nil).SequenceNumber}
	peer.Backend.Filters.MessageOutPing(peer, raw, connection)

	err := peer.sendConnection(raw, connection)
	connection.LastPingOut = time.Now()

	if connection.Status == ConnectionActive && IsNetworkErrorFatal(err) {
		peer.invalidateActiveConnection(connection)
	}
}

// pingConnectionAnnouncement sends an empty announcement via a particular connection.
// It has the same effect as ping, but returns the blockchain version and height of the other peer in the Response message, which may be useful for keeping the global blockchain cache up to date.
// It carries the User Agent if the one of the peer is unknown, see sendAnnouncement.
func (peer *PeerInfo) pingConnectionAnnouncement(connection *Connection) {
	_, blockchainHeight, blockchainVersion := peer.Backend.UserBlockchain.Header()
	packets := protocol.EncodeAnnouncement(peer.UserAgent == "", nil, peer.Backend.FeatureSupport(), blockchainHeight, blockchainVersion, peer.Backend.userAgent)
	if len(packets) != 1 {
		return
	}

	raw := &protocol.PacketRaw{Command: protocol.CommandAnnouncement, Payload: packets[0], Sequence: peer.Backend.networks.Sequences.NewSequence(peer.PublicKey, &peer.messageSequence, nil).SequenceNumber}
	peer.Backend.Filters.MessageOutAnnouncement(peer.PublicKey, peer, raw, nil)

	err := peer.sendConnection(raw, connection)
	connection.LastPingOut = time.Now()

	if connection.Status == ConnectionActive && IsNetworkErrorFatal(err) {
		peer.invalidateActiveConnection(connection)
	}
}

// Ping sends a ping. This function exists only for debugging purposes, it should not be used normally.
// This ping is not used for uptime detection and the LastPingOut time in connections is not set.
func (peer *PeerInfo) Ping() {
	peer.send(&protocol.PacketRaw{Command: protocol.CommandPing, Sequence: peer.Backend.networks.Sequences.NewSequence(peer.PublicKey, &peer.messageSequence, nil).SequenceNumber})
}

// Chat sends a text message. The error is set if the peer has no active connection or is reached via a relay: the message is then not sent.
func (peer *PeerInfo) Chat(text string) (err error) {
	return peer.send(&protocol.PacketRaw{Command: protocol.CommandChat, Payload: []byte(text)})
}

// sendAnnouncement sends the announcement message with the requests (may be nil). It acquires a new sequence for each message.
// The announcement carries the User Agent if sendUA is set or if the User Agent of the peer is unknown: the peer answers an announcement that carries the User Agent with a response that carries its own.
func (peer *PeerInfo) sendAnnouncement(sendUA bool, requests *protocol.Requests, sequenceData interface{}) {
	_, blockchainHeight, blockchainVersion := peer.Backend.UserBlockchain.Header()
	packets := protocol.EncodeAnnouncement(sendUA || peer.UserAgent == "", requests, peer.Backend.FeatureSupport(), blockchainHeight, blockchainVersion, peer.Backend.userAgent)

	for _, packet := range packets {
		raw := &protocol.PacketRaw{Command: protocol.CommandAnnouncement, Payload: packet, Sequence: peer.Backend.networks.Sequences.NewSequence(peer.PublicKey, &peer.messageSequence, sequenceData).SequenceNumber}
		peer.Backend.Filters.MessageOutAnnouncement(peer.PublicKey, peer, raw, requests)
		peer.send(raw)
	}
}

// sendResponse sends the response message with the response records.
// connection is the one the announcement was received on. If it is a local connection, the response is sent via it, see sendConnectionLocal.
func (peer *PeerInfo) sendResponse(sequence uint32, sendUA bool, records []protocol.ResponseRecord, connection *Connection) (err error) {
	_, blockchainHeight, blockchainVersion := peer.Backend.UserBlockchain.Header()
	packets, err := protocol.EncodeResponse(sendUA, records, peer.Backend.FeatureSupport(), blockchainHeight, blockchainVersion, peer.Backend.userAgent)
	if err != nil {
		peer.Backend.LogError("sendResponse", "encoding response to %s: %s\n", hex.EncodeToString(peer.PublicKey), err.Error())
		return err
	}

	for _, packet := range packets {
		raw := &protocol.PacketRaw{Command: protocol.CommandResponse, Payload: packet, Sequence: sequence}
		peer.Backend.Filters.MessageOutResponse(peer, raw, records)

		if connection.IsLocal() {
			peer.sendConnectionLocal(raw, connection)
		} else {
			peer.send(raw)
		}
	}

	return nil
}

// sendTraverse sends a traverse message to the peer, which relays the embedded packet to the end receiver.
func (peer *PeerInfo) sendTraverse(packet *protocol.PacketRaw, receiverEnd ed25519.PublicKey) (err error) {
	packet.Protocol = protocol.ProtocolVersion

	embeddedPacketRaw, err := protocol.PacketEncryptEmbedded(peer.Backend.peerKeyPair, receiverEnd, peer.PublicKey, packet)
	if err != nil {
		return err
	}

	packetRaw, err := protocol.EncodeTraverse(embeddedPacketRaw, receiverEnd)
	if err != nil {
		return err
	}

	raw := &protocol.PacketRaw{Command: protocol.CommandTraverse, Payload: packetRaw}

	peer.Backend.Filters.MessageOutTraverse(peer, raw, packet, receiverEnd)

	return peer.send(raw)
}

// sendRelay sends a packet to the end receiver in a relay message via the peer, which is the relay. The packet must be an Announcement, a Response, a Get Block, a Transfer or a Swarm message.
// The embedded packet is encrypted for the end receiver, with the Peer ID of the relay followed by the command number of the Relay message as additional authenticated data.
// The relay message has the FILE flag if the packet is a Transfer message.
// If the end receiver is in the relayed peer list via the relay, the packet counts as sent to it and is encrypted with its cached packet keys.
func (peer *PeerInfo) sendRelay(packet *protocol.PacketRaw, receiverEnd ed25519.PublicKey) (err error) {
	var flags uint8

	switch packet.Command {
	case protocol.CommandAnnouncement, protocol.CommandResponse, protocol.CommandGetBlock, protocol.CommandSwarm:
	case protocol.CommandTransfer:
		flags = protocol.RelayFlagFile
	default:
		return errors.New("relay: packet is not an Announcement, a Response, a Get Block, a Transfer or a Swarm message")
	}

	packet.Protocol = protocol.ProtocolVersion

	var keys *protocol.PacketKeys
	if receiver := peer.Backend.peerlistRelayedVia(receiverEnd, peer); receiver != nil {
		atomic.AddUint64(&receiver.StatsPacketSent, 1)
		keys = &receiver.packetKeys
	}

	embeddedPacketRaw, err := protocol.PacketEncryptRelay(peer.Backend.peerKeyPair, receiverEnd, peer.PublicKey, packet, keys)
	if err != nil {
		return err
	}

	packetRaw, err := protocol.EncodeRelay(embeddedPacketRaw, receiverEnd, flags)
	if err != nil {
		return err
	}

	return peer.send(&protocol.PacketRaw{Command: protocol.CommandRelay, Payload: packetRaw})
}

// relayTimeout is the time to wait for a Response to an Announcement that was sent directly and in a Traverse message, before it is sent in a Relay message.
const relayTimeout = 2 * time.Second

// sendRelayNoResponse sends the Announcement to the end receiver in a relay message via the peer, if the end receiver does not respond within relayTimeout.
// packet is the Announcement that was sent to the end receiver directly and in a Traverse message. The peer is the one that reported the end receiver.
// The end receiver responded if it is in the peer list, which the sender of every received packet is added to.
// The Announcement in the relay message has the same sequence: a Response that arrives directly and via the relay is processed once.
func (peer *PeerInfo) sendRelayNoResponse(packet *protocol.PacketRaw, receiverEnd ed25519.PublicKey) {
	time.AfterFunc(relayTimeout, func() {
		if peer.Backend.PeerlistLookup(receiverEnd) == nil {
			peer.sendRelay(packet, receiverEnd)
		}
	})
}

// sendLiteData sends data of the transfer protocol in a lite packet of the transfer with the Lite ID. isFile is whether it is a file transfer.
// To a peer that is reached via a relay, the lite packet is sent in a relay message to the relay, with the LITE flag and for a file transfer the FILE flag.
// It is encrypted for the peer, with the Lite ID followed by the Peer ID of the relay and the command number of the Relay message as additional authenticated data.
func (peer *PeerInfo) sendLiteData(data []byte, liteID protocol.LiteID, isFile bool) (err error) {
	if peer.relayPeer != nil {
		embeddedPacketRaw, err := protocol.PacketLiteEncryptRelay(peer.Backend.peerKeyPair, peer.PublicKey, peer.relayPeer.PublicKey, liteID, data, &peer.packetKeys)
		if err != nil {
			return err
		}

		flags := uint8(protocol.RelayFlagLite)
		if isFile {
			flags |= protocol.RelayFlagFile
		}

		packetRaw, err := protocol.EncodeRelay(embeddedPacketRaw, peer.PublicKey, flags)
		if err != nil {
			return err
		}

		return peer.relayPeer.send(&protocol.PacketRaw{Command: protocol.CommandRelay, Payload: packetRaw})
	}

	raw, err := protocol.PacketLiteEncrypt(peer.Backend.peerKeyPair, peer.PublicKey, liteID, data, &peer.packetKeys)
	if err != nil {
		return err
	}

	return peer.sendLite(raw)
}

// sendSwarm sends a Swarm message with the encoded payload. The sequence number is the one of the request for a message that answers one.
func (peer *PeerInfo) sendSwarm(payload []byte, sequenceNumber uint32) (err error) {
	raw := &protocol.PacketRaw{Command: protocol.CommandSwarm, Payload: payload, Sequence: sequenceNumber}

	peer.Backend.Filters.MessageOutSwarm(peer, raw)

	return peer.send(raw)
}

// sendTransfer sends a transfer message
func (peer *PeerInfo) sendTransfer(control, transferProtocol uint8, hash []byte, liteID protocol.LiteID, offset, limit uint64, sequenceNumber uint32) (err error) {
	packetRaw, err := protocol.EncodeTransfer(control, transferProtocol, hash, liteID, offset, limit)
	if err != nil {
		return err
	}

	raw := &protocol.PacketRaw{Command: protocol.CommandTransfer, Payload: packetRaw, Sequence: sequenceNumber}

	//Filters.MessageOutTransfer(peer, raw, control, transferProtocol, hash, offset, limit)

	return peer.send(raw)
}

// sendGetBlock sends a get block message
func (peer *PeerInfo) sendGetBlock(control uint8, blockchainPublicKey ed25519.PublicKey, liteID protocol.LiteID, blockchainVersion uint64, targetBlocks []protocol.BlockRange, sequenceNumber uint32) (err error) {
	packetRaw, err := protocol.EncodeGetBlock(control, protocol.TransferProtocolPDT, blockchainPublicKey, liteID, blockchainVersion, targetBlocks)
	if err != nil {
		return err
	}

	raw := &protocol.PacketRaw{Command: protocol.CommandGetBlock, Payload: packetRaw, Sequence: sequenceNumber}

	//Filters.MessageOutGetBlock(peer, raw, control, )

	return peer.send(raw)
}
