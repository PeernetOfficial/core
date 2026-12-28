/*
File Name:  Command Relay.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

A Relay message carries an Announcement, a Response, a Get Block, a Transfer or a Swarm message, or a lite packet between 2 peers that cannot establish a direct connection.
The relay sets the FORWARDED flag in the message it forwards. A peer that receives a Relay message with the flag is the end receiver. Otherwise it is the relay.

A peer that is reached via a relay is not added to the peer list and the routing table, and it is not pinged. It is kept in the relayed peer list, see Peer List Relayed.go.
Every Announcement to a reported peer is first sent directly and in a Traverse message, and in a Relay message if no Response arrives, see sendRelayNoResponse.
*/

package core

import (
	"math/rand"
	"sync/atomic"

	"github.com/PeernetOfficial/core/protocol"
)

// cmdRelay handles an incoming relay message. peer is the sender of the message.
func (peer *PeerInfo) cmdRelay(msg *protocol.MessageRelay) {
	if msg.Peer.Equal(peer.Backend.peerPublicKey) || msg.Peer.Equal(peer.PublicKey) {
		return
	}

	// This peer is the end receiver if the FORWARDED flag is set. The sender of the message is then the relay.
	if msg.Forwarded {
		peer.cmdRelayReceive(msg)
		return
	}

	peer.cmdRelayForward(msg)
}

// cmdRelayForward forwards a relay message to the peer named in it, if that peer is in the peer list. peer is the original sender.
// A message with the FILE flag is forwarded only if file relay is enabled in the config, see RelayFile.
// The FORWARDED flag is set and the Peer ID in the message is replaced with the one of the original sender. The other flags and the embedded packet are forwarded unchanged; the relay (self) cannot read the embedded packet.
func (peer *PeerInfo) cmdRelayForward(msg *protocol.MessageRelay) {
	if msg.File && !peer.Backend.Config.RelayFile {
		return
	}

	peerTarget := peer.Backend.PeerlistLookup(msg.Peer)
	if peerTarget == nil {
		return
	}

	payload, err := protocol.EncodeRelay(msg.EmbeddedPacketRaw, peer.PublicKey, msg.Flags|protocol.RelayFlagForwarded)
	if err != nil {
		return
	}

	peerTarget.send(&protocol.PacketRaw{Command: protocol.CommandRelay, Payload: payload})
}

// cmdRelayReceive handles the packet embedded in a relay message for this peer. peer is the relay that sent the message, the peer named in the message the original sender.
// The embedded packet is encrypted for self, with the Peer ID of the relay followed by the command number of the Relay message as additional authenticated data.
// It must be an Announcement, a Response, a Get Block, a Transfer or a Swarm message. It is processed as if it were sent from the original sender directly;
// a Join or a Leave of a Swarm message is ignored.
// The FILE flag of the message is set for a Transfer message and not set for any other; the message is dropped otherwise.
// With the LITE flag the embedded packet is a lite packet, see cmdRelayReceiveLite.
// The original sender is a virtual peer that is reached via the relay: a message and the lite packets of a transfer are sent to it in relay messages to the relay, see sendRelay.
// It is the peer of the relayed peer list as it is reached via the relay, see peerlistRelayedPacket. An original sender that is in the peer list is a peer of this one message.
func (peer *PeerInfo) cmdRelayReceive(msg *protocol.MessageRelay) {
	if msg.Lite {
		peer.cmdRelayReceiveLite(msg)
		return
	}

	senderPublicKey := msg.Peer

	decoded, err := protocol.PacketDecryptRelay(msg.EmbeddedPacketRaw, peer.Backend.peerKeyPair, senderPublicKey, peer.PublicKey, peer.Backend.packetKeysRelayed(senderPublicKey, peer))
	if err != nil {
		return
	} else if decoded.Protocol != 0 {
		return
	} else if msg.File != (decoded.Command == protocol.CommandTransfer) {
		return
	}

	switch decoded.Command {
	case protocol.CommandAnnouncement, protocol.CommandResponse, protocol.CommandGetBlock, protocol.CommandTransfer, protocol.CommandSwarm:
	default:
		return
	}

	raw := &protocol.MessageRaw{SenderPublicKey: senderPublicKey, PacketRaw: *decoded}

	peerV := peer.Backend.peerlistRelayedPacket(senderPublicKey, peer)
	if peerV == nil {
		peerV = &PeerInfo{Backend: peer.Backend, PublicKey: senderPublicKey, messageSequence: rand.Uint32(), isVirtual: true, relayPeer: peer}
	}

	atomic.AddUint64(&peerV.StatsPacketReceived, 1)

	switch decoded.Command {
	case protocol.CommandAnnouncement:
		if announce, _ := protocol.DecodeAnnouncement(raw); announce != nil {
			if len(announce.UserAgent) > 0 {
				peerV.UserAgent = announce.UserAgent
			}
			peerV.Features = announce.Features
			peerV.BlockchainHeight = announce.BlockchainHeight
			peerV.BlockchainVersion = announce.BlockchainVersion

			peer.Backend.Filters.MessageIn(peerV, raw, announce)

			peerV.cmdAnouncement(announce, nil)
		}

	case protocol.CommandResponse:
		if response, _ := protocol.DecodeResponse(raw); response != nil {
			// Validate sequence number which prevents unsolicited responses.
			isLast := response.IsLast()
			sequenceInfo, valid, _ := peer.Backend.networks.Sequences.ValidateSequence(raw.SenderPublicKey, raw.Sequence, isLast, !isLast)
			if !valid {
				return
			}
			raw.SequenceInfo = sequenceInfo

			if len(response.UserAgent) > 0 {
				peerV.UserAgent = response.UserAgent
			}
			peerV.Features = response.Features
			peerV.BlockchainHeight = response.BlockchainHeight
			peerV.BlockchainVersion = response.BlockchainVersion

			peer.Backend.Filters.MessageIn(peerV, raw, response)

			peerV.cmdResponse(response, nil)
		}

	case protocol.CommandGetBlock:
		if getBlock, _ := protocol.DecodeGetBlock(raw); getBlock != nil {
			peerV.cmdGetBlock(getBlock, nil)
		}

	case protocol.CommandTransfer:
		if transfer, _ := protocol.DecodeTransfer(raw); transfer != nil {
			peerV.cmdTransfer(transfer, nil)
		}

	case protocol.CommandSwarm:
		if swarm, _ := protocol.DecodeSwarm(raw); swarm != nil {
			peer.Backend.Filters.MessageIn(peerV, raw, swarm)

			peerV.cmdSwarm(swarm, nil)
		}
	}
}

// cmdRelayReceiveLite handles the lite packet embedded in a relay message for this peer. peer is the relay that sent the message, the peer named in the message the original sender.
// The lite packet is decoded with the packet key of the original sender if its Lite ID is in use for a transfer with that peer.
// Its additional authenticated data is the Lite ID followed by the Peer ID of the relay and the command number of the Relay message.
// The FILE flag of the message is set for a file transfer and not set for a block transfer; the message is dropped otherwise.
// The lite packet is a packet from the original sender for the relayed peer list, see peerlistRelayedPacket.
func (peer *PeerInfo) cmdRelayReceiveLite(msg *protocol.MessageRelay) {
	packet, err := peer.Backend.networks.LiteRouter.PacketLiteDecodeRelay(msg.EmbeddedPacketRaw, peer.Backend.peerKeyPair, msg.Peer, peer.PublicKey)
	if err != nil {
		return
	}

	if v, ok := packet.Session.Data.(*VirtualPacketConn); ok && v.isFile == msg.File {
		peer.Backend.peerlistRelayedPacket(msg.Peer, peer)

		v.receiveData(packet.Payload)
	}
}
