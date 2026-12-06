/*
File Name:  Command Swarm.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The Swarm message (whitepaper § Swarm): a peer joins and leaves the swarm of a blockchain with it, and requests which blocks and files another peer stores.
*/

package core

import (
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// cmdSwarm handles an incoming Swarm message. A Join or a Leave that arrives in a Relay message is ignored: its sender is a virtual peer.
func (peer *PeerInfo) cmdSwarm(msg *protocol.MessageSwarm, connection *Connection) {
	if peer.isVirtual && (msg.Control == protocol.SwarmControlJoin || msg.Control == protocol.SwarmControlLeave) {
		return
	}

	switch msg.Control {
	case protocol.SwarmControlJoin:
		// The sender stores data of the blockchain: its blockchain record is kept as listing. A blockchain record that is not valid is ignored. A Join does not trigger a response.
		if protocol.BlockchainRecordValid(peer.PublicKey, &msg.Record, time.Now()) {
			peer.listingAdd(&msg.Record)
		}

	case protocol.SwarmControlLeave:
		// The sender no longer stores data of the blockchain: its listing is removed. A Leave does not trigger a response.
		peer.listingRemove(msg.BlockchainPublicKey, msg.LeaveTime)

	case protocol.SwarmControlRequestStored:
		peer.cmdSwarmRequestStored(msg)

	case protocol.SwarmControlStored, protocol.SwarmControlNotAvailable:
		peer.cmdSwarmAnswer(msg)
	}
}
