/*
File Name:  Commands.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
)

// respondPeersMax is the maximum number of peer records to return per request or key: closest peers in DHT A, storing peers in B_RESPONSE_BLOCKCHAIN.
// A request with a lower limit is answered with at most as many as its limit.
const respondPeersMax = 20

// respondClosestRecord is the number of closest peers per response record. The closest peers that are returned per request or key are spread over response records.
// A peer record with one IPv4 and one IPv6 address takes 66 bytes, 10 of them 660 bytes.
const respondClosestRecord = 10

// respondStoringRecord is the number of storing peers per response record of B_RESPONSE_BLOCKCHAIN. The storing peers that are returned per request key are spread over response records.
// A storing peer record with one IPv4 and one IPv6 address takes 150 bytes, 7 of them 1050 bytes.
const respondStoringRecord = 7

// respondAnnouncingRecord is the number of announcing peers per response record of C_RESPONSE_KEYWORD. The announcing peers that are returned per request key are spread over response records.
// An announcing peer record with one IPv4 and one IPv6 address and 5 block numbers takes 183 bytes, 6 of them 1098 bytes.
const respondAnnouncingRecord = 6

// Maximum count of addresses per family in a peer record, by the response record that carries it.
const (
	respondAddressesMaxDHTA = protocol.PeerRecordAddressesMax // A_RESPONSE_SELF, A_RESPONSE_PEER
	respondAddressesMaxDHTB = 1                               // Storing peer records of B_RESPONSE_BLOCKCHAIN
	respondAddressesMaxDHTC = 1                               // Announcing peer records of C_RESPONSE_KEYWORD
)

// respondPeerRecordsSizeTarget is the target size in bytes of the peer records of the closest peers per request key.
// Each peer keeps one address per family; further addresses are only reported while the target size holds. 5 peer records with one IPv4 and one IPv6 address each fit.
// The value is what a packet of 508 bytes (UDP minimum no fragmentation) leaves for the peer records of an A_RESPONSE_PEER record:
// 508 - packet 68 - message header 23 - record count 1 - record header 3 - key 32 - peer record count 1.
// A response that carries the User Agent, a storing peer record or more than 5 peer records is larger.
const respondPeerRecordsSizeTarget = 380

// announcementMaxKeys is the maximum number of keys answered per announcement across A_FIND_PEER, B_FIND_BLOCKCHAIN and C_FIND_KEYWORD. Keys beyond that are declined (no response record).
const announcementMaxKeys = 20

// cmdAnouncement handles an incoming announcement. Connection is nil for an announcement that was embedded in a Traverse or Relay message.
func (peer *PeerInfo) cmdAnouncement(msg *protocol.MessageAnnouncement, connection *Connection) {
	// Filter function to only share peers that are "connectable" to the remote one. It checks IPv4, IPv6, and local connection.
	filterFunc := func(allowLocal, allowIPv4, allowIPv6 bool) dht.NodeFilterFunc {
		return func(node *dht.Node) (accept bool) {
			return node.Info.(*PeerInfo).IsConnectable(allowLocal, allowIPv4, allowIPv6)
		}
	}

	allowIPv4 := msg.Features&(1<<protocol.FeatureIPv4Listen) > 0
	allowIPv6 := msg.Features&(1<<protocol.FeatureIPv6Listen) > 0

	// closestPeers returns the closest peers to the key for the response records of DHT A, excluding the sender, at most as many as the limit of the request.
	closestPeers := func(key []byte, limit uint8) (closest []protocol.PeerRecord) {
		for _, node := range peer.Backend.nodesDHT.GetClosestContacts(min(int(limit), respondPeersMax), key, filterFunc(connection.IsLocal(), allowIPv4, allowIPv6), peer.PublicKey) {
			if info := node.Info.(*PeerInfo).peer2Record(connection.IsLocal(), allowIPv4, allowIPv6, respondAddressesMaxDHTA); info != nil {
				closest = append(closest, *info)
			}
		}
		limitPeerRecordsSize(closest, respondPeerRecordsSizeTarget)
		return closest
	}

	var records []protocol.ResponseRecord
	keyBudget := announcementMaxKeys

	// A_FIND_SELF: peers close to the sender
	if msg.FindSelf > 0 {
		peer.Backend.Filters.IncomingRequest(peer, protocol.RequestAFindSelf, peer.PublicKey, nil)

		records = append(records, closestRecords(protocol.ResponseRecord{Type: protocol.ResponseASelf}, closestPeers(peer.PublicKey, msg.FindSelf))...)
	}

	// A_FIND_PEER: peers close to each key
	for _, find := range msg.FindPeer {
		if keyBudget == 0 {
			break
		}
		keyBudget--
		peer.Backend.Filters.IncomingRequest(peer, protocol.RequestAFindPeer, find.Key, nil)

		records = append(records, closestRecords(protocol.ResponseRecord{Type: protocol.ResponseAPeer, Key: find.Key}, closestPeers(find.Key, find.Limit))...)
	}

	// B_FIND_BLOCKCHAIN: self if the peer stores the blockchain and the peers listed as storing the blockchain, at most as many as the limit of the request
	now := time.Now()
	for _, find := range msg.FindBlockchain {
		if keyBudget == 0 {
			break
		}
		keyBudget--
		peer.Backend.Filters.IncomingRequest(peer, protocol.RequestBFindBlockchain, find.Key, nil)

		var storing []protocol.StoringPeer
		if version, count, flags, found := peer.Backend.storedBlockchain(find.Key); found {
			storing = []protocol.StoringPeer{peer.Backend.selfStoringPeer(find.Key, version, count, flags)}
		}
		storing = append(storing, peer.Backend.listingsStoring(find.Key, peer.PublicKey, connection.IsLocal(), allowIPv4, allowIPv6, min(int(find.Limit), respondPeersMax)-len(storing), now)...)

		records = append(records, storingRecords(find.Key, storing)...)
	}

	// C_FIND_KEYWORD: self if the peer announces the keyword and the peers listed as having announced the keyword, at most as many as the limit of the request
	for _, find := range msg.FindKeyword {
		if keyBudget == 0 {
			break
		}
		keyBudget--
		peer.Backend.Filters.IncomingRequest(peer, protocol.RequestCFindKeyword, find.Key, nil)

		var announcing []protocol.AnnouncingPeer
		if self, found := peer.Backend.keywordSelfAnnouncing(find.Key, now); found {
			announcing = []protocol.AnnouncingPeer{self}
		}
		announcing = append(announcing, peer.Backend.keywordListingsAnnouncing(find.Key, peer.PublicKey, connection.IsLocal(), allowIPv4, allowIPv6, int(find.Limit)-len(announcing), now)...)

		records = append(records, announcingRecords(find.Key, announcing)...)
	}

	// C_STORE_KEYWORD: a keyword record that is not valid is ignored. Store requests do not trigger a response.
	// A store request that arrives in a Traverse or Relay message is ignored: the sender of an embedded announcement is a virtual peer.
	if !peer.isVirtual {
		for n := range msg.StoreKeyword {
			if record := &msg.StoreKeyword[n]; protocol.KeywordRecordValid(peer.PublicKey, record, now) {
				peer.Backend.Filters.IncomingRequest(peer, protocol.RequestCStoreKeyword, record.Key[:], record)

				peer.keywordListingAdd(record)
			}
		}
	}

	// An announcement whose only requests are store requests is not answered.
	if len(msg.StoreKeyword) > 0 && msg.FindSelf == 0 && len(msg.FindPeer) == 0 && len(msg.FindBlockchain) == 0 && len(msg.FindKeyword) == 0 {
		return
	}

	sendUA := msg.UserAgent != "" // Send user agent if one was provided. Per protocol the first announcement message must have the User Agent set.
	peer.sendResponse(msg.Sequence, sendUA, records, connection)
}

// closestRecords returns the response records for one request or key: the closest peers are spread over response records that start with the given one.
// The last one indicates the last result.
func closestRecords(record protocol.ResponseRecord, closest []protocol.PeerRecord) (records []protocol.ResponseRecord) {
	for len(closest) > respondClosestRecord {
		record.Closest = closest[:respondClosestRecord]
		records = append(records, record)

		record = protocol.ResponseRecord{Type: record.Type, Key: record.Key}
		closest = closest[respondClosestRecord:]
	}

	record.Closest, record.IsLast = closest, true

	return append(records, record)
}

// storingRecords returns the response records of B_RESPONSE_BLOCKCHAIN for one key: the storing peers are spread over response records.
// The last one indicates the last result.
func storingRecords(key []byte, storing []protocol.StoringPeer) (records []protocol.ResponseRecord) {
	record := protocol.ResponseRecord{Type: protocol.ResponseBBlockchain, Key: key}

	for len(storing) > respondStoringRecord {
		record.Storing = storing[:respondStoringRecord]
		records = append(records, record)

		storing = storing[respondStoringRecord:]
	}

	record.Storing, record.IsLast = storing, true

	return append(records, record)
}

// announcingRecords returns the response records of C_RESPONSE_KEYWORD for one key: the announcing peers are spread over response records.
// The last one indicates the last result.
func announcingRecords(key []byte, announcing []protocol.AnnouncingPeer) (records []protocol.ResponseRecord) {
	record := protocol.ResponseRecord{Type: protocol.ResponseCKeyword, Key: key}

	for len(announcing) > respondAnnouncingRecord {
		record.Announcing = announcing[:respondAnnouncingRecord]
		records = append(records, record)

		announcing = announcing[respondAnnouncingRecord:]
	}

	record.Announcing, record.IsLast = announcing, true

	return append(records, record)
}

// peer2Record returns the peer record of the peer to share with a peer that listens on the given IP versions. Nil if the peer has no address to share.
// addressesMax is the maximum count of addresses per family. The addresses are those of the connections to share, see GetConnections2Share.
func (peer *PeerInfo) peer2Record(allowLocal, allowIPv4, allowIPv6 bool, addressesMax int) (result *protocol.PeerRecord) {
	connectionsIPv4 := peer.GetConnections2Share(allowLocal, allowIPv4, false, addressesMax)
	connectionsIPv6 := peer.GetConnections2Share(allowLocal, false, allowIPv6, addressesMax)
	if len(connectionsIPv4) == 0 && len(connectionsIPv6) == 0 {
		return nil
	}

	result = &protocol.PeerRecord{
		PublicKey: peer.PublicKey,
		Features:  peer.Features,
	}

	for _, connection := range connectionsIPv4 {
		result.IPv4 = append(result.IPv4, protocol.PeerRecordAddress{IP: connection.Address.IP, Port: uint16(connection.Address.Port), PortReportedInternal: connection.PortInternal, PortReportedExternal: connection.PortExternal})
	}
	for _, connection := range connectionsIPv6 {
		result.IPv6 = append(result.IPv6, protocol.PeerRecordAddress{IP: connection.Address.IP, Port: uint16(connection.Address.Port), PortReportedInternal: connection.PortInternal, PortReportedExternal: connection.PortExternal})
	}

	return result
}

// limitPeerRecordsSize removes addresses from the peer records until their total size is within sizeMax. Each peer record keeps one address per family.
// The third addresses are removed before the second ones, and those of the last record first: the records are sorted by distance to the key, the addresses by preference.
func limitPeerRecordsSize(records []protocol.PeerRecord, sizeMax int) {
	size := 0
	for n := range records {
		size += records[n].Size()
	}

	for keep := protocol.PeerRecordAddressesMax - 1; keep >= 1 && size > sizeMax; keep-- {
		for n := len(records) - 1; n >= 0 && size > sizeMax; n-- {
			if len(records[n].IPv6) > keep {
				size -= records[n].Size()
				records[n].IPv6 = records[n].IPv6[:keep]
				size += records[n].Size()
			}
			if size > sizeMax && len(records[n].IPv4) > keep {
				size -= records[n].Size()
				records[n].IPv4 = records[n].IPv4[:keep]
				size += records[n].Size()
			}
		}
	}
}

// cmdResponse handles the response to the announcement. Connection is nil for a response that was embedded in a Relay message.
func (peer *PeerInfo) cmdResponse(msg *protocol.MessageResponse, connection *Connection) {
	// The sequence data is used to correlate this response with the announcement.
	if msg.SequenceInfo == nil || msg.SequenceInfo.Data == nil {
		// If there is no sequence data but there were results returned, it means we received unsolicited response data. It will be rejected.
		if len(msg.Records) > 0 {
			peer.Backend.LogError("cmdResponse", "unsolicited response data received from %s\n", hex.EncodeToString(peer.PublicKey))
		}

		return
	}

	// bootstrap A_FIND_SELF?
	if _, ok := msg.SequenceInfo.Data.(*bootstrapFindSelf); ok {
		for _, record := range msg.Records {
			// Make sure no garbage is returned. Only A_RESPONSE_SELF is expected.
			if record.Type != protocol.ResponseASelf {
				peer.Backend.LogError("cmdResponse", "incoming response to bootstrap A_FIND_SELF contains invalid data from %s\n", hex.EncodeToString(peer.PublicKey))
				return
			}

			peer.cmdResponseBootstrapFindSelf(msg, record.Closest, connection.IsLocal())
		}

		return
	}

	// Response to an information request?
	if info, ok := msg.SequenceInfo.Data.(*dht.InformationRequest); ok {
		// Future: Once multiple information requests are pooled (multiplexed) into one or multiple Announcement sequences (messages), the responses need to be de-pooled.
		// A simple multiplex structure linked via the sequence containing a map (hash 2 IR) could simplify this.
		// The response records of the message for the request are one result. Until the last response message arrived, further results follow.
		result, found := &dht.NodeMessage{SenderID: peer.PublicKey, SenderInfo: peer, More: !msg.SequenceLast}, false

		for _, record := range msg.Records {
			// A_RESPONSE_SELF answers the own key; every other record carries the key.
			if record.Type != protocol.ResponseASelf && !bytes.Equal(record.Key, info.Key) || record.Type == protocol.ResponseASelf && !bytes.Equal(info.Key, peer.Backend.peerPublicKey) {
				continue
			}

			// The type of the record is the one that answers the request. A lookup for a blockchain sends A_FIND_PEER and B_FIND_BLOCKCHAIN, a lookup for a keyword A_FIND_PEER and C_FIND_KEYWORD.
			switch {
			case info.Action == dht.ActionFindNode && record.Type == protocol.ResponseASelf, record.Type == protocol.ResponseAPeer:
				result.Closest = append(result.Closest, peer.records2Nodes(record.Closest, connection.IsLocal())...)
				found = true

			case info.Action == dht.ActionFindBlockchain && record.Type == protocol.ResponseBBlockchain:
				result.Storing = append(result.Storing, peer.storing2Nodes(record.Key, record.Storing, connection.IsLocal())...)
				found = true

			case info.Action == dht.ActionFindKeyword && record.Type == protocol.ResponseCKeyword:
				result.Announcing = append(result.Announcing, peer.announcing2Nodes(record.Announcing, connection.IsLocal())...)
				found = true
			}
		}

		if found {
			info.QueueResult(result)
		}

		// The node is done with the announcement once the last response message arrived. A request without a response record by then was declined.
		if msg.SequenceLast {
			info.Done()
		}
	}
}

// cmdPing handles an incoming ping message
func (peer *PeerInfo) cmdPing(msg *protocol.MessageRaw, connection *Connection) {
	// If PortInternal is 0, it means no incoming announcement or response message was received on that connection.
	// This means the ping is unexpected. In that case for security reasons the remote peer is not asked for FIND_SELF.
	if connection.PortInternal == 0 {
		peer.sendAnnouncement(true, nil, nil)
		return
	}

	raw := &protocol.PacketRaw{Command: protocol.CommandPong, Sequence: msg.Sequence}

	peer.Backend.Filters.MessageOutPong(peer, raw)

	peer.send(raw)
}

// cmdPong handles an incoming pong message
func (peer *PeerInfo) cmdPong(msg *protocol.MessageRaw, connection *Connection) {
}

// cmdChat handles a chat message [debug]
func (peer *PeerInfo) cmdChat(msg *protocol.MessageRaw, connection *Connection) {
	fmt.Fprintf(peer.Backend.Stdout, "Chat from %s '%s': %s\n", hex.EncodeToString(peer.PublicKey), connection.Address.String(), string(msg.PacketRaw.Payload))
}

// cmdLocalDiscovery handles an incoming announcement via local discovery
func (peer *PeerInfo) cmdLocalDiscovery(msg *protocol.MessageAnnouncement, connection *Connection) {
	// 21.04.2021 update: Local peer discovery from public IPv4s is possible in datacenter situations. Keep it enabled for now.
	// only accept local discovery message from private IPs for IPv4
	// IPv6 DHCP routers typically assign public IPv6s and they can join multicast in the local network.
	//if connection.IsIPv4() && !connection.IsLocal() {
	//	LogError("cmdLocalDiscovery", "message received from non-local IP %s peer ID %s\n", connection.Address.String(), hex.EncodeToString(msg.SenderPublicKey))
	//	return
	//}

	peer.sendAnnouncement(true, &protocol.Requests{FindSelf: bootstrapAcceptContacts}, &bootstrapFindSelf{})
}

// SendChatAll sends a text message to all peers
func (backend *Backend) SendChatAll(text string) {
	for _, peer := range backend.PeerlistGet() {
		peer.Chat(text)
	}
}

// cmdTransfer handles an incoming transfer message
func (peer *PeerInfo) cmdTransfer(msg *protocol.MessageTransfer, connection *Connection) {
	// Only PDT protocol is currently supported for file transfer.
	if msg.TransferProtocol != protocol.TransferProtocolPDT {
		return
	}

	switch msg.Control {
	case protocol.TransferControlRequestStart:
		// A request with a Lite ID that is in use is ignored.
		if peer.Backend.networks.LiteRouter.LookupLiteID(msg.LiteID) != nil {
			return
		}

		// Not available is the answer if the peer stores no file data at the offset of the request.
		fileSize, size := peer.Backend.storedFileData(msg.Hash, msg.Offset)
		if size == 0 {
			peer.sendTransfer(protocol.TransferControlNotAvailable, msg.TransferProtocol, msg.Hash, msg.LiteID, 0, 0, msg.Sequence)
			return
		}

		// Serve the file data that is stored from the offset on without a gap, at most the limit!
		go peer.startFileTransfer(msg.Hash, false, fileSize, msg.Offset, min(msg.Limit, size), msg.LiteID)

	case protocol.TransferControlRequestHashTree:
		// A request with a Lite ID that is in use is ignored.
		if peer.Backend.networks.LiteRouter.LookupLiteID(msg.LiteID) != nil {
			return
		}

		// Not available is the answer if the peer does not store the hash tree at the offset of the request.
		fileSize, size := peer.Backend.storedHashTree(msg.Hash, msg.Offset)
		if size == 0 {
			peer.sendTransfer(protocol.TransferControlNotAvailable, msg.TransferProtocol, msg.Hash, msg.LiteID, 0, 0, msg.Sequence)
			return
		}

		// Serve the encoded hash tree from the offset on, at most the limit!
		go peer.startFileTransfer(msg.Hash, true, fileSize, msg.Offset, min(msg.Limit, size), msg.LiteID)

	case protocol.TransferControlNotAvailable:
		// The transfer with the Lite ID is terminated if the sender is the other peer of that transfer.
		if v := peer.liteTransfer(msg.LiteID); v != nil {
			v.Terminate(TransferEndNotAvailable)
			return
		}

	case protocol.TransferControlTerminate:
		// The transfer with the Lite ID is terminated if the sender is the other peer of that transfer.
		if v := peer.liteTransfer(msg.LiteID); v != nil {
			v.Terminate(TransferEndTerminate)
			return
		}

	}
}

// cmdGetBlock handles an incoming block message
func (peer *PeerInfo) cmdGetBlock(msg *protocol.MessageGetBlock, connection *Connection) {
	// Only PDT protocol is currently supported for block transfer.
	if msg.TransferProtocol != protocol.TransferProtocolPDT {
		return
	}

	switch msg.Control {
	case protocol.GetBlockControlRequestStart:
		// A request with a Lite ID that is in use is ignored.
		if peer.Backend.networks.LiteRouter.LookupLiteID(msg.LiteID) != nil {
			return
		}

		// Not available is the answer if the peer stores none of the requested blocks in the version requested.
		stored, read := peer.Backend.storedBlocks(msg.BlockchainPublicKey, msg.BlockchainVersion)
		if !blocksStored(msg.TargetBlocks, stored) {
			peer.sendGetBlock(protocol.GetBlockControlNotAvailable, msg.BlockchainPublicKey, msg.LiteID, 0, nil, msg.Sequence)
			return
		}

		// Serve the blocks!
		go peer.startBlockTransfer(msg.BlockchainPublicKey, stored, read, msg.TargetBlocks, msg.LiteID)

	case protocol.GetBlockControlNotAvailable:
		// The transfer with the Lite ID is terminated if the sender is the other peer of that transfer.
		if v := peer.liteTransfer(msg.LiteID); v != nil {
			v.Terminate(TransferEndNotAvailable)
			return
		}

	case protocol.GetBlockControlTerminate:
		// The transfer with the Lite ID is terminated if the sender is the other peer of that transfer.
		if v := peer.liteTransfer(msg.LiteID); v != nil {
			v.Terminate(TransferEndTerminate)
			return
		}

	}
}
