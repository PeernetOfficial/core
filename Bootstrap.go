/*
File Name:  Bootstrap.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Strategy for sending our IPv6 Multicast and IPv4 Broadcast messages:
* During bootstrap: Immediately at the beginning, then every 10 seconds until there is at least 1 peer.
* Every 10 minutes during regular operation.
* Each time a network adapter / IP change is detected.

*/

package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// rootPeer is a single root peer info
type rootPeer struct {
	publicKey ed25519.PublicKey // Public key
	addresses []*net.UDPAddr   // IP:Port addresses
	backend   *Backend
}

var rootPeers map[[ed25519.PublicKeySize]byte]*rootPeer

// initSeedList loads the seed list from the config
// Note: This should be called before any network listening function so that incoming root peers are properly recognized.
func (backend *Backend) initSeedList() {
	rootPeers = make(map[[ed25519.PublicKeySize]byte]*rootPeer)
	recentContacts = make(map[[ed25519.PublicKeySize]byte]*recentContactInfo)

loopSeedList:
	for _, seed := range backend.Config.SeedList {
		peer := &rootPeer{backend: backend}

		// parse the Public Key
		publicKeyB, err := hex.DecodeString(seed.PublicKey)
		if err != nil {
			backend.LogError("initSeedList", "public key '%s': %v\n", seed.PublicKey, err.Error())
			continue
		}

		if len(publicKeyB) != ed25519.PublicKeySize {
			backend.LogError("initSeedList", "public key '%s': invalid length\n", seed.PublicKey)
			continue
		}
		peer.publicKey = publicKeyB

		if peer.publicKey.Equal(backend.peerPublicKey) { // skip if self
			continue
		}

		// parse all IP addresses
		for _, addressA := range seed.Address {
			address, err := parseAddress(addressA)
			if err != nil {
				backend.LogError("initSeedList", "public key '%s' address '%s': %v\n", seed.PublicKey, addressA, err.Error())
				continue loopSeedList
			}

			peer.addresses = append(peer.addresses, address)
		}

		rootPeers[publicKey2Array(peer.publicKey)] = peer
	}
}

// parseAddress parses an input peer address in the form "IP:Port".
func parseAddress(Address string) (remote *net.UDPAddr, err error) {
	host, portA, err := net.SplitHostPort(Address)
	if err != nil {
		return nil, err
	}

	portI, err := strconv.Atoi(portA)
	if err != nil {
		return nil, err
	} else if portI <= 0 || portI > 65535 {
		return nil, errors.New("invalid port number")
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("invalid input IP")
	}

	return &net.UDPAddr{IP: ip, Port: portI}, err
}

// contact tries to contact the root peer on all networks
func (peer *rootPeer) contact() {
	// If already in peer list, no need to contact.
	if peer.backend.PeerlistLookup(peer.publicKey) != nil {
		return
	}

	for _, address := range peer.addresses {
		// Port internal is always set to 0 for root peers.
		peer.backend.contactArbitraryPeer(peer.publicKey, &peerAddress{IP: address.IP, Port: uint16(address.Port)}, nil, true)
	}
}

// rootPeerContactTime is the interval of contacting the root peers that are not in the peer list.
const rootPeerContactTime = 5 * time.Minute

// contactRootPeers contacts the root peers that are not in the peer list.
func (backend *Backend) contactRootPeers() {
	for _, peer := range rootPeers {
		peer.contact()
	}
}

// bootstrap connects to the root peers. A root peer that is not in the peer list is contacted again.
func (backend *Backend) bootstrap() {
	go resetRecentContacts()

	if len(rootPeers) == 0 {
		backend.LogError("bootstrap", "warning: Empty list of root peers. Connectivity relies on local peer discovery and incoming connections.\n")
		return
	}

	countConnectedRootPeers := func() (connectedCount, total int) {
		for _, peer := range rootPeers {
			if backend.PeerlistLookup(peer.publicKey) != nil {
				connectedCount++
			}
		}
		return connectedCount, len(rootPeers)
	}

	// initial contact to all root peer
	backend.contactRootPeers()

	// Phase 1: First 10 minutes. Try every 7 seconds to connect to all root peers until at least 2 peers connected.
	for n := 0; n < 10*60/7; n++ {
		time.Sleep(time.Second * 7)

		if connected, total := countConnectedRootPeers(); connected == total || connected >= 2 {
			break
		}

		backend.contactRootPeers()
	}

	// Phase 2: After that, every 5 minutes contact the root peers that are not in the peer list.
	for {
		time.Sleep(rootPeerContactTime)

		backend.contactRootPeers()
	}
}

func (nets *Networks) autoMulticastBroadcast() {
	sendMulticastBroadcast := func() {
		nets.RLock()
		defer nets.RUnlock()

		for _, network := range nets.networks6 {
			if err := network.MulticastIPv6Send(); err != nil {
				nets.backend.LogError("autoMulticastBroadcast", "multicast from network address '%s': %v\n", network.address.IP.String(), err.Error())
			}
		}

		for _, network := range nets.networks4 {
			if err := network.BroadcastIPv4Send(); err != nil {
				nets.backend.LogError("autoMulticastBroadcast", "broadcast from network address '%s': %v\n", network.address.IP.String(), err.Error())
			}
		}
	}

	// Send out multicast/broadcast immediately.
	sendMulticastBroadcast()

	// Phase 1: Resend every 10 seconds until at least 1 peer in the peer list.
	for {
		time.Sleep(time.Second * 10)

		if nets.backend.PeerlistCount() >= 1 {
			break
		}

		sendMulticastBroadcast()
	}

	// Phase 2: Every 10 minutes.
	for {
		time.Sleep(time.Minute * 10)
		sendMulticastBroadcast()
	}
}

// contactArbitraryPeer contacts a new arbitrary peer for the first time.
// traversePeer is the peer that reported the new peer. The announcement is additionally sent as Traverse message via that peer, except if the new peer is a root peer. It may be nil.
// findSelf indicates whether the announcement carries A_FIND_SELF. Otherwise it carries no request: the peers reported in the response to it are not contacted.
// It returns the announcement as it was sent, nil if none was sent.
func (backend *Backend) contactArbitraryPeer(publicKey ed25519.PublicKey, address *peerAddress, traversePeer *PeerInfo, findSelf bool) (announcement *protocol.PacketRaw) {
	_, blockchainHeight, blockchainVersion := backend.UserBlockchain.Header()
	requests := &protocol.Requests{}
	if findSelf {
		requests.FindSelf = bootstrapAcceptContacts
	}
	packets := protocol.EncodeAnnouncement(true, requests, backend.FeatureSupport(), blockchainHeight, blockchainVersion, backend.userAgent)
	if len(packets) == 0 {
		return nil
	}
	raw := &protocol.PacketRaw{Command: protocol.CommandAnnouncement, Payload: packets[0]}

	backend.Filters.MessageOutAnnouncement(publicKey, nil, raw, requests)

	var sequenceData interface{} = &bootstrapContact{}
	if findSelf {
		sequenceData = &bootstrapFindSelf{}
	}

	backend.networks.sendAllNetworks(publicKey, raw, address, traversePeer, sequenceData)

	return raw
}

// bootstrapFindSelf is a dummy structure assigned to sequences when sending the Announcement message with A_FIND_SELF.
// When receiving the Response message, it will know that it was a legitimate bootstrap request.
type bootstrapFindSelf struct {
}

// bootstrapContact is a dummy structure assigned to the sequence of the Announcement message to a peer that was reported in the response to A_FIND_SELF.
// The Response message to it is accepted.
type bootstrapContact struct {
}

// bootstrapAcceptContacts is the maximum count of contacts considered. It limits the impact of fake peers.
const bootstrapAcceptContacts = 5

// cmdResponseBootstrapFindSelf processes A_RESPONSE_SELF records of the bootstrap announcement.
// allowLocal indicates whether the response was received via a local connection. Local addresses of the reported peers are only used in that case.
func (peer *PeerInfo) cmdResponseBootstrapFindSelf(msg *protocol.MessageResponse, closest []protocol.PeerRecord, allowLocal bool) {
	if len(closest) > bootstrapAcceptContacts {
		closest = closest[:bootstrapAcceptContacts]
	}

	for _, closePeer := range closest {
		if peer.Backend.isReturnedPeerBadQuality(&closePeer) {
			continue
		}

		// If the peer is already in the peer list, no need to contact it again.
		if peer.Backend.PeerlistLookup(closePeer.PublicKey) != nil {
			continue
		}

		// Check if the reported peer was recently contacted (in connection with the origin peer) for bootstrapping. This makes sure inactive peers are not contacted over and over again.
		recent, blacklisted := isReturnedPeerRecent(&closePeer, peer.PublicKey)
		if blacklisted {
			continue
		}

		var announcement *protocol.PacketRaw

		for _, address := range peerRecordToAddresses(&closePeer, allowLocal) {
			// Check if the specific IP:Port was already contacted in the last 5-10 minutes.
			if recent.IsAddressContacted(address) {
				continue
			}

			// Initiate contact. Once a response comes back, the peer will be actually added to the peer list.
			// The Announcement is additionally sent as Traverse message via the peer that reported the contact, see reportingPeer.
			if sent := peer.Backend.contactArbitraryPeer(closePeer.PublicKey, address, peer.reportingPeer(), false); sent != nil {
				announcement = sent
			}
		}

		// The Announcement is sent in a Relay message via the peer that reported the contact if no Response arrives.
		if reporting := peer.reportingPeer(); announcement != nil && reporting != nil {
			reporting.sendRelayNoResponse(announcement, closePeer.PublicKey)
		}
	}
}

// isReturnedPeerBadQuality checks if the returned peer record is bad quality and should be discarded
func (backend *Backend) isReturnedPeerBadQuality(record *protocol.PeerRecord) bool {
	// At least one address must be provided.
	if len(record.IPv4) == 0 && len(record.IPv6) == 0 {
		return true
	}

	// Internal port must be provided. Otherwise the external port is likely not provided either, and checking the NAT and port forwarded status is not possible.
	for _, addresses := range [][]protocol.PeerRecordAddress{record.IPv4, record.IPv6} {
		for n := range addresses {
			if addresses[n].PortReportedInternal == 0 {
				return true
			}
		}
	}

	// Must not be self. There is no point that a remote peer would return self
	if record.PublicKey.Equal(backend.peerPublicKey) {
		//fmt.Printf("IsReturnedPeerBadQuality received self peer\n")
		return true
	}

	return false
}

// peerRecordToAddresses returns the addresses of a peer record reported by another peer.
// A local address is only returned if allowLocal is set, which is the case if the record was received via a local connection. A link-local or loopback address is not returned.
func peerRecordToAddresses(record *protocol.PeerRecord, allowLocal bool) (addresses []*peerAddress) {
	for _, recordAddresses := range [][]protocol.PeerRecordAddress{record.IPv4, record.IPv6} {
		for _, address := range recordAddresses {
			if !isReportedAddressUsable(address.IP, allowLocal) {
				continue
			}

			addresses = append(addresses, &peerAddress{IP: address.IP, Port: address.Port, PortInternal: address.PortReportedInternal, PortExternal: address.PortReportedExternal})
		}
	}

	return addresses
}

// ---- bootstrap cache of contacted peers to prevent flooding ----

// bootstrapRecentContact is the time in seconds when a peer will not be contacted again for bootstrapping.
// This prevents unnecessary flooding and prevents some attacks. Especially in small networks it will be the case that the same peer is returned multiple times.
const bootstrapRecentContact = 5 * 60 // 5-10 minutes

type recentContactInfo struct {
	added     time.Time           // When the peer was added to the list
	addresses []*peerAddress      // List of contacted addresses in IP:Port format
	origin    map[string]struct{} // List of peer IDs who reported this contact
	sync.RWMutex
}

var (
	recentContacts      map[[ed25519.PublicKeySize]byte]*recentContactInfo
	recentContactsMutex sync.RWMutex
)

func resetRecentContacts() {
	for {
		time.Sleep(bootstrapRecentContact * time.Second)
		threshold := time.Now().Add(-bootstrapRecentContact * time.Second)

		recentContactsMutex.Lock()

		for key, recent := range recentContacts {
			if recent.added.Before(threshold) {
				delete(recentContacts, key)
			}
		}

		recentContactsMutex.Unlock()
	}
}

// isReturnedPeerRecent checks if the peer is blacklisted related to the origin peer due to recent contact. It will create a "recent contact" if none exists.
func isReturnedPeerRecent(record *protocol.PeerRecord, originPublicKey ed25519.PublicKey) (recent *recentContactInfo, blacklisted bool) {
	key := publicKey2Array(record.PublicKey)

	recentContactsMutex.Lock()
	defer recentContactsMutex.Unlock()

	if recent = recentContacts[key]; recent == nil {
		recent = &recentContactInfo{added: time.Now(), origin: make(map[string]struct{})}
		recent.origin[string(originPublicKey)] = struct{}{}

		recentContacts[key] = recent
	} else {
		if _, blacklisted = recent.origin[string(originPublicKey)]; !blacklisted {
			recent.origin[string(originPublicKey)] = struct{}{}

			// Here we could add an additional check: If number of recent.addresses (i.e. unique IP:Port tried) exceeds a threshold.
			// However, this is currently not done due to risk of peer isolation. This could happen if enough peers would gang up to report false addresses for a given peer (such peer could still establish an inbound connection to this peer, however).
			// Rather, those peers who report inactive peers should be blacklisted after a given threshold of garbage responses.
		}
	}

	return recent, blacklisted
}

// IsAddressContacted checks if the address was contacted recently
func (recent *recentContactInfo) IsAddressContacted(address *peerAddress) bool {
	recent.Lock()
	defer recent.Unlock()

	for _, addressE := range recent.addresses {
		if addressE.IP.Equal(address.IP) && addressE.Port == address.Port {
			return true
		}
	}

	recent.addresses = append(recent.addresses, address)

	return false
}
