/*
File Name:  Network Init.go
Copyright:  2021 Peernet s.r.o.
Author:     Peter Kleissner

Magic 🪄 to start the network configuration with 0 manual input. Users may specify the list of IPs (and optional ports) to listen; otherwise it listens on all.
IPv6 is always preferred.
*/

package core

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// networkWire is an incoming packet
type networkWire struct {
	network         *Network          // network which received the packet
	sender          *net.UDPAddr      // sender of the packet
	receiverKeyPair *protocol.KeyPair // key pair associated with the receiver
	raw             []byte            // buffer
	unicast         bool              // True if the message was sent via unicast. False if sent via IPv4 broadcast or IPv6 multicast.
}

// ipVersions returns whether the peer uses IPv4 and whether it uses IPv6, see the setting IPVersion.
func (backend *Backend) ipVersions() (ipv4, ipv6 bool) {
	return backend.Config.IPVersion != 6, backend.Config.IPVersion != 4
}

// ipVersionUsed returns whether the peer uses the IP version of the address.
func (backend *Backend) ipVersionUsed(IP net.IP) bool {
	ipv4, ipv6 := backend.ipVersions()
	if IsIPv4(IP) {
		return ipv4
	}

	return ipv6
}

// initNetwork sets up the network configuration and starts listening. It listens on the addresses of the IP versions that the peer uses.
// If a proxy is set, the association with the proxy is the only network. Without it the client does not start: the status then is of type ExitX and not ExitSuccess.
func (backend *Backend) initNetwork() (status int, err error) {
	rand.Seed(time.Now().UnixNano()) // we are not using "crypto/rand" for speed tradeoff

	if backend.Config.IPVersion != 0 && backend.Config.IPVersion != 4 && backend.Config.IPVersion != 6 {
		return ExitErrorConfigParse, errors.New("IPVersion must be 0, 4 or 6")
	}

	var settings *proxySettings
	var association *proxyAssociation

	if backend.Config.Proxy != "" {
		if settings, err = parseProxyURL(backend.Config.Proxy); err != nil {
			return ExitErrorConfigParse, err
		} else if association, err = proxyAssociate(settings, proxyTimeout); err != nil {
			return ExitErrorProxy, fmt.Errorf("proxy %s: %w", settings.address, err)
		}
	}

	// start listen workers
	if backend.Config.ListenWorkers <= 0 {
		backend.Config.ListenWorkers = 2
	}
	if backend.Config.ListenWorkersLite <= 0 {
		backend.Config.ListenWorkersLite = 2
	}
	backend.networks.startWorkers(backend.Config.ListenWorkers, backend.Config.ListenWorkersLite)

	if association != nil {
		backend.networks.proxyStart(settings, association)
		return ExitSuccess, nil
	}

	// check if user specified where to listen
	if len(backend.Config.Listen) > 0 {
		for _, listenA := range backend.Config.Listen {
			host, portA, err := net.SplitHostPort(listenA)
			if err != nil && strings.Contains(err.Error(), "missing port in address") { // port is optional
				host = listenA
				portA = "0"
			} else if err != nil {
				backend.LogError("initNetwork", "invalid input listen address '%s': %s\n", listenA, err.Error())
				continue
			}

			portI, _ := strconv.Atoi(portA)

			if ip := net.ParseIP(host); ip != nil && !backend.ipVersionUsed(ip) {
				backend.LogError("initNetwork", "listen address '%s' is skipped: the setting IPVersion is %d\n", listenA, backend.Config.IPVersion)
				continue
			}

			if _, err := backend.networks.PrepareListen(host, portI); err != nil {
				backend.LogError("initNetwork", "listen on '%s': %s\n", listenA, err.Error())
				continue
			}
		}

		return ExitSuccess, nil
	}

	// Listen on all IPv4 and IPv6 addresses
	//if _, err := networks.PrepareListen("0.0.0.0", 0); err != nil {
	//	LogError("initNetwork", "listen on all IPv4 addresses (0.0.0.0): %s\n", err.Error())
	//}
	//if _, err := networks.PrepareListen("::", 0); err != nil {
	//	LogError("initNetwork", "listen on all IPv6 addresses (::): %s\n", err.Error())
	//}

	// Listen on each network adapter on each IP. This guarantees the highest deliverability, even though it brings on additional challenges such as:
	// * Packet duplicates on IPv6 Multicast (listening on multiple IPs and joining the group on the same adapter) and IPv4 Broadcast (listening on multiple IPs on the same adapter).
	// * Local peers are more likely to connect on the same adapter via multiple IPs (i.e. link-local and others, including public IPv6 and temporary public IPv6).
	// * Network adapters and IPs might change. Simplest case is if someone changes Wifi network.
	interfaceList, err := net.Interfaces()
	if err != nil {
		backend.LogError("initNetwork", "enumerating network adapters failed: %s\n", err.Error())
		return ExitSuccess, nil
	}

	for _, iface := range interfaceList {
		addresses, err := iface.Addrs()
		if err != nil {
			backend.LogError("initNetwork", "enumerating IPs for network adapter '%s': %s\n", iface.Name, err.Error())
			continue
		}

		backend.networks.ipListen.ifacesExist[iface.Name] = addresses

		backend.networks.InterfaceStart(iface, addresses)
	}

	return ExitSuccess, nil
}

// InterfaceStart will start the listeners on all the IP addresses for the network
func (nets *Networks) InterfaceStart(iface net.Interface, addresses []net.Addr) (networksNew []*Network) {
	for _, address := range addresses {
		net1 := address.(*net.IPNet)

		// Do not listen on lookpback IPs. They are not even needed for discovery of machine-local peers (they will be discovered via regular multicast/broadcast).
		if net1.IP.IsLoopback() {
			continue
		}

		// Only the addresses of the IP versions that the peer uses are listened on.
		if !nets.backend.ipVersionUsed(net1.IP) {
			continue
		}

		networkNew, err := nets.PrepareListen(net1.IP.String(), 0)

		if err != nil {
			// Do not log common errors:
			// * "listen udp4 169.254.X.X:X: bind: The requested address is not valid in its context."
			// Windows reports link-local addresses for inactive network adapters.
			if net1.IP.IsLinkLocalUnicast() {
				continue
			}

			nets.backend.LogError("networks.InterfaceStart", "listening on network adapter '%s' IPv4 '%s': %s\n", iface.Name, net1.IP.String(), err.Error())
			continue
		}

		nets.ipListen.Add(networkNew.address)

		nets.backend.LogError("networks.InterfaceStart", "listen on network '%s' UDP %s\n", iface.Name, networkNew.address.String())

		networksNew = append(networksNew, networkNew)
	}

	return
}

// PrepareListen creates a new network and prepares to listen on the given IP address. If port is 0, one is chosen automatically.
func (nets *Networks) PrepareListen(ipA string, port int) (network *Network, err error) {
	ip := net.ParseIP(ipA)
	if ip == nil {
		return nil, errors.New("invalid input IP")
	}

	network = &Network{backend: nets.backend, networkGroup: nets}
	network.terminateSignal = make(chan interface{})

	// get the network interface that belongs to the IP
	if !ip.IsUnspecified() { // checks for IPv4 "0.0.0.0" and IPv6 "::"
		network.iface, network.ipnet = FindInterfaceByIP(ip)
		if network.iface == nil {
			return nil, errors.New("error finding the network interface belonging to IP")
		}
	}

	// open up the port
	if err = network.AutoAssignPort(ip, port); err != nil {
		return nil, err
	}

	nets.Lock()

	// Success - port is open. Add to the list and start accepting incoming messages.
	if IsIPv4(ip) {
		nets.networks4 = append(nets.networks4, network)
		nets.Unlock()
		network.BroadcastIPv4()
	} else {
		nets.networks6 = append(nets.networks6, network)
		nets.Unlock()
		network.MulticastIPv6Join()
	}

	go network.Listen()

	return network, nil
}

// ipList keeps track of listened IP addresses and observed interfaces
type ipList struct {
	ipListen     map[string]struct{}   // list of IPs currently listening on
	sync.RWMutex                       // Mutex for list
	ifacesExist  map[string][]net.Addr // list of currently known interfaces with list of IP addresses
}

// NewIPList creates a new list
func NewIPList() (list *ipList) {
	return &ipList{
		ipListen:    make(map[string]struct{}),
		ifacesExist: make(map[string][]net.Addr),
	}
}

// Add adds a listening IP:Port to the list.
func (list *ipList) Add(addr *net.UDPAddr) {
	list.Lock()
	list.ipListen[net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port))] = struct{}{}
	list.Unlock()
}

// Remove removes a listening address from the list
func (list *ipList) Remove(addr *net.UDPAddr) {
	list.Lock()
	delete(list.ipListen, net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port)))
	list.Unlock()
}

// IsAddressSelf checks if the senders address is actually listening address. This prevents loopback packets from being considered.
// Note: This does not work when listening on 0.0.0.0 or ::1 and binding the sending socket to that.
func (list *ipList) IsAddressSelf(addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}

	// do not use addr.String() since it addds the Zone for IPv6 which may be ambiguous (can be adapter name or address literal).
	list.RLock()
	_, ok := list.ipListen[net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port))]
	list.RUnlock()
	return ok
}
