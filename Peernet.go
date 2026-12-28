/*
File Name:  Peernet.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"os"
	"sync"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/search"
	"github.com/PeernetOfficial/core/warehouse"
)

// Init initializes the client. If the config file does not exist or is empty, a default one will be created.
// The User Agent must be provided in the form "Application Name/1.0".
// The file "[ConfigFilename].lock" is locked until the process ends. Only one process at a time can be initialized with a config file.
// The returned status is of type ExitX. Anything other than ExitSuccess indicates a fatal failure.
func Init(UserAgent string, ConfigFilename string, Filters *Filters, ConfigOut interface{}) (backend *Backend, status int, err error) {
	if UserAgent == "" {
		return
	}

	backend = &Backend{
		ConfigFilename: ConfigFilename,
		userAgent:      UserAgent,
		Stdout:         newMultiWriter(),
	}
	backend.swarms.wake = make(chan struct{}, 1)
	backend.fileRecords.wake = make(chan struct{}, 1)

	if Filters != nil {
		backend.Filters = *Filters
	}

	// The lock is taken before the config file is read.
	var locked bool
	if backend.configLock, locked, err = lockFile(ConfigFilename + ".lock"); locked {
		return nil, ExitErrorLocked, err
	} else if err != nil {
		return nil, ExitErrorLockFile, err
	}

	// The configuration and log init are fatal events if they fail.
	if status, err = LoadConfig(ConfigFilename, &backend.Config); status != ExitSuccess {
		return nil, status, err
	}
	if ConfigOut != nil {
		if status, err = LoadConfig(ConfigFilename, ConfigOut); status != ExitSuccess {
			return nil, status, err
		}
		backend.ConfigClient = ConfigOut
	}

	if err = backend.initLog(); err != nil {
		return nil, ExitErrorLogInit, err
	}

	backend.initFilters()
	backend.initPeerID()
	backend.initUserBlockchain()
	backend.initUserWarehouse()
	backend.initKademlia()
	backend.initMessageSequence()
	backend.initSeedList()
	initMulticastIPv6()
	initBroadcastIPv4()
	if status, err = backend.initNetwork(); status != ExitSuccess {
		return nil, status, err
	}

	if backend.SearchIndex, err = search.InitSearchIndexStore(backend.Config.SearchIndex); err != nil {
		backend.LogError("Init", "search index '%s' init: %s", backend.Config.SearchIndex, err.Error())
	} else {
		backend.userBlockchainUpdateSearchIndex()
	}

	// The blockchain cache is initialized after the search index. When it deletes blockchains of a cache in an earlier format, it removes them from the search index.
	backend.initBlockchainCache()

	return backend, ExitSuccess, nil
}

// Connect starts bootstrapping and local peer discovery.
func (backend *Backend) Connect() {
	go func() {
		// The swarm of the own blockchain is joined and its keywords are announced after the routing table refresh at startup. The file records that are missing are searched for from then on.
		backend.bootstrapKademlia()
		go backend.autoAnnounceKeywords()
		go backend.autoFileRecords()
		backend.autoSwarmJoin()
	}()
	go backend.bootstrap()
	go backend.autoPingAll()
	go backend.autoBucketRefresh()
	go backend.autoListingsRemoveExpired()

	// Local Discovery, UPnP and the monitor for changes of the network adapters work on the sockets of the network adapters. With a proxy the only socket is the one to the proxy.
	if backend.Config.Proxy == "" {
		go backend.networks.autoMulticastBroadcast()
		go backend.networks.networkChangeMonitor()
		go backend.networks.startUPnP()
	}
}

// The Backend represents an instance of a Peernet client to be used by a frontend.
// Global variables and init functions are to be merged.
type Backend struct {
	ConfigFilename        string                   // Filename of the configuration file.
	configLock            *os.File                 // Lock file of the configuration file. It is kept open to hold the lock.
	Config                *Config                  // Core configuration
	ConfigClient          interface{}              // Custom configuration from the client
	Filters               Filters                  // Filters allow to install hooks.
	userAgent             string                   // User Agent
	GlobalBlockchainCache *BlockchainCache         // Caches blockchains of other peers.
	SearchIndex           *search.SearchIndexStore // Search index of blockchain records.
	networks              *Networks                // All connected networks.
	UserBlockchain        *blockchain.Blockchain   // UserBlockchain is the user's blockchain and exports functions to directly read and write it
	UserWarehouse         *warehouse.Warehouse     // UserWarehouse is the user's warehouse for storing files that are shared
	nodesDHT              *dht.DHT                 // Nodes connected in the DHT.
	listings              blockchainListings       // Listings of DHT B: peers that joined the swarm of a blockchain.
	swarms                swarms                   // Swarms that this peer joined.
	downloads             fileDownloads            // Downloads of files that are running, see FileDownload.
	fileRecords           fileRecords              // Blockchains whose file records that are missing are searched for, see fileRecordsMissing.
	keywords              keywordListings          // Keyword listings of DHT C: peers that announced a keyword of their blockchain.
	keywordsOwn           keywordsOwn              // Keywords of the own blockchain that are announced in DHT C.

	// peerID is the current peer's ID. It is an Ed25519 public key. It is also the peer's key in the DHT.
	peerPrivateKey ed25519.PrivateKey
	peerPublicKey  ed25519.PublicKey
	peerKeyPair    *protocol.KeyPair // Key pair for encrypting and decrypting packets.

	// peerList keeps track of all peers
	peerList      map[[ed25519.PublicKeySize]byte]*PeerInfo
	peerlistMutex sync.RWMutex

	// peerListRelayed is the relayed peer list: the peers that are reached via a relay, see Peer List Relayed.go. peerlistMutex is the lock of both lists.
	peerListRelayed map[[ed25519.PublicKeySize]byte][]*PeerInfo

	// peerListRelayedCount is the count of relays over all entries of the relayed peer list.
	peerListRelayedCount int

	// peerMonitor is a list of channels receiving information about new peers
	peerMonitor []chan<- *PeerInfo

	// Stdout bundles any output for the end-user. Writers may subscribe/unsubscribe.
	Stdout *multiWriter
}
