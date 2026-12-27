/*
File Name:  Settings.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	_ "embed" // Required for embedding default Config file
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"path"

	"gopkg.in/yaml.v3"
)

// Version is the current core library version
const Version = "Alpha 11/2026-12-10"

// Config defines the minimum required config for a Peernet client.
type Config struct {
	// Locations of important files and folders
	LogFile          string `yaml:"LogFile"`          // Log file. It contains informational and error messages.
	BlockchainMain   string `yaml:"BlockchainMain"`   // Directory of the blockchain file of the user. It contains meta data of shared files, profile data, and social interactions.
	BlockchainGlobal string `yaml:"BlockchainGlobal"` // Directory of the blockchain files of the blockchain cache: blockchain data of other users. Empty to disable.
	WarehouseMain    string `yaml:"WarehouseMain"`    // Warehouse main stores the actual data of files shared by the end-user.
	SearchIndex      string `yaml:"SearchIndex"`      // Local search index of blockchain records. Empty to disable.
	GeoIPDatabase    string `yaml:"GeoIPDatabase"`    // GeoLite2 City database to provide GeoIP information.
	DataFolder       string `yaml:"DataFolder"`       // Data folder.

	// Target for the log messages: 0 = Log file,  1 = Stdout, 2 = Log file + Stdout, 3 = None
	LogTarget int `yaml:"LogTarget"`

	// Listen settings
	Listen            []string `yaml:"Listen"`            // IP:Port combinations
	ListenWorkers     int      `yaml:"ListenWorkers"`     // Count of workers to process incoming raw packets. Default 2.
	ListenWorkersLite int      `yaml:"ListenWorkersLite"` // Count of workers to process incoming lite packets. Default 2.

	// User specific settings
	PrivateKey string `yaml:"PrivateKey"` // The Private Key, hex encoded so it can be copied manually

	// Initial peer seed list
	SeedList           []peerSeed `yaml:"SeedList"`
	AutoUpdateSeedList bool       `yaml:"AutoUpdateSeedList"`
	SeedListVersion    int        `yaml:"SeedListVersion"`

	// Connection settings
	EnableUPnP bool `yaml:"EnableUPnP"` // Enables support for UPnP.

	// PortForward specifies an external port that was manually forwarded by the user. All listening IPs must have that same port number forwarded!
	// If this setting is invalid, it will prohibit other peers from connecting. If set, it automatically disables UPnP.
	PortForward uint16 `yaml:"PortForward"`

	// IPVersion states the IP versions that the peer uses: 0 = IPv4 and IPv6, 4 = IPv4 only, 6 = IPv6 only.
	// With 4 or 6 the peer listens on addresses of that version only and sends packets to addresses of that version only. It holds for the proxy of the setting Proxy as well.
	IPVersion int `yaml:"IPVersion"`

	// Proxy is the URL of a SOCKS5 proxy in the form "socks5://[user:password@]host:port". If set, all packets are sent and received through the proxy, and other peers see the IP address of the proxy.
	// Local Discovery and UPnP are then switched off, and the settings Listen, EnableUPnP and PortForward are without effect.
	Proxy string `yaml:"Proxy"`

	// RelayFile enables forwarding Relay messages with the FILE flag: file transfers between 2 other peers that cannot establish a direct connection.
	RelayFile bool `yaml:"RelayFile"`

	// Global blockchain cache limits
	CacheMaxBlockchainSize uint64 `yaml:"CacheMaxBlockchainSize"` // Max size of the blockchain file of one cached blockchain in bytes.
	CacheMaxSize           uint64 `yaml:"CacheMaxSize"`           // Max size of the blockchain files of all cached blockchains in bytes. 0 = unlimited.
	CacheMaxDownloads      uint16 `yaml:"CacheMaxDownloads"`      // Max count of blockchains downloaded at the same time.

	// Global blockchain cache reasons: for each reason, whether blockchains are kept for it, and the time in hours for which it keeps a blockchain. A time of 0 keeps it without an end.
	CacheRequested      bool   `yaml:"CacheRequested"`      // Keeps a blockchain that the user asked for.
	CacheRequestedHours uint16 `yaml:"CacheRequestedHours"` // Time after the user asked for the blockchain.
	CacheNeighbour      bool   `yaml:"CacheNeighbour"`      // Keeps the blockchains of the peers that this peer is among the 20 closest peers to.
	CacheNeighbourHours uint16 `yaml:"CacheNeighbourHours"` // Max time after the peer last reported its blockchain: 24 hours, and 24 hours more for each 24 hours that the blockchain has been kept for the reason.
	CacheMet            bool   `yaml:"CacheMet"`            // Keeps the blockchain of each peer that reports it in a message.
	CacheMetHours       uint16 `yaml:"CacheMetHours"`       // Time after the peer last reported its blockchain.
	CacheURI            bool   `yaml:"CacheURI"`            // Keeps the blocks that are requested to find the file record that a URI names.
	CacheURIHours       uint16 `yaml:"CacheURIHours"`       // Time after a block was last requested for a URI.
	CacheKeyword        bool   `yaml:"CacheKeyword"`        // Keeps the blocks that are requested for the results of a keyword search.
	CacheKeywordHours   uint16 `yaml:"CacheKeywordHours"`   // Time after a block was last requested for a keyword search.
}

// peerSeed is a singl peer entry from the config's seed list
type peerSeed struct {
	PublicKey string   `yaml:"PublicKey"` // Public key = peer ID. Hex encoded.
	Address   []string `yaml:"Address"`   // IP:Port
}

//go:embed "Config Default.yaml"
var ConfigDefault []byte

// LoadConfig reads the YAML configuration file and unmarshals it into the provided structure.
// If the config file does not exist or is empty, it will fall back to the default config which is hardcoded.
// Status is of type ExitX.
func LoadConfig(Filename string, ConfigOut interface{}) (status int, err error) {
	var configData []byte

	// check if the file is non existent or empty
	stats, err := os.Stat(Filename)
	if err != nil && os.IsNotExist(err) || err == nil && stats.Size() == 0 {
		configData = ConfigDefault
	} else if err != nil {
		return ExitErrorConfigAccess, err
	} else if configData, err = ioutil.ReadFile(Filename); err != nil {
		return ExitErrorConfigRead, err
	}

	// parse the config
	err = yaml.Unmarshal(configData, ConfigOut)
	if err != nil {
		return ExitErrorConfigParse, err
	}

	return ExitSuccess, nil
}

// SaveConfig stores the config.
func SaveConfig(Filename string, Config interface{}) (err error) {
	data, err := yaml.Marshal(Config)
	if err != nil {
		return err
	}

	return ioutil.WriteFile(Filename, data, 0666)
}

// SaveConfigs stores the multiple configurations into a single file. They are essentially merged.
// It is the callers responsibility to make sure no field collision ensue.
func SaveConfigs(Filename string, Configs ...interface{}) (err error) {
	var dataOut []byte

	for n, config := range Configs {
		if n > 0 {
			dataOut = append(dataOut, []byte("\n\n")...)
		}

		data, err := yaml.Marshal(config)
		if err != nil {
			return err
		}

		dataOut = append(dataOut, data...)
	}

	return ioutil.WriteFile(Filename, dataOut, 0666)
}

// SaveConfig stores the current runtime config to file. Any foreign settings not present in the Config structure will be deleted.
func (backend *Backend) SaveConfig() {
	if backend.ConfigClient != nil {
		if err := SaveConfigs(backend.ConfigFilename, *backend.Config, backend.ConfigClient); err != nil {
			backend.LogError("SaveConfig", "writing config '%s': %v\n", backend.ConfigFilename, err.Error())
		}
		return
	}

	if err := SaveConfig(backend.ConfigFilename, *backend.Config); err != nil {
		backend.LogError("SaveConfig", "writing config '%s': %v\n", backend.ConfigFilename, err.Error())
	}
}

func (backend *Backend) configUpdateSeedList() {
	// parse the embedded config
	var configD Config
	if err := yaml.Unmarshal(ConfigDefault, &configD); err != nil {
		return
	}

	// check if the seed list needs an update
	if backend.Config.SeedListVersion < configD.SeedListVersion {
		backend.Config.SeedList = configD.SeedList
		backend.Config.SeedListVersion = configD.SeedListVersion
		backend.SaveConfig()
	}
}

// InitLog redirects subsequent log messages into the default log file specified in the configuration
func (backend *Backend) initLog() (err error) {
	// create the directory to the log file if specified
	if directory, _ := path.Split(backend.Config.LogFile); directory != "" {
		os.MkdirAll(directory, os.ModePerm)
	}

	logFile, err := os.OpenFile(backend.Config.LogFile, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0666) // 666 : All uses can read/write
	if err != nil {
		return err
	}
	//defer logFile.Close()	// has to remain open until program closes

	log.SetOutput(logFile)
	log.Printf("---- Peernet Command-Line Client " + Version + " ----\n")

	return nil
}

// Logs an error message.
func (backend *Backend) LogError(function, format string, v ...interface{}) {
	switch backend.Config.LogTarget {
	case 0:
		log.Printf("["+function+"] "+format, v...)

	case 1:
		fmt.Fprintf(backend.Stdout, "["+function+"] "+format, v...)

	case 2:
		log.Printf("["+function+"] "+format, v...)

		fmt.Fprintf(backend.Stdout, "["+function+"] "+format, v...)

	case 3: // None
	}

	backend.Filters.LogError(function, format, v)
}
