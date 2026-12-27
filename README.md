# Peernet Core

The core library which is needed for any Peernet client. It provides connectivity to the network and all basic functions. It is developed according to the Peernet protocol specified in the [whitepaper](https://peernet.org/whitepaper). For details about Peernet see [peernet.org](https://peernet.org/).

## Use

```go
package main

import (
    "fmt"

    "github.com/PeernetOfficial/core"
)

func main() {
  	backend, status, err := core.Init("Your application/1.0", "Config.yaml", nil, nil)
    if status != core.ExitSuccess {
        fmt.Printf("Error %d initializing backend: %s\n", status, err.Error())
        return
    }

    backend.Connect()

    // Use the backend functions for example to search for files or download them.
    // The webapi package exports some high-level functions that can be used directly (without calling the HTTP API).
}
```

## Encryption and Hashing functions

* X25519 and ChaCha20-Poly1305 are used for encrypting and authenticating the packets.
* Ed25519 is used for peer IDs (public keys) and signatures.
* blake3 is used as hashing algorithm for the block hashes.

## Configuration

Peernet follows a "zeroconf" approach, meaning there is no manual configuration required. However, in certain cases such as providing root peers that shall listen on a fixed IP and port, it is desirable to create a config file. See inline documentation in the file [Config Default.yaml](Config%20Default.yaml).

The name of the config file is passed to the function `LoadConfig`. If it does not exist, it will be created with the values from the file `Config Default.yaml`. It uses the YAML format. Any public/private keys in the config are hex encoded. Here are some notable settings:

* `PrivateKey` The users Private Key hex encoded. The users public key is derived from it.
* `Listen` defines IP:Port combinations to listen on. If not specified, it will listen on all IPs. You can specify an IP but port 0 for auto port selection. IPv6 addresses must be in the format "[IPv6]:Port".
* `IPVersion` states the IP versions that the client uses: 0 for IPv4 and IPv6, 4 for IPv4 only, 6 for IPv6 only, see [IP Version](#ip-version).
* `Proxy` is the URL of a SOCKS5 proxy. If set, all packets are sent and received through the proxy, see [Proxy](#proxy).

While a client runs, it holds a lock on the file `[config file].lock`, which it creates next to the config file. A second process that is started with the same config file does not start: `Init` returns the status `ExitErrorLocked`.

Root peer = A peer operated by a known trusted entity. They allow to speed up the network including discovery of peers and data.

### Private Key

The Private Key is required to make any changes to the user's blockchain, including deleting, renaming, and adding files on Peernet, or nuking the blockchain. If the private key is lost, no write access will be possible. Users should always create a secure backup of their private key.

## Connectivity

### Bootstrap Strategy

* Connection to root peers (initial seed list):
  * Immediate contact to all root peers.
  * Phase 1: First 10 minutes. Try every 7 seconds to connect to all root peers until at least 2 peers connected.
  * Phase 2: After that, every 5 minutes contact the root peers that are not in the peer list.
* Local peer discovery via IPv4 Broadcast and IPv6 Multicast:
  * Send out immediately when starting.
  * Phase 1: Resend every 10 seconds until at least 1 peer in the peer list.
  * Phase 2: Every 10 minutes.
* Network adapter changes:
  * Check every 10 seconds for new/removed network interfaces and for new/removed IPs.
  * Automatically listen on any newly detected network interfaces and IPs.
  * Contact the root peers that are not in the peer list and start a routing table refresh in case of a new network interface or IP.
* Kademlia bootstrap:
  * As soon as there are at least 2 peers, keep refreshing buckets every second 3 times.

### Ping

The Ping/Pong commands are used to verify whether connections remain valid. They are only sent in absence of any other commands in the defined timeframe.

A peer is active while it is in the routing table or while a transfer with it is running. Every other peer in the peer list is passive. Pings are sent to active peers only. A passive peer stays in the peer list as long as its packets arrive, and enters the routing table with its next packet once its bucket has a free place.

* Active connections
  * Invalidate if 'Last packet in' was older than 22 seconds ago.
  * Send ping if last ping and 'Last packet in' was earlier than 10 seconds.
* Inactive connections
  * If inactive for 120 seconds, remove the connection.
  * If there are no connections (neither active/inactive) to the peer, remove it.
  * Send ping if last ping was earlier than 10 seconds.

Above limits are constants and can be adjusted in the code via `pingTime`, `connectionInvalidate`, and `connectionRemove`.

### Kademlia

The routing table has a bucket size of 20 and the size of keys 256 bits (the Peer ID). Nodes within buckets are sorted by least recently seen. The number of nodes to contact concurrently in DHT lookups (also known as alpha number) is set to 5. A lookup for a peer ends when the peer answers, when the 5 closest peers known have all answered (beta number), or when no peer is left to ask. A peer that does not answer is not counted among the 5. If responses report different addresses for the peer, each is tried. A request of a lookup for a peer has the limit 5: each peer is asked for the 5 closest peers to the key. A request for closest peers is answered with as many peers as its limit, at most 20. The peers reported are the closest ones of the whole peer list, active and passive, that have an active connection. A lookup for the peers that store a blockchain is a lookup of the Peer ID of the blockchain in DHT A with the limit 20; the same Announcement carries the request in DHT B for the peers that store the blockchain. It ends when the 20 closest peers known have all answered (gamma number), or when no peer is left to ask; the caller may end it earlier. A peer has answered when its last response message arrived.

A lookup for the peers that store a blockchain and a lookup for the peers that announced a keyword also ask one peer of the trust list: a root peer of the peer list, picked at random. It is sent the request with the first requests of the lookup. The peers that it reports, and the peers that they report in turn, are a second path. On the second path the peers not yet asked are asked, the closest first; it ends when the 5 closest peers known on it have all answered (beta number), or when no peer is left to ask on it. A peer that does not answer is not counted among the 5. A peer on both paths is asked once, and its answer counts on both. The lookup ends when both paths have ended. The storing peers and the announcing peers that are reported on the second path are handed to the caller like those of the first. Without a root peer in the peer list the lookup has one path.

A bucket that holds 20 peers takes no new peer. The routing table is refreshed every 5 minutes: a lookup for the own Peer ID, and a lookup for a random ID in every bucket that holds fewer than 20 peers, from the bucket of the farthest peers to the bucket of the closest peer in the routing table.

The swarm of the own blockchain is joined once it has a block: a Join is sent to the 20 closest peers to the own Peer ID that answer a lookup for it, and to the 5 closest peers that answer on the second path of the lookup, to each peer once, the first time after the routing table refresh at startup, then every 12 hours, and after a change of its version or height once the last Join is 10 minutes ago. Its blockchain record states the height as the count of blocks, with COMPLETE_BLOCKS and COMPLETE_FILES. Every file of the file records of the own blockchain is considered as stored, without checking: the caller stores a file in the warehouse before it adds the file record of it, and deletes a published file by deleting its file record. Once the blockchain has no block, a Leave is sent to the peers that a Join was sent to in the last 24 hours.

The swarm of another blockchain is joined for data of it that the user requested: a file that was downloaded, and a blockchain that the user asked for. A Join is sent to the 20 closest peers to the Peer ID of the blockchain that answer a lookup for it, to the 5 closest peers that answer on the second path of the lookup, and to the participants, the peers that the data was received from. The Join is repeated every 12 hours, and after a change of the blocks that the blockchain cache stores of the blockchain, or of the flags of its blockchain record, once the last Join is 10 minutes ago. A participant that is new is sent the Join at once. Its blockchain record states the version and the count of the blocks that the blockchain cache stores of the blockchain, with COMPLETE_BLOCKS if they are the blocks 0 to count − 1, and the version 0 and the count 0 if the peer stores no block of the blockchain. COMPLETE_FILES is set if the warehouse stores, whole, the file of every file record in the blocks stored. Two counts are compared for it, and no block is read: the count of file records in the blocks stored, which the header of the blockchain file holds, and the count of file records of the ledger of the warehouse for the blockchain that are not missing, whose block is stored in the version stored and whose file is stored whole. Blocks without a file record carry the flag. A file that the warehouse stores counts for a file record once it was downloaded for that file record: the same content under two File IDs is two file records. The same record is the one with which the peer reports itself for `B_FIND_BLOCKCHAIN`. The Leave is sent to the peers that a Join was sent to in the last 24 hours. Whether a Join or a Leave is due is checked every minute.

The swarm of a blockchain that a file was downloaded for is joined while the warehouse stores data of the file, also after a start. `FileDownload` stores the file record for the file once the warehouse stores a fragment of it, and with each call for a file that the warehouse stores data of: a file may be downloaded for several file records, of one blockchain or of several. The warehouse keeps the ledger of the files that were downloaded in the file `swarm.json` in its directory, see `AddRecord`: for each file its hash, whether the warehouse stores it whole, and the file records that it was downloaded for, each with the Peer ID of the blockchain, the File ID, the version of the blockchain and the number of the block that holds the file record, and, while the peer is without the file record, the time since which it is missing; the version is then the highest one that the peer learned of. A file is listed as stored whole from the fragment on that completes it, and the value is set from what the warehouse stores at start. The warehouse writes the file whole with each change, to a new file that is flushed to disk and then takes its place, and reads it at start. A warehouse whose `swarm.json` is missing or not decoded starts with a ledger that lists no file; a file that is not decoded is kept as `swarm.json.damaged`. The ledger is set anew at start, before the reasons of the blockchain cache are checked: each block that the cache stores of a blockchain with a file record is read once, and a file that the warehouse stores data of is listed with each file record that has its hash, in the version and the block stored (`RebuildLedger`). A downloaded file whose file record is in no block stored is not listed again: it stays in the warehouse, and is neither deleted nor counted for a swarm. A warehouse that stores no file reads no block. A file is removed from it when it is deleted, and at start if the warehouse stores no data of it. `DeleteFileUnused` deletes what the warehouse stores of a file that no file record names: the ledger lists no file record that it was downloaded for, and the own blockchain has no file record with its hash. `/blockchain/file/delete` of the web API calls it for the file of each file record that it deleted, so a file that was also downloaded for a file record of another blockchain stays, with its file records and the swarm that it is in. The participants are the peers that sent a fragment that is stored; they are kept in memory. The swarm is left once the warehouse stores no file that was downloaded for the blockchain.

A peer keeps no file that it has no file record of. A file record that a file was downloaded for is marked as missing in the ledger once its block is no longer a block of the blockchain: when the owner of the blockchain reports another version of its blockchain in a message, or a height at or below the block; when a block of a higher version is stored in the blockchain cache; and when the lookup before a Join reports the owner with a blockchain record of a higher version. The file records of the blockchain that are missing are then searched for, once: one lookup for the blockchain, then a search for each File ID as `FindFile` does it, with the blocks that the peer stores read first and the blocks that are requested stored in the blockchain cache. A file record that is found with the hash of the file is set to its new version and block and is no longer missing. While a file record is missing, its version in the ledger is the highest version of the blockchain that the peer learned of, and it is found only in a block of that version or of a higher one: a block of a version before, which the peer or another peer may still store, does not bring it back. Neither does one in a version below the version that the owner states in its messages, by the blocks that it stores, or in its blockchain record of the last 24 hours. While a file record is missing, the search runs once more with each higher version of the blockchain that the peer learns of, and once at start. A block that is appended has no search follow. A file record that is missing since 3 days is searched for a last time. If it is not found, it is removed from the ledger, and what the warehouse stores of the file is deleted as `DeleteFileUnused` does it: a file that another file record names stays. A search in which no peer answered the lookup removes nothing: a peer without a connection keeps its files. For the last search the ledger is checked every hour, in memory: no packet is sent while no file record is missing since 3 days. A blockchain that no file is left of has its swarm left and its reason File removed.

The swarm of a blockchain that the user asked for with `Keep` is joined once the blockchain cache stores a block of it, also after a start. The owner of the blockchain is a participant: the blocks are received from it. The swarm is left once the blockchain is no longer kept as asked for, or no block of it is stored.

The blockchain cache stores blocks of the blockchains of other peers while a reason is set for the blockchain. The cache sets the reasons. Each reason has two settings in the config: whether blockchains are kept for it, and the time in hours for which it keeps a blockchain. A time of 0 keeps it without an end.

| Reason    | Settings                                | Set when                                                                                                           | Kept                       |
| --------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | -------------------------- |
| Requested | `CacheRequested`, `CacheRequestedHours` | The client calls `Keep` for a blockchain that the user asked for. `Drop` ends it.                                  | The copy of the blockchain |
| Neighbour | `CacheNeighbour`, `CacheNeighbourHours` | A peer reports its blockchain, and this peer is among the 20 closest peers to it, out of the peers that it knows. | The copy of the blockchain |
| Met       | `CacheMet`, `CacheMetHours`             | A peer reports its blockchain.                                                                                     | The copy of the blockchain |
| URI       | `CacheURI`, `CacheURIHours`             | `FindFile` requests a block from another peer and stores it.                                                       | The blocks that are stored |
| Keyword   | `CacheKeyword`, `CacheKeywordHours`     | `FindFiles` requests a block from another peer and stores it.                                                      | The blocks that are stored |
| File      |                                         | `FileDownload` stores the file record for a file.                                                                  | The blocks that are stored |

A peer reports the version and height of its blockchain in each Announcement, Response and Local Discovery message. Neighbour and Met are set at once when the version or height changed, and every 10 minutes otherwise. A reason ends the time of its setting after it was last set. Neighbour ends 24 hours after it was last set, and 24 hours later for each 24 hours that the blockchain has been kept for it, at most the time of its setting. The settings are read whenever a reason is checked: a change of a time holds for the reasons that are stored. A reason that is switched off is no longer set, and the ones that are stored end by their time. File has no settings and no end: it keeps the blocks that are stored of a blockchain, among them the ones that `FindFile` requested to find the file record, while the warehouse stores a file that was downloaded for the blockchain. It is removed when the reasons that have ended are removed, at start and every hour. With `CacheURI` switched off, `FindFile` stores no block of a blockchain that no reason is set for: the blocks that it requested for the first file of a blockchain are not stored, and File keeps the blocks that are requested for a URI from then on.

For the copy of a blockchain the cache downloads its blocks from block 0 on from the owner; `Keep` looks up an owner that is not in the peer list. A block is stored if its owner signed it. It is checked against the blocks next to it that are stored: it contains the hash of the block before it, and the block after it contains its hash. The blocks stored are indexed for the local search, and they are deleted when the last reason has ended.

Each blockchain is stored in one blockchain file, named by the public key of its owner, see the package `blockchainfile`: the blockchain of the user in the directory of the setting `BlockchainMain`, and each blockchain of the blockchain cache in the directory of the setting `BlockchainGlobal`. The cache takes the blockchain files of its directory and of its sub directories at start, and creates the file of a new blockchain in the directory. A file of the cache holds the reasons for which the blockchain is kept, up to 8; a file without a reason is deleted. The settings `CacheMaxBlockchainSize` and `CacheMaxSize` limit the size of the files: a block is taken while there is room for a block of the maximum size and a header, 33,792 bytes. A file that is marked as permanent is kept without a reason and without an end, and its blockchain is downloaded as for a reason that asks for the copy. The file of the blockchain of the user carries that mark. Each write to the blockchain of the user is flushed to disk. The files of the cache are flushed to disk every 5 minutes; a block that is lost before that is downloaded again.

A peer answers a request in DHT B with itself, and answers Get Block and requests for stored data, for every block that the cache stores.

The valid blockchain record of a Join that is received is kept as listing in memory for 24 hours after its time. A Leave of the same peer removes it, unless the time of the Leave is earlier than the time of the record. A Join or a Leave that arrives in a Relay message is ignored.

A request for stored data is answered with the version of the blockchain that the peer stores, the blocks of the requested block ranges that it stores, and for each file range, which is a file hash with a byte range of the file, the byte ranges that the warehouse stores within it: of the whole file, or of its fragments. The answer is one packet of at most 1232 bytes; one that does not fit ends early and sets MORE, and it is complete up to the last block it lists and, in its last file entry, up to the end of the last byte range. A peer that stores no block of the blockchain and no data of the requested files answers Not available. `SwarmRequestStored` sends the request to a peer and returns what the peer stores. It sends a further request for what does not fit into one request of 1232 bytes and while the answer sets MORE, at most 256 requests, and waits 10 seconds for each answer. After an answer with MORE the next request names the remainder of the last file range first, from behind the last byte range listed, so a file of any number of byte ranges is listed in full. To a peer that is reached via a relay, the request and the answer are sent in Relay messages of at most 1232 bytes.

A Transfer request is answered with the file data that the warehouse stores from the offset of the request on without a gap, at most the limit, and with Not available if it stores no file data at that offset. The warehouse stores a file whole or in fragments of 262,144 bytes, of which the last one may be shorter. A fragment is written with `WriteFragment`, in any order, and is checked before it is stored: against the hash tree of the file, or against the file hash if the file is one fragment. The hash tree of a file that is stored whole is computed from its data. The one of a file that is stored in fragments is received from another peer and written with `WriteHashTree`, which checks each node against the file hash. A fragment that is stored is reported and served to other peers, and once the fragments cover the file, the file is stored whole, also while a transfer reads its fragments: they are read in pieces of a fragment, and the rest is read from the file stored whole. The warehouse stores one size for a file: a fragment or a node that is written with another size of the file is refused with `StatusErrorFileSize`, until `DeleteFragments` deletes what is stored of a file that is not stored whole.

A request for the hash tree of a file is answered with the encoded hash tree from the offset of the request on, at most the limit, by a peer that stores the whole hash tree, and with Not available otherwise. `HashTreeDownload` requests the hash tree of a file from a peer and stores it in the warehouse: it requests the bytes that follow the ones stored, and checks each node against the file hash as it arrives.

`FileDownload` downloads the file of a file record into the warehouse from several peers at the same time, given the file record as `FindFile` returned it, with the version of the blockchain and the number of the block that holds it. The peers are those that a lookup for the blockchain reports, and the peers that the caller names, which are asked first. A peer that the lookup reports and that is not in the peer list is looked up first. Each peer is asked which byte ranges of the file it stores. The hash tree is requested first, then the last fragment of the file, each from one peer at a time: a last fragment is valid only with the file size of the file record, and until it is stored nothing but the hash tree is stored of the file. The other fragments are then requested in as many transfers at the same time as the caller states, each with another peer. A transfer requests the longest row of fragments that follow each other, are missing and are stored by the peer: from its first fragment on, or from its middle on if another transfer reads the fragment before the row. It ends at a fragment that is stored or that another transfer reads. A peer that sends a node or a fragment that is not valid, or whose transfer ends without data that was stored, is not requested again by that call. A peer whose transfer ends after data of it was stored waits for a transfer again. The peers that wait are requested in this order: first the peers that were not requested yet, then the peers that finished a fragment, the one whose last fragment took the shortest time first, then the peers that were requested and finished none. Each 262,144 bytes of the hash tree and the end of the hash tree count as a fragment for it. A transfer is slow once the fragment that it reads has taken longer than 30 seconds, which is a rate below 8.7 KB/s for a fragment of 262,144 bytes. A transfer that is slow is ended if a peer that waits stores that fragment and is the better bet: it was not requested yet, or its last fragment took less than half of the time that the transfer has spent on its fragment. That peer is then requested for the fragment and the fragments that follow it. The peer of the transfer that was ended waits for a transfer again, also if no data of the transfer was stored. It is requested with the peers that finished none, and is the better bet again once it has finished a fragment. A transfer that is slow continues while no such peer waits. A transfer for the hash tree is slow once 262,144 bytes of the hash tree, or its end, have taken longer than 30 seconds: each peer that waits stores the hash tree, and is requested for the nodes that follow the ones stored. The download returns once the warehouse stores the file whole; the fragments stored are kept, and a further call continues. It returns `ErrFileDownloadRecord` if no peer that stores data of the file sent a hash tree and a last fragment that are valid: the file record states another size than the file has, or the peers sent other data. What the warehouse stores of the file with another file size is deleted, unless it is the whole file or includes its last fragment: that size is proven, and `ErrFileDownloadSize` is returned.

`ParseURI` parses a `peer://` URI, and `String` writes one: the Peer ID alone, format 0 with the File ID, and format 1 with folder and file name. The scheme, the Peer ID and the File ID are read in upper or lower case, and the Peer ID and the File ID are written in lower case. Each folder and the file name are percent-encoded. A Peer ID alone, without the scheme, is read as the URI of the peer. A format indicator other than 0 and 1 returns `ErrURIFormat`.

`FindFile` finds the file record that a URI names, and returns it with the version of the blockchain and the number of the block that holds it. It is searched for in the blocks that the peer stores, which are its own blockchain or the blocks that the blockchain cache stores of the blockchain, and then in the blocks of the peers that a lookup for the blockchain reports. Each of those peers is asked which blocks it stores; one that is not in the peer list is looked up first. The search runs in the highest version of the blockchain that a peer stores a block of, and in the version below it if no peer sends a block of that version. The blocks that the peer does not store itself are requested with Get Block. Each block is checked: it is signed by the publisher, is of that version and has the block number that is read. A peer that does not send a block that it stores is not requested again. A block that is requested is stored in the blockchain cache if the setting `CacheURI` is on, so the same URI is then found in the blocks stored. A File ID of UUID version 7 is searched for by its time, with a binary search over the blocks that are stored: the first block that may hold a File ID of that time is read, and the blocks after it up to one that holds a later time. The search relies on the File IDs of a blockchain being in the order of their time: `AddFiles` sets them, and `ReplaceFiles`, which is the update of a file, replaces a file record where it is, in its block and with its date, so a file that got another name is found by its File ID as before. A File ID of another version is searched for in each block that is stored, from block 0 upwards. Folder and file name are searched for from block 0 upwards in the blocks that follow each other without a gap, and are compared without regard to case. The search ends at the first file record that the path names: one with the folder and the file name of the path is the file record that the URI names, and one in the folder of the path, or in a folder below it, makes it the URI of a folder. A path that ends in `/` names a folder only. `FindFile` returns `ErrFindFileNotFound` if each block that the search needs was read and none has such a file record, and `ErrFindFileUnavailable` if a block that it needs was not read: no peer was found that stores it, or none of them sent it.

A request in DHT B for the peers that store a blockchain is answered with as many storing peers as its limit, at most 20; a lookup for a blockchain requests 5 from each peer. The storing peers are the peer itself if the blockchain is its own and has a block, and listed peers, picked at random among the listings whose blockchain record is at most 13 hours old, then at random among the other listings.

Keywords of the own blockchain are announced in DHT C. The keywords are those of the names of the 100 newest file records, of each name its 5 longest ones (`protocol.Keywords` returns the keywords of a text, with the Unicode data of version 17.0.0). The keyword record of a keyword lists the highest block numbers of the blocks that contain it, at most 5. To announce a keyword, its key is looked up in DHT A with the limit 20 (delta number), and a store request is sent to the 20 closest peers that answered and are in the peer list, and to the 5 closest peers that answered on the second path of the lookup, to each peer once. Which keywords are due is checked every minute, the first time after the routing table refresh at startup. They are announced one after the other: a keyword the first time, then every 12 hours, and after a change of its version or block numbers once its last announce is 10 minutes ago.

A valid keyword record that is received is kept as keyword listing in memory for 24 hours after its time, at most 512 per key and for at most 250 keys. A store request that arrives in a Traverse or Relay message is ignored. A request in DHT C for the peers that announced a keyword is answered with as many announcing peers as its limit. The announcing peers are the peer itself if it announces the keyword, and listed peers, picked at random among the keyword listings whose keyword record is at most 13 hours old, then at random among the other keyword listings. A lookup for the peers that announced a keyword (`FindKeyword`) is a lookup of the key of the keyword in DHT A with the limit 20; the same Announcement carries the request in DHT C with the limit that the caller gives, 1 to 255. It ends when the 20 closest peers known have all answered, or when no peer is left to ask; the caller may end it earlier.

`FindFiles` finds the file records whose names have every keyword of a text, and hands each one over with the version of the blockchain and the number of the block that holds it, as `FileDownload` takes them. The keywords of the text are looked up with `FindKeyword`, each lookup with the limit 20. Of a text with more than 5 keywords the 5 longest are looked up, and of keywords of the same length the one that comes first in the text. A peer that is reported for one of them is read: the blocks that its keyword records name, of every keyword that it is reported for. A peer announces the 5 longest keywords of a name only, so a peer is read without being reported for every keyword. A peer that several peers report for a keyword counts once, with its keyword record of the latest time. The peer itself counts as an announcing peer of the keywords that it announces, which are read from its blockchain when the search starts. The blocks are read as the peers are reported: a block that the peer stores from its own blockchain or the blockchain cache, and the other ones with Get Block from the announcing peer, which is looked up first if it is not in the peer list. Blocks are requested from at most 100 peers in one search, in the order they are reported. A request holds one of 5 places until it ends, at most for a second: the request to a peer that takes longer runs on, and the next peer is requested. Each block is checked: it is signed by the owner of the blockchain, is of the version and has the block number that the keyword record names. A block that the announcing peer does not send is not read. A block that is requested is stored in the blockchain cache if the setting `CacheKeyword` is on. A file record is handed over once. The search ends when the lookups have ended and the blocks are read; the caller may end it earlier. A text without a keyword returns `ErrFindFilesKeyword`.

### Timeouts

* The default reply timeout (round-trip time) is 20 seconds set in `ReplyTimeout`. This applies to Response and Pong messages. The RTT timeout implies an average minimum connection speed between peers of about 6.4 KB/s for files of 64 KB size.
* A transfer of a file or of blocks ends when no lite packet of it was received for 30 seconds (`transferTimeout`). The peer that requests a transfer waits 10 seconds for the first lite packet (`transferTimeoutFirst`).

### MTU

The default MTU is set to 1280 bytes (see `internetSafeMTU` constant). This value (and by extension the lower values `TransferMaxEmbedSizeLite` for the transfer of files and blocks, and `TransferMaxEmbedSizeLiteRelay` for a transfer via a relay) is chosen for safe transfer, not for highest performance. Different environments (IPv4, IPv6, Ethernet, Internet) have different smallest and common supported MTUs. MTU negotiation or detection is currently not implemented.

### Network Listen

Unless specified in the config via `Listen`, it will listen on all network adapters. The default port is 112, but that may be randomized in the future.

* Traffic between link-local unicast IPs and non link-local IPs is not allowed.
* UPnP is supported on IPv4 only for now.

### IP Version

With the setting `IPVersion`, a client uses one IP version: 4 for IPv4 only, 6 for IPv6 only. With the default 0 it uses IPv4 and IPv6.

* With 4, the client listens on IPv4 addresses only, sends packets to IPv4 addresses only and reports the feature IPv4_LISTEN without IPv6_LISTEN. Other peers then answer with IPv4 addresses only. With 6, the same holds for IPv6.
* An address of the setting `Listen` of the other IP version is logged and skipped.
* Local peer discovery uses IPv4 Broadcast with 4 and IPv6 Multicast with 6.
* For any other value, `Init` returns the status `ExitErrorConfigParse`.

### Proxy

With the setting `Proxy`, a client sends and receives all packets through a SOCKS5 proxy. Other peers see the IP address of the proxy in place of the IP address of the client. The value is a URL in the form `socks5://[user:password@]host:port`, where `host` is an IP address or a host name. A host name is resolved by the operating system, not through the proxy, at start and each time the client connects to the proxy again. The proxy must support UDP: the UDP ASSOCIATE command of [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928).

* The proxy is the only path. The UDP socket to the proxy is the only socket that the client opens for packets. Local peer discovery, UPnP and the check for network adapter changes are switched off, and the settings `Listen`, `EnableUPnP` and `PortForward` are without effect.
* At start, `Init` returns the status `ExitErrorProxy` if the proxy is unreachable, rejects the username and password, or refuses the UDP ASSOCIATE request. A value that is not such a URL returns `ExitErrorConfigParse`.
* If the connection to the proxy ends while the client runs, sending fails and the client is offline. It connects to the proxy again every 10 seconds (`proxyRetry`). With the new connection it contacts the root peers that are not in the peer list and starts a routing table refresh.
* To other peers, the client is a peer behind a NAT. It reports the features IPv4_LISTEN and IPv6_LISTEN, the local port of its socket to the proxy as internal port, and no external port.
* The setting `IPVersion` holds for the proxy as well. A proxy that relays to IPv4 addresses only is used with `IPVersion: 4`: SOCKS5 has no request that tells which address types a proxy relays to.
* The proxy sees the IP address of the client and the addresses of the peers that the client exchanges packets with. Between the client and the proxy, these addresses and the username and password are sent in clear text, as SOCKS5 defines it. The packets themselves are encrypted as on a direct path.

## Contributing

Please note that by contributing code, documentation, ideas, snippets, or any other intellectual property you agree that you have all the necessary rights and you agree that we, Kleissner Ventures Ltd, may use it for any purpose, without compensation or attribution.

&copy; 2021-2026 Kleissner Ventures Ltd
