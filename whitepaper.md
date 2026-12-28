# Peernet Whitepaper

*A decentralized internet.*

Version 0.11 — 2026-12-07

**Abstract:** Peernet is a new peer-to-peer network for sharing and discovering files. Peernet is neutral and data agnostic. The network is fully controlled and owned by its users. Data is shared freely.

## Introduction

Peernet is a public peer-to-peer network. Each user holds their private key which gives them full control over their data. This private key manages the user's personal blockchain which stores metadata of shared files and folders, as well as the user's +1s and follows. Users may publish, share, and remove their data at their discretion. Content is not tied to a single host: peers that follow a peer may mirror its blockchain and files, so the data stays available while any of them is online.

The network is organized in a Kademlia-like fashion. The Peer ID is the user's public key (Ed25519 is used). The distance between two peers is measured as XOR of their Peer IDs. Three Distributed Hash Tables (DHTs) are used: DHT A to discover peers, DHT B to discover who stores a blockchain, DHT C to discover whose blockchain contains a keyword. There is no central authority; each peer makes its own decisions on the extent to rely on and trust other peers.

At any time, the user is in control of what data they publish and what data they consume.

## Terminology

| Term                   | Definition                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client                 | A software program that participates in Peernet.                                                                                                                                                                                                                                                                                                                                                        |
| Decentralized Internet | In this phrase, "internet" refers to application-level services recognized by a typical user. Peernet connects over the internet as well as LANs.                                                                                                                                                                                                                                                       |
| Root Peer              | A peer operated by a known trusted entity. A root peer must be reachable directly by any peer. It has a public IP address and port that are not translated (no NAT, no port forwarding). Root peers are used for bootstrapping. The chain of trust is established by hard coding such peers into the client. Users may choose to remove those peers from the trust list and add their own curated list. |
| User                   | Human.                                                                                                                                                                                                                                                                                                                                                                                                  |
| Peer                   | An endpoint participating in the peer-to-peer network.                                                                                                                                                                                                                                                                                                                                                  |
| Peer ID                | The peer's Ed25519 public key. It identifies the peer and is the root of its blockchain.                                                                                                                                                                                                                                                                                                                |
| DHT A                  | The peer discovery DHT. Keyed by Peer ID, which is the peer's position in it; resolves a Peer ID to the peer's addresses. It serves no other purpose.                                                                                                                                                                                                                                                   |
| DHT B                  | The data storage DHT. Keyed by the Peer ID of a blockchain; resolves it to the peers that store data of it.                                                                                                                                                                                                                                                                                             |
| DHT C                  | The keyword DHT. Keyed by the key of a keyword; resolves it to the peers whose blockchain contains the keyword.                                                                                                                                                                                                                                                                                         |
| Swarm                  | The peers that store data of one blockchain: its blocks, the files of its file records, or parts of them. A peer joins a swarm with a Join message and is then a participant.                                                                                                                                                                                                                           |
| Fragment               | A part of a file of 262,144 bytes that is checked on its own against the hash tree of the file. The last fragment of a file may be shorter.                                                                                                                                                                                                                                                             |
| +1                     | A signed reference in the user's blockchain to a specific piece of content (publisher key and File ID) marking it as valuable.                                                                                                                                                                                                                                                                          |
| Follow                 | A signed reference in the user's blockchain to another peer, marking that peer's blockchain as one the user tracks.                                                                                                                                                                                                                                                                                     |
| Bootstrapping          | The process of discovering the initial set of peers to connect to the network.                                                                                                                                                                                                                                                                                                                          |
| Message                | A packet sent from one peer to another.                                                                                                                                                                                                                                                                                                                                                                 |
| Offset and Size        | In bytes unless otherwise specified.                                                                                                                                                                                                                                                                                                                                                                    |
| Byte Order             | Integers are encoded little-endian.                                                                                                                                                                                                                                                                                                                                                                     |

## Trust

Trust is decided by each peer. The protocol defines the trust signals, not their evaluation.

Root peers are trusted by default; the user may remove them from the trust list and add their own. Follow and +1 are signed records in the user's blockchain: a peer the user follows, or whose data the user has given a +1, is trusted by that user. A peer may record a blacklist entry in its blockchain marking another peer as spam. Since all blockchains are public via DHT B, any peer may read other peers' follows, +1s and blacklist entries and use them as input for its own trust decisions.

## Neutrality

Peernet is neutral and data agnostic. The protocol transports and stores whatever data its users publish, in the same way that TCP/IP or HTTP carry any payload; the protocol does not inspect, classify, rank, promote or restrict data, and has no knowledge of its meaning.

Each user holds the private key that allows the user to extend their own blockchain – including deleting data by publishing a new version of the blockchain without it. The private key is the identity: there is no recovery mechanism, and a lost key means a lost identity and blockchain. Data is published by the user, under the user's key and by the user's decision; no other party can alter or remove it. Only the private key holder can remove data from their blockchain; a request to remove data, including a legal demand, can therefore be fulfilled by the key holder alone.

Which data a peer stores, mirrors, or displays is decided by that peer. Users may use content blacklists, peer blacklists and trust lists; their use is the user's decision.

## Protocol

Peernet only uses UDP. The default port for exchanging packets is 'p' (112). If the default port is unavailable, a random port may be used. File data, hash trees and blocks are transferred with the Peernet Data Transfer protocol (PDT).

Peers are identified via their Ed25519 public key (= Peer ID). At the same time, it is the root of the peers' blockchain. This allows anyone to verify the blockchain of that peer, and to send it a packet that only that peer can read. Blockchains are versioned, and if a newer version appears, the old one must be deleted. This allows a blockchain to be rebuilt.

The client software is identified via a User Agent which must include the software name and version number. Peers may have multiple IP addresses assigned at the same time. Public and private IPs are supported and IPv4/IPv6 dual stack is supported.

A peer shares an address of another peer only if it observed the address itself on a direct connection to that peer.

A local address is a private address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7), a link-local address (169.254.0.0/16, fe80::/10) or a loopback address (127.0.0.0/8, ::1). A connection is local if the remote peer's address is a local address.

A peer shares the local address of another peer only over a local connection, and uses a local address it receives only if it arrived over a local connection. A link-local or loopback address of another peer is never shared, and is ignored when received. This applies to peer records in the Response message and to the addresses in the Traverse message. Where a local address may be shared, it is shared in preference to a public one, and the message carrying it is sent over that local connection.

An address in 100.64.0.0/10 (the shared address space of carrier-grade NAT, RFC 6598) is neither a local nor a public address. A connection from it is not a local connection, and the address of another peer in this range is never shared and is ignored when received.

Routing of peers is based on Kademlia. Neighbors are discovered using the XOR distance between Peer IDs. Each peer keeps a routing table of 256 buckets, one for each bit of the Peer ID. Another peer belongs to the bucket of the first bit in which its Peer ID differs from the Peer ID of the peer that keeps the table. A bucket holds at most 20 peers (k = 20).

Any peer may store data of any blockchain: any of its blocks, any file of its file records, and any fragment of a file. A peer that stores data of a blockchain may join the swarm of that blockchain. It joins by sending a Join message to the γ peers closest to the Peer ID of the blockchain (γ = 20), and repeats it every 12 hours. It may send the Join message to other participants as well. A peer that no longer stores data of the blockchain leaves the swarm by sending a Leave message to the peers it sent the Join message to. A peer that maintains a listing removes it when it receives the Leave message, and 24 hours after the time in its blockchain record.

The participants of a swarm are found by a lookup of the Peer ID of the blockchain in DHT A with the limit γ, and by B_FIND_BLOCKCHAIN requests for it to the peers of that lookup. Both requests may be sent in the same Announcement. The lookup ends when the γ closest peers known have all answered, or when no peer is left to ask. A peer that does not answer is not counted among the γ. The peer that searches may end the lookup earlier. A B_FIND_BLOCKCHAIN request may also be sent to a participant.

A peer may announce keywords of its blockchain in DHT C. It announces a keyword by sending a C_STORE_KEYWORD request to the δ peers closest to the key of the keyword (δ = 20), and repeats it every 12 hours. A peer that maintains a keyword record removes it 24 hours after the time in the record.

The peers that announced a keyword are found by a lookup of the key of the keyword in DHT A with the limit δ, and by C_FIND_KEYWORD requests for it to the peers of that lookup. Both requests may be sent in the same Announcement. The lookup ends when the δ closest peers known have all answered, or when no peer is left to ask. A peer that does not answer is not counted among the δ. The peer that searches may end the lookup earlier.

The lookup for the participants of a swarm and the lookup for the peers that announced a keyword also ask one peer of the trust list. The peers in its response, and the peers that they report in turn, are a second path. On the second path the peers not yet asked are asked, the closest first. It ends when the β closest peers known on it have all answered, or when no peer is left to ask on it. A peer that does not answer is not counted among the β. A peer on both paths is asked once. The lookup ends when both paths have ended. A Join message and a C_STORE_KEYWORD request are also sent to the β closest peers of the second path.

A file is found through the blockchain it is published in: the peers that store the file are among the participants of the swarm of that blockchain. Which blocks and files a participant stores is requested from it with the Swarm message. Peers maintaining DHT B may randomly verify that the listed peers are alive and store data of the blockchain.

### Packet Structure

Each UDP command packet has the following structure (see table below). The packet is encrypted and authenticated with a key that only the sender and the receiver can derive: each derives it from its own private key and the Peer ID of the other. There is no handshake and no session; any packet can be the first one between two peers. The scheme provides four properties:

1. Only the sender and the receiver can read the command, the sequence and the payload of a packet.
2. Traffic carries no plaintext structure and appears as random data; a packet cannot be classified by its content.
3. A packet is bound to one receiver. It cannot be redirected to or replayed against a different peer, since that peer derives a different key and fails to decrypt it.
4. It protects against impersonation and tampering: the receiver accepts a packet only if it was created with the private key of the sender's Peer ID, and any modification invalidates the authentication tag.

Packets contain a random amount of garbage appended to the payload to prevent fingerprinting based on packet size.

| Offset | Size | Info                                     | Encrypted (ChaCha20, key = receiver ID) | Encrypted and authenticated (ChaCha20-Poly1305, packet key) |
| :----: | :--: | ---------------------------------------- | :-------------------------------------: | :---------------------------------------------------------: |
|   0    |  12  | Nonce                                    |                                         |                                                             |
|   12   |  32  | Sender's public key (= sender's Peer ID) |                    ✓                    |                                                             |
|   44   |  1   | Protocol version = 0                     |                                         |                              ✓                              |
|   45   |  1   | Command                                  |                                         |                              ✓                              |
|   46   |  4   | Sequence                                 |                                         |                              ✓                              |
|   50   |  2   | Size of payload data                     |                                         |                              ✓                              |
|   52   |  ?   | Payload                                  |                                         |                              ✓                              |
|        |  ?   | Randomized garbage                       |                                         |                              ✓                              |
|        |  16  | Authentication tag (Poly1305)            |                                         |                                                             |

The packet key is derived from a key agreement between the sender and the receiver. Peer IDs are Ed25519 keys and are converted to X25519 keys (RFC 7748) for it: the public key is u = (1 + y) / (1 − y) mod 2^255 − 19, where y is the y-coordinate encoded in the Peer ID; the private key is the first 32 bytes of the SHA-512 hash of the 32-byte Ed25519 private key, as in the key generation of RFC 8032. The shared secret is the X25519 function of the peer's own private key and the public key of the other peer. The packet key is the blake3 hash of the shared secret followed by the sender's Peer ID and the receiver's Peer ID. Both peers derive the same packet key; the two directions between two peers use different packet keys. A packet is dropped if the sender's public key is not a valid Ed25519 public key or if the shared secret is all zero.

The nonce is 12 random bytes from a cryptographically secure random generator, generated for every packet. The sender's public key is encrypted with ChaCha20 (RFC 8439, initial block counter 0) using the receiver's Peer ID as key and the nonce. The fields from the protocol version to the randomized garbage are encrypted and authenticated with ChaCha20-Poly1305 (RFC 8439) using the packet key and the same nonce, with no additional authenticated data; the authentication tag is appended. The receiver decrypts the sender's public key with its own Peer ID, derives the packet key and verifies the authentication tag. A packet whose authentication tag does not verify is dropped.

Messages that are responses to a request must use the same sequence number. It allows to filter out unsolicited responses and protect against replay and poisoning attacks. Messages like Response that potentially return multiple replies have a flag SEQUENCE_LAST that indicates the last reply in the sequence. Single reply messages like Pong do not need such a flag.

The sender's Peer ID is not confidential: it is readable with the receiver's Peer ID, and Peer IDs are public by design. The size and the timing of a packet are visible. The packet key between two peers does not change; there are no session keys. A packet proves its sender to the receiver, not to a third party.

The scheme is versioned. Since the protocol version field is inside the encrypted part of the packet, a receiver cannot determine the version before decoding. Receivers therefore decode by trial: a packet is first decoded with the scheme defined here; if the authentication tag does not verify, the receiver tries any newer scheme it supports, in order. Every scheme must include an authentication check (such as the authentication tag) so that a wrong decoding is reliably rejected.

The target packet size shall, where possible, not exceed 508 bytes to prevent fragmentation and increase delivery probability: every IPv4 host accepts a datagram of 576 bytes, less the maximum IP header (60) and the UDP header (8). The next limit that should not be exceeded is 1232 bytes: the IPv6 minimum MTU (maximum transmission unit) of 1280 bytes, less the IPv6 header (40) and the UDP header (8). The hard cap is 65507 bytes, the largest UDP payload over IPv4.

The following commands exist. Responses may only be sent after receiving a corresponding request.

|  #  | Name            | Info                                                                                                                                                                                                      |
| :-: | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|  0  | Announcement    | Message to a new peer to inform about self and to request information. Carries DHT A requests (find peers), DHT B requests (find who stores a blockchain) and DHT C requests (find or announce keywords). |
|  1  | Response        | Response to the announcement. Carries DHT A, DHT B and DHT C results.                                                                                                                                     |
|  2  | Ping            | Keep-alive message (no payload).                                                                                                                                                                          |
|  3  | Pong            | Response to ping (no payload).                                                                                                                                                                            |
|  4  | Local Discovery | Local discovery.                                                                                                                                                                                          |
|  5  | Traverse        | Help establish the initial connection between 2 remote peers.                                                                                                                                             |
|  6  | Relay           | Relay packets between 2 peers that cannot establish a direct connection.                                                                                                                                  |
|  7  | Get Block       | Request blocks for specified blockchain.                                                                                                                                                                  |
|  8  | Transfer        | Start file transfer.                                                                                                                                                                                      |
|  9  | Swarm           | Join or leave the swarm of a blockchain, and request which blocks and files a peer stores.                                                                                                                |
| 10  | Search          | Search for files.                                                                                                                                                                                         |

### Announcement

The announcement (command 0) is used for multiple purposes: initial connectivity (bootstrapping), (unsolicited) announcement of self, requesting peers close to a key (DHT A), requesting who stores a blockchain (DHT B), requesting who announced a keyword (DHT C), and announcing keywords (DHT C). The request records are optional; an announcement without requests only announces the sender. It is up to the receiver whether to add the sender into its peer table, and whether to respond to some or all of the requests.

| Offset |  Size  | Info                                                                                                                                                                                                 |
| :----: | :----: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   0    | 4 bits | Protocol version support. Might be a higher number than used for sending this packet.                                                                                                                |
|  0.5   | 4 bits | For future use.                                                                                                                                                                                      |
|   1    |   1    | Feature bit array. Informs about what the sender supports. See below.                                                                                                                                |
|   2    |   8    | Sender's blockchain version. Any stored previous versions must be deleted, and the blocks must be requested again.                                                                                   |
|   10   |   8    | Sender's blockchain height.                                                                                                                                                                          |
|   18   |   2    | Sender's internal listening port                                                                                                                                                                     |
|   20   |   2    | Sender's external listening port, if known                                                                                                                                                           |
|   22   |   1    | Size of User Agent in bytes. Max 255.                                                                                                                                                                |
|   23   |   ?    | User Agent in the format "Software/Version number". Required in the initial announcement/bootstrap. Example: "Test Client/1.0". UTF-8 encoded. Must not contain null bytes. Max length is 255 bytes. |
|   ?    |   1    | Count of records that follow (7 bits). Bit 7 is the SEQUENCE_LAST flag: in a response it indicates that no further response messages follow for the announcement; in an announcement the bit is 0.   |
|   ?    |   ?    | Records. See below. Request records in the announcement, response records in the response.                                                                                                           |

Feature bit array:

| Bit | Feature     | Info                                              |
| :-: | ----------- | ------------------------------------------------- |
|  0  | IPv4_LISTEN | Sender listens on IPv4                            |
|  1  | IPv6_LISTEN | Sender listens on IPv6                            |
|  2  | RELAY_FILE  | Sender forwards Relay messages with the FILE flag |

Each record has the below format. The type identifies the structure of the data. A receiver skips a record of an unknown type using its size and processes the remaining records.

| Offset | Size | Info             |
| :----: | :--: | ---------------- |
|   0    |  1   | Type             |
|   1    |  2   | Size of the data |
|   3    |  ?   | Data             |

Request types:

| Type | Name              | DHT | Request data            | Info                                                    |
| :--: | ----------------- | :-: | ----------------------- | ------------------------------------------------------- |
|  0   | A_FIND_SELF       |  A  | Limit                   | Request closest peers to the sender                     |
|  1   | A_FIND_PEER       |  A  | Limit, list of keys     | Request closest peers to each key                       |
|  2   | B_FIND_BLOCKCHAIN |  B  | Limit, list of keys     | Request peers that store the blockchain of each Peer ID |
|  3   | C_FIND_KEYWORD    |  C  | Limit, list of keys     | Request peers that announced the keyword of each key    |
|  4   | C_STORE_KEYWORD   |  C  | List of keyword records | Sender announces the listed keywords                    |

Limit and list of keys (A_FIND_SELF, A_FIND_PEER, B_FIND_BLOCKCHAIN, C_FIND_KEYWORD). The limit is the number of peer records requested per key: peers close to the key in DHT A, peers that store the blockchain in DHT B, peers that announced the keyword in DHT C. A_FIND_SELF has the limit only. The number of keys follows from the size of the request data. A request with the limit 0 is not answered. A key is a Peer ID or the key of a keyword.

|   Offset    | Size | Info  |
| :---------: | :--: | ----- |
|      0      |  1   | Limit |
| 1 + 32 \* n |  32  | Key   |

List of keyword records (C_STORE_KEYWORD). The records follow one another; the size of each follows from its count of block numbers.

| Offset |  Size  | Info                                                                                                  |
| :----: | :----: | ----------------------------------------------------------------------------------------------------- |
|   0    |   32   | Key of the keyword                                                                                    |
|   32   |   8    | Blockchain version of the sender                                                                      |
|   40   |   4    | Time of the record, Unix time in seconds, UTC                                                         |
|   44   |   1    | Bits 0–2: count of block numbers that follow, 1 to 5. Bits 3–7 are 0 and are ignored by the receiver. |
|   45   | 8 \* n | Block numbers                                                                                         |
|   ?    |   64   | Signature by the sender                                                                               |

The block numbers are blocks of the sender's blockchain that contain the keyword. A keyword record with fewer than 5 block numbers lists every block that contains the keyword. The signature is computed over the ASCII text `C_STORE_KEYWORD` followed by the key, the version, the time, the count byte and the block numbers. A keyword record is valid if its signature verifies against the Peer ID of the peer that announced it, its count is 1 to 5, and its time is at most 24 hours in the past and at most 1 hour in the future. A keyword record that is not valid is ignored.

The store request (C_STORE_KEYWORD) informs other peers that the sender's blockchain contains the listed keywords. Receivers may choose to maintain the keyword records in DHT C to inform others when requested (via C_FIND_KEYWORD). A keyword record replaces an earlier one of the same sender for the same key. The receiver may verify a keyword record by requesting a block it lists.

A store request is sent over a direct connection to the receiver. A receiver that maintains the information keeps the addresses of its direct connections to the sender at that time, and shares the sender with them. A store request that arrives in a Traverse or Relay message is ignored.

### Response

The response has the same format as the announcement. Its records are response records. A request with multiple keys is answered with one response record per key. Multiple response messages may be sent for a single announcement; the last one sets the SEQUENCE_LAST flag. A request that the receiver chooses not to answer has no response record.

Response types:

| Type | Name                  | Answers           | Info                                       |
| :--: | --------------------- | ----------------- | ------------------------------------------ |
|  0   | A_RESPONSE_SELF       | A_FIND_SELF       | Peers close to the sender                  |
|  1   | A_RESPONSE_PEER       | A_FIND_PEER       | Peers close to the requested key           |
|  2   | B_RESPONSE_BLOCKCHAIN | B_FIND_BLOCKCHAIN | Peers that store the requested blockchain  |
|  3   | C_RESPONSE_KEYWORD    | C_FIND_KEYWORD    | Peers that announced the requested keyword |

The response records for one request or key carry in total at most as many peer records as the limit of the request. The receiver may return fewer. Bit 7 of the count in the response data below indicates the last result. Until it is set, further response records for the same request or key follow in later response messages. A requested key with zero peer records and bit 7 set was not found. Data after the counted peer records is ignored.

Response data for A_RESPONSE_SELF:

| Offset | Size | Info                                                                         |
| :----: | :--: | ---------------------------------------------------------------------------- |
|   0    |  1   | Count of peer records that follow (7 bits). Bit 7 indicates the last result. |
|   1    |  ?   | Peer records of peers close to the sender                                    |

Response data for A_RESPONSE_PEER:

| Offset | Size | Info                                                                         |
| :----: | :--: | ---------------------------------------------------------------------------- |
|   0    |  32  | Requested key                                                                |
|   32   |  1   | Count of peer records that follow (7 bits). Bit 7 indicates the last result. |
|   33   |  ?   | Peer records of peers close to the key                                       |

Response data for B_RESPONSE_BLOCKCHAIN:

| Offset | Size | Info                                                                                                                                                                    |
| :----: | :--: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   0    |  32  | Requested key                                                                                                                                                           |
|   32   |  1   | Count of storing peer records that follow (7 bits). Bit 7 indicates the last result.                                                                                    |
|   33   |  ?   | Storing peer records: each a peer record followed by the version (8), count of blocks (8), flags (1), time (4) and signature (64) of the blockchain record of that peer |

Response data for C_RESPONSE_KEYWORD:

| Offset | Size | Info                                                                                                                                                                            |
| :----: | :--: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   0    |  32  | Requested key                                                                                                                                                                   |
|   32   |  1   | Count of announcing peer records that follow (7 bits). Bit 7 indicates the last result.                                                                                         |
|   33   |  ?   | Announcing peer records: each a peer record followed by the version (8), time (4), count byte (1), block numbers (8 each) and signature (64) of the keyword record of that peer |

#### Peer Record

The size of a peer record follows from its address counts. The announcement message uses the feature field (IPv4_LISTEN and IPv6_LISTEN) to indicate whether the response shall contain IPv4 and IPv6 addresses. A peer record carries at least one address, with one exception: a peer that stores the requested blockchain itself, or announced the requested keyword itself, lists its own Peer ID without an address. In B_RESPONSE_BLOCKCHAIN and C_RESPONSE_KEYWORD a peer record carries at most one IPv4 and one IPv6 address.

| Offset |  Size   | Info                                                                                                  |
| :----: | :-----: | ----------------------------------------------------------------------------------------------------- |
|   0    |   32    | Peer ID                                                                                               |
|   32   |    1    | Feature bit array. Same format as in Announcement message.                                            |
|   33   |    1    | Address counts. Bits 0–1: count of IPv4 addresses. Bits 2–3: count of IPv6 addresses. Bits 4–7 are 0. |
|   34   | 10 \* n | IPv4 addresses                                                                                        |
|   ?    | 22 \* n | IPv6 addresses                                                                                        |

Each address has the below format. The IP address is 4 bytes for IPv4 and 16 bytes for IPv6.

| Offset |  Size  | Info                                                                                                                   |
| :----: | :----: | ---------------------------------------------------------------------------------------------------------------------- |
|   0    | 4 / 16 | IP address                                                                                                             |
| 4 / 16 |   2    | Port (actual one used for connection)                                                                                  |
| 6 / 18 |   2    | Internal port as reported by that peer.                                                                                |
| 8 / 20 |   2    | External port as reported by that peer. This is used in case of port forwarding (manual or automated). 0 if not known. |

### Local Discovery

The local discovery message is used to discover peers over the local network. It is sent to UDP port 12912: on IPv4 to the limited broadcast address 255.255.255.255 and to the directed broadcast address of the local network, on IPv6 to the site-local multicast group ff05::112. It may not be sent via the internet. Since the broadcast/multicast targets unknown recipients, it cannot use the receiver's Peer ID for encryption. Instead, a fixed key pair takes the place of the receiver's key pair. Every peer uses its private key to decrypt the packet:

| Network        | Public key (hex)                                                 | Private key (hex)                                                |
| -------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------- |
| IPv4 broadcast | 7e1e727b62c6a791b0b3fdd18c957c985f24b53c2e23425f10de143469c7df7b | 5e27ecc8e54a24e71dca9ba84a9bf465400e27b8c46a977d34962d3d88558c8e |
| IPv6 multicast | cacfa174378dceb20bc46f314d4dc6ebbc9ccadc9961dadf0a0ba183ea1df23d | 016ad30bfb369926523bf18d136298b6c31d0817e9fb6c21feed89ae22cad788 |

Since the private key is known to everyone, the packet does not authenticate its sender; the message carries a signature instead. The structure is the same as the announcement message without request records, followed by a 64-byte Ed25519 signature by the sender. The signature is computed over the fixed public key followed by all preceding bytes of the message. A receiver drops the message if the signature does not verify against the sender's public key of the packet. The local discovery message has no response; a receiver may send an Announcement to the sender.

### Traverse

The traverse message helps 2 remote peers to establish a connection to each other. If Peer M sends Peer A the information of Peer B, A sends its first Announcement to B directly and, at the same time, in a Traverse message to M, which forwards it to B. A does this for every peer other than a root peer, without determining whether B is behind a NAT or a firewall, and for local addresses as well. The embedded packet must be an Announcement message; B drops the Traverse message otherwise. M forwards the message only if the sender of the embedded packet is the sender of the Traverse message; it decrypts the sender's public key of the embedded packet with the Peer ID of B and cannot read its other fields. Root peers are always contacted directly: A sends no Traverse message for a root peer, and M drops a Traverse message whose end receiver is a root peer. Every peer shall forward Traverse messages. A peer may limit the rate at which it forwards them; a message above the limit is dropped. M sets a local address of A only if both A and B are connected to M over a local connection; it then forwards the message to B over that local connection. When B receives the message, it processes the embedded packet as if it were sent from A directly.

The direct Announcement opens the NAT or firewall of A for packets from B. The Response that B sends to A opens the NAT or firewall of B for packets from A.

This UDP hole punching mechanism fails if one peer is behind a symmetric NAT and the other is behind a port-restricted or symmetric NAT. Such peers communicate through Relay messages.

| Offset | Size | Info                                                            |
| :----: | :--: | --------------------------------------------------------------- |
|   0    |  32  | End receiver Peer ID                                            |
|   32   |  4   | IPv4 address of the original sender. Set by Peer M.             |
|   36   |  2   | IPv4 port used for connection.                                  |
|   38   |  2   | IPv4 external port as reported by the original sender.          |
|   40   |  16  | IPv6 address of the original sender. Set by Peer M.             |
|   56   |  2   | IPv6 port used for connection.                                  |
|   58   |  2   | IPv6 external port as reported by the original sender.          |
|   60   |  ?   | Embedded packet. Its size follows from the size of the payload. |

The embedded packet has the packet structure without the randomized garbage. Its additional authenticated data is the Peer ID of M followed by the command number of the Traverse message (1 byte). It is therefore valid only inside a Traverse message sent by M, and not as a packet sent to B directly.

### Relay

The relay message carries packets between 2 peers that cannot establish a direct connection. If A receives no Response from B, neither to its direct Announcement nor to the one sent in a Traverse message, A sends the Announcement in a Relay message to R, a peer that has B in its peer list. R forwards it to B in a Relay message of its own. B processes the embedded packet as if it were sent from A directly, and sends its Response to A in a Relay message to R.

A requests blocks or a file from B by sending the Get Block or Transfer request in a Relay message to R. The messages and the lite packets of that transfer are sent in Relay messages through R, in both directions. A requests which blocks and files B stores by sending the Swarm message in a Relay message to R, and B sends its answer to A in a Relay message to R.

Every peer shall forward Relay messages without the FILE flag. A Relay message with the FILE flag is forwarded only by a peer that sets RELAY_FILE in its feature bit array; any other peer drops it. A peer may limit the rate at which it forwards Relay messages; a message above the limit is dropped. R forwards a Relay message only if the FORWARDED flag is not set and the peer named in it is in its peer list. It sets the FORWARDED flag, replaces the Peer ID in the message with the Peer ID of the sender and forwards the other flags and the embedded packet unchanged; it cannot read the embedded packet. R keeps no state for A and B.

The receiver of a Relay message with the FORWARDED flag set is the end receiver. The embedded packet must be an Announcement, a Response, a Get Block, a Transfer or a Swarm message, or a lite packet if the LITE flag is set; the end receiver drops the Relay message otherwise. The FILE flag is set if the embedded packet is a Transfer message or a lite packet of a file transfer, and in no other case. The end receiver drops a Relay message whose FILE flag does not match its embedded packet.

| Offset | Size | Info                                                                                                                                                                       |
| :----: | :--: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   0    |  32  | Peer ID of the other peer: the end receiver when sent to the relay, the original sender when sent by the relay.                                                            |
|   32   |  1   | Flags. Bit 0: FORWARDED, set by the relay. Bit 1: LITE, the embedded packet is a lite packet. Bit 2: FILE, the embedded packet belongs to a file transfer. Bits 3–7 are 0. |
|   33   |  ?   | Embedded packet. Its size follows from the size of the payload.                                                                                                            |

The embedded packet has the packet structure without the sender's public key and without the randomized garbage. Its sender is the sender of the Relay message when sent to the relay, and the Peer ID in the Relay message when sent by the relay. Its additional authenticated data is the Peer ID of R followed by the command number of the Relay message (1 byte). It is therefore valid only inside a Relay message sent through R, and not as a packet sent to B directly.

An embedded lite packet has the lite packet structure; its receiver is the end receiver. Its additional authenticated data is the Lite ID followed by the Peer ID of R and the command number of the Relay message (1 byte). The end receiver decodes it with the packet key of the peer named in the Relay message, if the Lite ID is in use for a transfer with that peer.

### Get Block

The Get Block message requests blocks of a blockchain from a peer that stores blocks of it. The blockchain might be the remote peer's own blockchain, or any other that the remote peer may cache. The peer requesting the blocks is considered the client, and the peer serving them the server.

| Offset | Size | Info                       |
| :----: | :--: | -------------------------- |
|   0    |  1   | Control (see below)        |
|   1    |  1   | Transfer Protocol: 0 = PDT |
|   2    |  32  | Peer ID of the blockchain  |
|   34   |  8   | Lite ID of the transfer    |
|   42   |  ?   | Data, depending on control |

Control values:

| Control | Info                                                                          |
| :-----: | ----------------------------------------------------------------------------- |
|    0    | Request blocks (client → server). Data at byte 42 is the request (see below). |
|    1    | Not available (server → client)                                               |
|    2    | Terminate (both way)                                                          |

Request:

| Offset |  Size  | Info                                                                      |
| :----: | :----: | ------------------------------------------------------------------------- |
|   42   |   8    | Version of the blockchain                                                 |
|   50   |   2    | Count of block ranges that follow                                         |
|   52   | 16 * n | Block ranges. Each is a block number and a count of blocks, 8 bytes each. |

The server answers Not available if it stores none of the requested blocks in the version requested. Otherwise it sends in lite packets the requested blocks that it stores, in the order of the request. A request names at least one block range. The server ignores a request with a Lite ID that is in use.

### Transfer

The transfer message initiates the transfer of file data or of the hash tree of a file. For the purpose of clarity, the peer requesting a file is considered the client, and the peer serving the file the server.

| Offset | Size | Info                       |
| :----: | :--: | -------------------------- |
|   0    |  1   | Control (see below)        |
|   1    |  1   | Transfer Protocol: 0 = PDT |
|   2    |  32  | File Hash                  |
|   34   |  8   | Lite ID of the transfer    |
|   42   |  ?   | Data, depending on control |

Control values:

| Control | Info                                                                                                         |
| :-----: | ------------------------------------------------------------------------------------------------------------ |
|    0    | Request start transfer (client → server). Data at byte 42 is the offset and the limit to read, each 8 bytes. |
|    1    | Not available (server → client)                                                                              |
|    2    | Terminate (both way)                                                                                         |
|    3    | Request hash tree (client → server). Data at byte 42 is the offset and the limit to read, each 8 bytes.      |

The server answers Not available if it does not store file data at the offset of the request. Otherwise it sends in lite packets:

| Offset | Size | Info                                 |
| :----: | :--: | ------------------------------------ |
|   0    |  8   | Size of the file                     |
|   8    |  8   | Offset of the file data that follows |
|   16   |  8   | Size of the file data that follows   |
|   24   |  ?   | File data                            |

The offset is the offset of the request. The file data is the data that the server stores from that offset on without a gap, at most the limit of the request. The server ignores a request with a Lite ID that is in use.

A request for the hash tree is answered in the same way, with the encoded hash tree of the file in place of the file data: the offset and the limit of the request, and the offset and the size in the answer, count bytes of the encoded hash tree. The server answers Not available if it does not store the hash tree at the offset of the request.

### Swarm

The Swarm message is exchanged with the participants of the swarm of a blockchain and with the peers that maintain DHT B for it. A peer joins and leaves the swarm with it, and requests which blocks and files another peer stores.

| Offset | Size | Info                       |
| :----: | :--: | -------------------------- |
|   0    |  1   | Control (see below)        |
|   1    |  32  | Peer ID of the blockchain  |
|   33   |  ?   | Data, depending on control |

Control values:

| Control | Info                                                                                    |
| :-----: | --------------------------------------------------------------------------------------- |
|    0    | Join. Data at byte 33 is the blockchain record (see below).                             |
|    1    | Leave. Data at byte 33 is the time of the Leave, Unix time in seconds, UTC, 4 bytes.    |
|    2    | Request stored data. Data at byte 33 is the request (see below).                        |
|    3    | Stored data, the answer to a request. Data at byte 33 is the answer (see below).        |
|    4    | Not available, the answer to a request by a peer that stores no data of the blockchain. |

Blockchain record (Join):

| Offset | Size | Info                                                                                                  |
| :----: | :--: | ----------------------------------------------------------------------------------------------------- |
|   33   |  8   | Blockchain version stored                                                                             |
|   41   |  8   | Count of blocks stored                                                                                |
|   49   |  1   | Flags. Bit 0: COMPLETE_BLOCKS. Bit 1: COMPLETE_FILES. Bits 2–7 are 0 and are ignored by the receiver. |
|   50   |  4   | Time of the record, Unix time in seconds, UTC                                                         |
|   54   |  64  | Signature by the sender                                                                               |

The count is the number of blocks of that version that the sender stores; they may be any blocks of the blockchain. COMPLETE_BLOCKS is set if the blocks the sender stores are the blocks 0 to count − 1. COMPLETE_FILES is set if the sender stores every file of the file records of the blocks it stores. The signature is computed over the ASCII text `SWARM_JOIN` followed by the Peer ID of the blockchain, the version, the count, the flags and the time. A blockchain record is valid if its signature verifies against the Peer ID of the peer that stores the data, and its time is at most 24 hours in the past and at most 1 hour in the future. A blockchain record that is not valid is ignored.

The Join informs the receiver that the sender stores data of the blockchain. Receivers may choose to maintain that information in DHT B to inform others when requested (via B_FIND_BLOCKCHAIN). A blockchain record replaces an earlier one of the same sender for the same blockchain. The receiver may verify if the sender stores the data by requesting it. A Join does not trigger a response.

A Join is sent over a direct connection to the receiver. A receiver that maintains the information keeps the addresses of its direct connections to the sender at that time, and shares the sender with them. A Join or a Leave that arrives in a Relay message is ignored.

The Leave informs the receiver that the sender no longer stores data of the blockchain. A receiver that maintains a blockchain record of the sender for that blockchain removes it, unless the time of the Leave is earlier than the time of the record. A Leave does not trigger a response.

Request (Request stored data). The number of file ranges follows from the size of the request.

| Offset |  Size  | Info                                                                                                          |
| :----: | :----: | ------------------------------------------------------------------------------------------------------------- |
|   33   |   2    | Count of block ranges that follow                                                                             |
|   35   | 16 * n | Block ranges. Each is a block number and a count of blocks, 8 bytes each.                                     |
|   ?    | 48 * m | File ranges. Each is a file hash, 32 bytes, and a byte range of the file: an offset and a size, 8 bytes each. |

Answer (Stored data):

| Offset |  Size  | Info                                                                             |
| :----: | :----: | -------------------------------------------------------------------------------- |
|   33   |   8    | Blockchain version stored                                                        |
|   41   |   1    | Flags. Bit 0: MORE. Bits 1–7 are 0 and are ignored by the receiver.              |
|   42   |   2    | Count of block ranges that follow                                                |
|   44   | 16 * n | Block ranges stored. Each is a block number and a count of blocks, 8 bytes each. |
|   ?    |   ?    | File entries (see below)                                                         |

File entry:

| Offset |  Size  | Info                                                                                                                              |
| :----: | :----: | --------------------------------------------------------------------------------------------------------------------------------- |
|   0    |   2    | Count of byte ranges that follow                                                                                                  |
|   2    | 16 * n | Byte ranges that the peer stores within the requested byte range, in ascending order. Each is an offset and a size, 8 bytes each. |

The answer states what the peer stores of the request, in the order of the request: first the blocks of the requested block ranges that it stores in the version stated, as block ranges, then one file entry for each file range. A file entry without byte ranges is a file the peer stores no data of within the requested byte range. The packet that carries the answer does not exceed 1232 bytes. An answer that does not fit ends early and sets MORE; it is complete up to the last block it lists and, in its last file entry, up to the end of the last byte range. A last file entry without byte ranges is complete. The peer that sent the request asks for the remainder in a further request.

## Blockchain

The blockchain height and version number are 64 bits each. A new version of a blockchain starts at height 0.

A block is at most 32 KB (32,768 bytes), including the header and signature. A block that exceeds this size is invalid.

Block header:

| Offset | Size | Info                                              |
| :----: | :--: | ------------------------------------------------- |
|   0    |  64  | Signature of entire block by the blockchain owner |
|   64   |  32  | Hash (blake3) of last block. 0 for first one.     |
|   96   |  8   | Blockchain version number                         |
|  104   |  8   | Block number                                      |
|  112   |  4   | Size of entire block including this header        |
|  116   |  2   | Count of records that follow                      |

Each block record that follows the block header has the below format. The record type identifies the structure of the data field and allows new record types to be defined in the future. To completely remove a record, the blockchain is rebuilt without that record and the version number increased; this is the only deletion mechanism, there is no delete record. A rebuilt blockchain must preserve the original order of the remaining records.

| Offset | Size | Info                                                                                           |
| :----: | :--: | ---------------------------------------------------------------------------------------------- |
|   0    |  1   | Record type.                                                                                   |
|   1    |  8   | Date created, Unix time in seconds, UTC. This remains the same when the blockchain is rebuilt. |
|   9    |  4   | Size of data                                                                                   |
|   13   |  ?   | Data. Encoding depends on the record type.                                                     |

The encoding of profile data (record type 0) is 2 bytes the profile type followed by the profile data.

This is the encoding of files (record type 2):

| Offset | Size | Info                            |
| :----: | :--: | ------------------------------- |
|   0    |  32  | Hash blake3 of the file content |
|   32   |  16  | File ID (UUID version 7)        |
|   48   |  1   | File Type                       |
|   49   |  2   | File Format                     |
|   51   |  8   | File Size                       |
|   59   |  2   | Count of Tags                   |
|   61   |  ?   | Tags                            |

Each tag has the below format. The tag type identifies the structure of the data. A tag of an unknown type is skipped using its size. A tag type occurs at most once in a file record.

| Offset | Size | Info         |
| :----: | :--: | ------------ |
|   0    |  2   | Tag type     |
|   2    |  2   | Size of data |
|   4    |  ?   | Data         |

Tag types:

| Type | Name         | Data                                                          |
| :--: | ------------ | ------------------------------------------------------------- |
|  0   | Name         | Name of the file, UTF-8                                       |
|  1   | Folder       | Folder of the file, UTF-8. Folders are separated by `/`.      |
|  2   | Description  | Description of the file, UTF-8                                |
|  3   | Date created | Date the file was created, Unix time in seconds, UTC, 8 bytes |

The File ID is a UUID version 7 (time-ordered), generated when the file is published. It identifies the file record, whereas the content hash identifies the content: the same content may be published more than once, each time with a new File ID. Because UUID version 7 embeds the creation time and blocks are appended in order of creation, File IDs are monotonic across a blockchain, which allows a very large blockchain to be searched for a File ID by binary search rather than a full scan.

### Hash Tree

The blake3 hash of a file is the chaining value of the root node of a binary tree over the file (blake3 specification, section 2.1). A file is divided into fragments of 262,144 bytes; the last fragment may be shorter. Each fragment is the data under one node of that tree. The hash of a fragment is the chaining value of that node; it is computed from the data of the fragment and the offset of the fragment in the file.

The hash tree of a file is the nodes above the fragments: n − 1 nodes for a file of n fragments. A file of at most 262,144 bytes has no hash tree; the hash of its fragment is the file hash. The hash tree is encoded as its nodes in sequence, starting with the root node. A node is followed by the nodes under its left child, then by the nodes under its right child. Each node is encoded as:

| Offset | Size | Info                              |
| :----: | :--: | --------------------------------- |
|   0    |  32  | Chaining value of the left child  |
|   32   |  32  | Chaining value of the right child |

The chaining value of a node is computed from these two values (blake3 specification, section 2.5). A node is valid if its chaining value is the one that its parent node states for it; the root node is valid if its chaining value is the file hash. A fragment is valid if its hash is the chaining value that its parent node states for it, or the file hash if the file has no hash tree. The number of fragments of a file follows from the file size of its file record.

A peer that stores a fragment of a file stores the hash tree of the file and sends it when requested with a Transfer message. A peer reports and serves a fragment once it stores the whole fragment and the fragment is valid.

### Referencing Data in Other Blockchains

A file is referenced by the publisher's public key and the File ID. References never address a block position, since the publisher may rebuild the blockchain at any time. A reference may additionally carry the blockchain version and block number as a non-authoritative locator hint: a peer resolving the reference first fetches that single block and checks whether it contains the File ID; if not (for example after a rebuild), it falls back to the publisher's blockchain or its index. A reference to data that the publisher has since deleted does not resolve.

## Peer Discovery

Initial peer discovery is done via bootstrapping: a hard-coded list of root peers for the internet, and the Local Discovery message (IPv4 broadcast, IPv6 multicast) for the LAN. Peernet does not use Multicast DNS due to its unreliability.

Ongoing peer discovery is accomplished by exchanging peer lists via the Announcement and Response messages (DHT A). Clients shall prioritize exchanging high quality peers. High quality can be determined by uptime, reach (for example, is the port forwarded), and other metrics such as connection speed and ping time.

A peer is found by a lookup in DHT A. The peer that searches starts with the peers closest to the Peer ID in its routing table and sends each an A_FIND_PEER request. The responses carry peers close to the Peer ID; those not yet asked are asked next, the closest first. Several peers are asked in parallel; their count α is chosen by the client, α = 5 is suggested. The lookup ends when the peer searched for answers, when the β closest peers known have all answered, or when no peer is left to ask. A peer that does not answer is not counted among the β. β is chosen by the client, β = 5 is suggested. If responses report different addresses for the peer searched for, each is tried.

## Data Transfer

File data, hash trees and blocks are transferred with the Peernet Data Transfer protocol (PDT) in lite packets. The peer that requested the transfer is the client, the peer that serves it the server. The data of a transfer is a sequence of bytes: what the server sends in answer to a Transfer request or a Get Block request. The server sends the data in data packets, and the client confirms the data packets it received in acknowledgment packets. A lite packet from the server to the client is a data packet; a lite packet from the client to the server is an acknowledgment packet.

### Lite Packet

File data, hash trees and blocks are transferred in lite packets. A lite packet carries the data of the transfer protocol and a Lite ID that identifies the transfer.

| Offset | Size | Info                          | Encrypted (ChaCha20, key = receiver ID) | Encrypted and authenticated (ChaCha20-Poly1305, packet key) |
| :----: | :--: | ----------------------------- | :-------------------------------------: | :---------------------------------------------------------: |
|   0    |  12  | Nonce                         |                                         |                                                             |
|   12   |  8   | Lite ID                       |                    ✓                    |                                                             |
|   20   |  ?   | Data of the transfer protocol |                                         |                              ✓                              |
|        |  16  | Authentication tag (Poly1305) |                                         |                                                             |

The nonce is generated as for a command packet. The Lite ID is encrypted with ChaCha20 (initial block counter 0) using the receiver's Peer ID as key and the nonce. The data is encrypted and authenticated with ChaCha20-Poly1305 using the packet key between the sender and the receiver and the same nonce, with the Lite ID as additional authenticated data.

The peer that requests a transfer chooses the Lite ID: 8 random bytes. It sends the Lite ID in the request, and both peers use it for the lite packets of that transfer. A Lite ID is valid for one transfer. A peer ends the transfer when it has received no lite packet with the Lite ID for 30 seconds, or when the other peer of the transfer sends Not available or Terminate with the Lite ID. A peer that ends a transfer for another reason before the data is complete sends Terminate with the Lite ID.

A lite packet has no randomized garbage.

A receiver decrypts the 8 bytes at offset 12 of a packet with its own Peer ID and the nonce. If they are a Lite ID it has in use, it decodes the packet as a lite packet with the packet key of the other peer of that transfer. If they are not, or if the authentication tag does not verify, it decodes the packet as a command packet.

### Data Packet

| Offset | Size | Info                                                                                |
| :----: | :--: | ----------------------------------------------------------------------------------- |
|   0    |  1   | Flags. Bit 0: LAST, the data of the transfer ends with this packet. Bits 1–7 are 0. |
|   1    |  8   | Packet number                                                                       |
|   9    |  8   | Offset of the data within the data of the transfer                                  |
|   17   |  ?   | Data. Its size follows from the size of the lite packet.                            |

The first data packet of a transfer has the packet number 0. Every data packet after it has a higher packet number than the one sent before it. Data that is sent again is sent in a data packet with a new packet number, and may be divided differently.

The server chooses the size of each data packet. The packet that carries it does not exceed 1232 bytes.

A data packet with the LAST flag ends the data of the transfer: the size of the data is its offset plus the size of its data. The client places data by its offset; data may arrive more than once and in any order. The data is complete when the client has received a data packet with the LAST flag and every byte before the end.

### Acknowledgment Packet

| Offset |  Size  | Info                                                                                                                                             |
| :----: | :----: | ------------------------------------------------------------------------------------------------------------------------------------------------ |
|   0    |   4    | Acknowledgment delay in microseconds: the time from the receipt of the data packet with the highest packet number to the sending of this packet. |
|   4    | 16 * n | Ranges of packet numbers received. Each is the first and the last packet number of the range, 8 bytes each.                                      |

An acknowledgment packet has 1 to 16 ranges; their count follows from the size of the lite packet. The first range contains the highest packet number received. The ranges that follow are the next lower ones, in descending order.

The client sends an acknowledgment packet when it has received 10 data packets since the last one it sent, and at the latest 25 milliseconds after it received a data packet that it has not acknowledged. It sends one at once when a data packet arrives whose packet number is not the highest one received plus 1 (0 for the first), when the data is complete, and for every data packet that arrives after the data is complete.

### Loss Detection and Congestion Control

The server acts as the sender of RFC 9002: it estimates the round-trip time (section 5), detects lost data packets by packet threshold and time threshold and sends a probe after a probe timeout (section 6), and limits the bytes in flight with the congestion controller and the pacing of section 7. The following applies:

1. There is one packet number space. Every data packet is ack-eliciting and counts as in flight.
2. The maximum acknowledgment delay is 25 milliseconds, from the first data packet.
3. The maximum datagram size is 1232 bytes.
4. Explicit Congestion Notification is not used.

A packet number that an acknowledgment packet has listed stays acknowledged. The data of a data packet that is declared lost is sent again. The server ends the transfer with Terminate if an acknowledgment packet lists a packet number that it has not sent. The server ends the transfer when all data is acknowledged.

## File Discovery

Files are found by keyword through DHT C. A peer may announce any keyword of the name of a file record in its blockchain. A block contains a keyword if it has a file record whose name has that keyword.

The keywords of a text are derived as follows:

1. The text is mapped with the Unicode function NFKC_Casefold.
2. The result is decomposed (NFD), every code point of general category M (mark) is removed, and the result is composed (NFC).
3. Each maximal run of code points of general category L (letter) or N (number) is a keyword.

The key of a keyword is the blake3 hash of the keyword, UTF-8 encoded.

A search looks up the key of a keyword in DHT C. Each keyword record found names a peer, the version of its blockchain and blocks that contain the keyword. The peer that searches requests those blocks with Get Block, from that peer or from any peer that stores them.

### URI

Outside Peernet, data is referenced by a URI. It names the publisher by Peer ID, followed by a format indicator that defines the structure of the remainder:

```
peer://[PEER ID]
peer://[PEER ID]/0/[FILE ID]
peer://[PEER ID]/1/folder/filename
```

`[PEER ID]` is the Peer ID hex encoded, 64 characters, case insensitive. A URI consisting of the Peer ID alone references the peer itself, that is its blockchain.

| Format | Remainder                                                                                                      |
| :----: | -------------------------------------------------------------------------------------------------------------- |
|   0    | The File ID in UUID text form, 36 characters, case insensitive.                                                |
|   1    | Folder and file name, the file record's folder and name tags, separated by `/` and percent-encoded (RFC 3986). |
