/*
File Name:  Packet Lite.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

File data and blocks are transferred in lite packets. A lite packet carries the data of the transfer protocol and a Lite ID that identifies the transfer.

Offset  Size   Info
0       12     Nonce
12      8      Lite ID
20      ?      Data of the transfer protocol
?       16     Authentication tag (Poly1305)

The nonce is 12 random bytes, generated for every packet.
The Lite ID is encrypted with ChaCha20 using the receiver's public key as key and the nonce.
The data is encrypted and authenticated with ChaCha20-Poly1305 using the packet key between the sender and the receiver and the same nonce, with the Lite ID as additional authenticated data.

The peer that requests a transfer chooses the Lite ID: 8 random bytes. It sends the Lite ID in the request, and both peers use it for the lite packets of that transfer.
A receiver decrypts the 8 bytes at offset 12 of a packet. If they are a Lite ID it has in use, it decodes the packet as a lite packet with the packet key of the other peer of that transfer.
If they are not, or if the authentication tag does not verify, it decodes the packet as a command packet.
*/

package protocol

import (
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// LiteIDSize is the size of a Lite ID in bytes.
const LiteIDSize = 8

// LiteID identifies a transfer. It is chosen by the peer that requests the transfer and is valid for that transfer.
type LiteID [LiteIDSize]byte

// String returns the Lite ID as hex text.
func (id LiteID) String() string {
	return hex.EncodeToString(id[:])
}

// PacketLiteLengthMin is the minimum size of a lite packet: nonce, Lite ID and authentication tag.
const PacketLiteLengthMin = packetLiteOffsetData + packetTagSize

// packetLiteOffsetData is the offset of the data of the transfer protocol in a lite packet.
const packetLiteOffsetData = packetNonceSize + LiteIDSize

// PacketLiteRaw is a decrypted lite packet
type PacketLiteRaw struct {
	ID      LiteID       // Lite ID
	Payload []byte       // Data of the transfer protocol
	Session *LiteSession // Session info
}

// PacketLiteID returns the Lite ID of a lite packet that is encrypted for the receiver. It is not authenticated.
// For a command packet it returns the first bytes of the sender's public key.
func PacketLiteID(raw []byte, receiverPublicKey ed25519.PublicKey) (id LiteID, err error) {
	if len(raw) < PacketLiteLengthMin {
		return id, errors.New("invalid minimum length")
	}

	err = packetSenderXOR(id[:], raw[packetNonceSize:packetLiteOffsetData], raw[:packetNonceSize], receiverPublicKey)
	return id, err
}

// PacketLiteEncrypt encrypts a lite packet of the transfer with the Lite ID using the provided senders key pair and receivers public key.
// keys is the cache of the packet keys between the sender and the receiver. It may be nil.
func PacketLiteEncrypt(sender *KeyPair, receiverPublicKey ed25519.PublicKey, id LiteID, data []byte, keys *PacketKeys) (raw []byte, err error) {
	nonce := make([]byte, packetNonceSize)
	if _, err = cryptorand.Read(nonce); err != nil {
		return nil, err
	}

	return packetLiteEncrypt(sender, receiverPublicKey, nonce, id, data, keys)
}

// packetLiteEncrypt encrypts and authenticates a lite packet with the given nonce.
func packetLiteEncrypt(sender *KeyPair, receiverPublicKey ed25519.PublicKey, nonce []byte, id LiteID, data []byte, keys *PacketKeys) (raw []byte, err error) {
	if sender == nil {
		return nil, errors.New("invalid sender key pair")
	}

	key, err := sender.packetKeyCached(keys, receiverPublicKey, true)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	raw = make([]byte, packetLiteOffsetData, PacketLiteLengthMin+len(data))

	copy(raw[0:packetNonceSize], nonce)

	if err = packetSenderXOR(raw[packetNonceSize:packetLiteOffsetData], id[:], nonce, receiverPublicKey); err != nil {
		return nil, err
	}

	return aead.Seal(raw, nonce, data, id[:]), nil
}

// PacketLiteDecrypt decrypts a lite packet of the sender and verifies its authentication tag.
// receiver is the key pair that the packet is encrypted for.
// keys is the cache of the packet keys between the receiver and the sender. It may be nil.
func PacketLiteDecrypt(raw []byte, receiver *KeyPair, senderPublicKey ed25519.PublicKey, keys *PacketKeys) (id LiteID, data []byte, err error) {
	if receiver == nil {
		return id, nil, errors.New("invalid receiver key pair")
	}

	if id, err = PacketLiteID(raw, receiver.PublicKey); err != nil {
		return id, nil, err
	}

	key, err := receiver.packetKeyCached(keys, senderPublicKey, false)
	if err != nil {
		return id, nil, err
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return id, nil, err
	}

	if data, err = aead.Open(nil, raw[:packetNonceSize], raw[packetLiteOffsetData:], id[:]); err != nil {
		return id, nil, errors.New("invalid authentication tag")
	}

	return id, data, nil
}

// IsPacketLite checks if the packet carries a Lite ID that is in use. The packet is then decoded as a lite packet, see PacketLiteDecode.
func (router *LiteRouter) IsPacketLite(raw []byte, receiverPublicKey ed25519.PublicKey) (isLite bool) {
	id, err := PacketLiteID(raw, receiverPublicKey)
	if err != nil {
		return false
	}

	return router.LookupLiteID(id) != nil
}

// PacketLiteDecode decodes a lite packet. It identifies the transfer by the Lite ID and decrypts the packet with the packet key of the other peer of that transfer.
// It fails if the Lite ID is not in use or if the authentication tag does not verify. The packet is then to be decoded as a command packet.
func (router *LiteRouter) PacketLiteDecode(raw []byte, receiver *KeyPair) (packet *PacketLiteRaw, err error) {
	if receiver == nil {
		return nil, errors.New("invalid receiver key pair")
	}

	id, err := PacketLiteID(raw, receiver.PublicKey)
	if err != nil {
		return nil, err
	}

	session := router.LookupLiteID(id)
	if session == nil {
		return nil, errors.New("packet ID not found")
	}

	_, data, err := PacketLiteDecrypt(raw, receiver, session.PublicKey, session.keys)
	if err != nil {
		return nil, err
	}

	// Valid packet received, extend expiration.
	router.Lock()
	session.expires = time.Now().Add(session.timeout)
	router.Unlock()

	return &PacketLiteRaw{Payload: data, ID: id, Session: session}, nil
}

// ---- Lite ID management. This is similar to packet sequences. ----

// LiteRouter keeps track of the Lite IDs in use.
type LiteRouter struct {
	// list of Lite IDs in use
	ids map[LiteID]*LiteSession

	sync.Mutex // synchronized access to the IDs
}

// LiteSession contains session information for a bidirectional transfer of data
type LiteSession struct {
	ID             LiteID            // Lite ID
	PublicKey      ed25519.PublicKey // Public key of the other peer of the transfer.
	keys           *PacketKeys       // Cache of the packet keys between this peer and the other peer. May be nil.
	created        time.Time         // When the ID was created.
	expires        time.Time         // When the ID expires. It is extended by every lite packet of the transfer.
	Data           interface{}       // Optional high-level data associated with the ID
	timeout        time.Duration     // Timeout for receiving the next lite packet
	invalidateFunc func()            // Called on expiration.
}

// Creates a new manager to keep track of the Lite IDs in use.
func NewLiteRouter() (router *LiteRouter) {
	router = &LiteRouter{
		ids: make(map[LiteID]*LiteSession),
	}

	go router.autoDeleteExpired()

	return
}

// autoDeleteExpired deletes all IDs that are expired.
func (router *LiteRouter) autoDeleteExpired() {
	for {
		time.Sleep(4 * time.Second)
		now := time.Now()

		router.Lock()
		for id, info := range router.ids {
			if info.expires.Before(now) {
				delete(router.ids, id)

				if info.invalidateFunc != nil {
					go info.invalidateFunc()
				}
			}
		}
		router.Unlock()
	}
}

// LookupLiteID returns the session of the Lite ID. It is nil if the Lite ID is not in use.
func (router *LiteRouter) LookupLiteID(id LiteID) (info *LiteSession) {
	router.Lock()
	info = router.ids[id]
	router.Unlock()

	return info
}

// NewLiteID returns a new Lite ID for a transfer that is requested from the peer with the public key: 8 random bytes.
// keys is the cache of the packet keys between this peer and the other peer. It may be nil.
// The ID expires if the first lite packet is not received within timeoutFirst, and if the next one is not received within timeout.
func (router *LiteRouter) NewLiteID(publicKey ed25519.PublicKey, keys *PacketKeys, data interface{}, timeoutFirst, timeout time.Duration, invalidateFunc func()) (info *LiteSession, err error) {
	info = &LiteSession{
		PublicKey:      publicKey,
		keys:           keys,
		created:        time.Now(),
		expires:        time.Now().Add(timeoutFirst),
		timeout:        timeout,
		invalidateFunc: invalidateFunc,
		Data:           data,
	}

	router.Lock()
	defer router.Unlock()

	// The likelihood of a collision is low but not impossible.
	for n := 0; n < 10000; n++ {
		if _, err = cryptorand.Read(info.ID[:]); err != nil {
			return nil, err
		}

		if router.ids[info.ID] == nil {
			router.ids[info.ID] = info
			return info, nil
		}
	}

	return nil, errors.New("cannot acquire lite ID")
}

// RegisterLiteID registers the Lite ID of a transfer that the peer with the public key requests.
// keys is the cache of the packet keys between this peer and the other peer. It may be nil.
// The ID is not registered if it is in use.
func (router *LiteRouter) RegisterLiteID(id LiteID, publicKey ed25519.PublicKey, keys *PacketKeys, data interface{}, timeout time.Duration, invalidateFunc func()) (info *LiteSession, registered bool) {
	info = &LiteSession{
		ID:             id,
		PublicKey:      publicKey,
		keys:           keys,
		created:        time.Now(),
		expires:        time.Now().Add(timeout),
		timeout:        timeout,
		invalidateFunc: invalidateFunc,
		Data:           data,
	}

	router.Lock()
	defer router.Unlock()

	if router.ids[id] != nil {
		return nil, false
	}

	router.ids[id] = info

	return info, true
}

// Returns all lite sessions
func (router *LiteRouter) All() (sessions []*LiteSession) {
	router.Lock()
	for _, info := range router.ids {
		sessions = append(sessions, info)
	}
	router.Unlock()

	return sessions
}
