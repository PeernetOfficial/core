/*
File Name:  Blockchain Record.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The blockchain record (whitepaper § Swarm): the statement of a peer that it stores data of a blockchain, signed by that peer.
It is carried in the Join of the Swarm message and, after the peer record of the storing peer, in B_RESPONSE_BLOCKCHAIN.
*/

package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"time"
)

// BlockchainRecord is the blockchain record of a peer that stores data of a blockchain.
type BlockchainRecord struct {
	PublicKey ed25519.PublicKey           // Peer ID of the blockchain
	Version   uint64                      // Blockchain version stored
	Count     uint64                      // Count of blocks stored of that version. They may be any blocks of the blockchain.
	Flags     uint8                       // Flags as they are signed, see BlockchainFlagX. Bits 2 to 7 are ignored.
	Time      uint32                      // Time of the record, Unix time in seconds, UTC
	Signature [ed25519.SignatureSize]byte // Signature by the peer that stores the data, see BlockchainRecordSign
}

// Flags of a blockchain record.
const (
	BlockchainFlagCompleteBlocks = 1 << 0 // COMPLETE_BLOCKS: the blocks the peer stores are the blocks 0 to count - 1.
	BlockchainFlagCompleteFiles  = 1 << 1 // COMPLETE_FILES: the peer stores every file of the file records of the blocks it stores.
)

// blockchainRecordSignedText is the ASCII text the signed data of a blockchain record starts with.
const blockchainRecordSignedText = "SWARM_JOIN"

// blockchainRecordInfoSize is the size of the fields of a blockchain record after the Peer ID of the blockchain: version (8) + count (8) + flags (1) + time (4) + signature (64).
const blockchainRecordInfoSize = 85

// blockchainRecordSize is the size of a blockchain record: Peer ID of the blockchain (32) followed by the other fields.
const blockchainRecordSize = ed25519.PublicKeySize + blockchainRecordInfoSize

// A blockchain record is valid if its time is at most BlockchainRecordTimePast in the past and at most BlockchainRecordTimeFuture in the future.
const (
	BlockchainRecordTimePast   = 24 * time.Hour
	BlockchainRecordTimeFuture = time.Hour
)

// CompleteBlocks returns whether COMPLETE_BLOCKS is set: the blocks the peer stores are the blocks 0 to count - 1.
func (record *BlockchainRecord) CompleteBlocks() bool {
	return record.Flags&BlockchainFlagCompleteBlocks > 0
}

// CompleteFiles returns whether COMPLETE_FILES is set: the peer stores every file of the file records of the blocks it stores.
func (record *BlockchainRecord) CompleteFiles() bool {
	return record.Flags&BlockchainFlagCompleteFiles > 0
}

// signed returns the data the signature of the blockchain record is computed over:
// the text SWARM_JOIN followed by the Peer ID of the blockchain, the version, the count, the flags and the time as they are encoded in the record.
func (record *BlockchainRecord) signed() (signed []byte) {
	signed = make([]byte, 0, len(blockchainRecordSignedText)+blockchainRecordSize-ed25519.SignatureSize)
	signed = append(signed, blockchainRecordSignedText...)
	signed = append(signed, record.PublicKey...)
	signed = binary.LittleEndian.AppendUint64(signed, record.Version)
	signed = binary.LittleEndian.AppendUint64(signed, record.Count)
	signed = append(signed, record.Flags)
	signed = binary.LittleEndian.AppendUint32(signed, record.Time)

	return signed
}

// BlockchainRecordSign returns the signed blockchain record. privateKey is the key of the peer that stores the data.
func BlockchainRecordSign(privateKey ed25519.PrivateKey, blockchainPublicKey ed25519.PublicKey, version, count uint64, flags uint8, recordTime uint32) (record BlockchainRecord) {
	record = BlockchainRecord{PublicKey: blockchainPublicKey, Version: version, Count: count, Flags: flags, Time: recordTime}
	copy(record.Signature[:], ed25519.Sign(privateKey, record.signed()))

	return record
}

// BlockchainRecordTimeValid checks the time of a blockchain record at the time now: it is valid if it is at most 24 hours in the past and at most 1 hour in the future.
func BlockchainRecordTimeValid(recordTime uint32, now time.Time) (valid bool) {
	age := now.Unix() - int64(recordTime)

	return age <= int64(BlockchainRecordTimePast/time.Second) && -age <= int64(BlockchainRecordTimeFuture/time.Second)
}

// BlockchainRecordValid checks a blockchain record at the time now. It is valid if its signature verifies against the Peer ID of the peer that stores the data,
// and its time is at most 24 hours in the past and at most 1 hour in the future.
func BlockchainRecordValid(storingPeerPublicKey ed25519.PublicKey, record *BlockchainRecord, now time.Time) (valid bool) {
	if len(storingPeerPublicKey) != ed25519.PublicKeySize || len(record.PublicKey) != ed25519.PublicKeySize {
		return false
	}

	if !BlockchainRecordTimeValid(record.Time, now) {
		return false
	}

	return ed25519.Verify(storingPeerPublicKey, record.signed(), record.Signature[:])
}

// appendBlockchainRecordInfo appends the fields of the blockchain record after the Peer ID of the blockchain: version, count, flags, time and signature.
func appendBlockchainRecordInfo(data []byte, record *BlockchainRecord) []byte {
	data = binary.LittleEndian.AppendUint64(data, record.Version)
	data = binary.LittleEndian.AppendUint64(data, record.Count)
	data = append(data, record.Flags)
	data = binary.LittleEndian.AppendUint32(data, record.Time)

	return append(data, record.Signature[:]...)
}

// decodeBlockchainRecordInfo decodes the fields of a blockchain record after the Peer ID of the blockchain. data must be at least blockchainRecordInfoSize.
func decodeBlockchainRecordInfo(data []byte, record *BlockchainRecord) {
	record.Version = binary.LittleEndian.Uint64(data[0:8])
	record.Count = binary.LittleEndian.Uint64(data[8:16])
	record.Flags = data[16]
	record.Time = binary.LittleEndian.Uint32(data[17:21])
	copy(record.Signature[:], data[21:85])
}
