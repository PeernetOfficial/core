/*
File Name:  Keyword Record.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The keyword record of DHT C (whitepaper § Announcement): the statement of a peer that its blockchain contains a keyword, signed by that peer.
It is carried in C_STORE_KEYWORD and, after the peer record of the announcing peer, in C_RESPONSE_KEYWORD.
*/

package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"time"
)

// KeywordRecord is the keyword record: blocks of the blockchain of the announcing peer that contain the keyword.
type KeywordRecord struct {
	Key       [HashSize]byte                 // Key of the keyword
	Version   uint64                         // Blockchain version of the announcing peer
	Time      uint32                         // Time of the record, Unix time in seconds, UTC
	CountByte uint8                          // Bits 0-2: count of block numbers. Bits 3-7 are 0 in a record that is signed here and are kept as received: the signature covers the byte.
	Blocks    [keywordRecordCountMask]uint64 // Block numbers. As many as the count are set, see BlockNumbers.
	Signature [ed25519.SignatureSize]byte    // Signature by the announcing peer, see KeywordRecordSign
}

// KeywordRecordBlocksMax is the maximum count of block numbers in a keyword record that is valid.
const KeywordRecordBlocksMax = 5

// keywordRecordCountMask are the bits of the count byte that hold the count of block numbers.
const keywordRecordCountMask = 0x07

// keywordRecordSignedText is the ASCII text the signed data of a keyword record starts with.
const keywordRecordSignedText = "C_STORE_KEYWORD"

// keywordRecordHeaderSize is the size of a keyword record up to its block numbers: key (32) + version (8) + time (4) + count byte (1).
const keywordRecordHeaderSize = 45

// keywordRecordInfoSize is the size of the fields of a keyword record that follow the peer record of an announcing peer in C_RESPONSE_KEYWORD,
// without the block numbers: version (8) + time (4) + count byte (1) + signature (64).
const keywordRecordInfoSize = 77

// A keyword record is valid if its time is at most KeywordRecordTimePast in the past and at most KeywordRecordTimeFuture in the future.
const (
	KeywordRecordTimePast   = 24 * time.Hour
	KeywordRecordTimeFuture = time.Hour
)

// BlockNumbers returns the block numbers of the keyword record, as many as its count.
func (record *KeywordRecord) BlockNumbers() []uint64 {
	return record.Blocks[:record.CountByte&keywordRecordCountMask]
}

// keywordRecordSigned returns the data the signature of a keyword record is computed over:
// the text C_STORE_KEYWORD followed by the key, the version, the time, the count byte and the block numbers as they are encoded in the record.
func keywordRecordSigned(record *KeywordRecord) (signed []byte) {
	signed = make([]byte, 0, len(keywordRecordSignedText)+keywordRecordHeaderSize+8*len(record.Blocks))
	signed = append(signed, keywordRecordSignedText...)
	signed = append(signed, record.Key[:]...)
	signed = binary.LittleEndian.AppendUint64(signed, record.Version)
	signed = binary.LittleEndian.AppendUint32(signed, record.Time)
	signed = append(signed, record.CountByte)
	for _, block := range record.BlockNumbers() {
		signed = binary.LittleEndian.AppendUint64(signed, block)
	}

	return signed
}

// KeywordRecordSign returns the signed keyword record of the key with 1 to 5 block numbers. privateKey is the key of the peer that announces the keyword.
func KeywordRecordSign(privateKey ed25519.PrivateKey, key []byte, version uint64, recordTime uint32, blocks []uint64) (record KeywordRecord, err error) {
	if len(key) != HashSize {
		return record, errors.New("invalid key size")
	}
	if len(blocks) < 1 || len(blocks) > KeywordRecordBlocksMax {
		return record, errors.New("a keyword record holds 1 to 5 block numbers")
	}

	record = KeywordRecord{Version: version, Time: recordTime, CountByte: uint8(len(blocks))}
	copy(record.Key[:], key)
	copy(record.Blocks[:], blocks)
	copy(record.Signature[:], ed25519.Sign(privateKey, keywordRecordSigned(&record)))

	return record, nil
}

// KeywordRecordTimeValid checks the time of a keyword record at the time now: it is valid if it is at most 24 hours in the past and at most 1 hour in the future.
func KeywordRecordTimeValid(recordTime uint32, now time.Time) (valid bool) {
	age := now.Unix() - int64(recordTime)

	return age <= int64(KeywordRecordTimePast/time.Second) && -age <= int64(KeywordRecordTimeFuture/time.Second)
}

// KeywordRecordValid checks a keyword record at the time now. It is valid if its signature verifies against the Peer ID of the peer that announced it,
// its count is 1 to 5, and its time is at most 24 hours in the past and at most 1 hour in the future.
func KeywordRecordValid(announcingPeerPublicKey ed25519.PublicKey, record *KeywordRecord, now time.Time) (valid bool) {
	if len(announcingPeerPublicKey) != ed25519.PublicKeySize {
		return false
	}

	if count := len(record.BlockNumbers()); count < 1 || count > KeywordRecordBlocksMax {
		return false
	}

	if !KeywordRecordTimeValid(record.Time, now) {
		return false
	}

	return ed25519.Verify(announcingPeerPublicKey, keywordRecordSigned(record), record.Signature[:])
}

// encodeKeywordRecord returns the keyword record as it is encoded in C_STORE_KEYWORD.
func encodeKeywordRecord(record *KeywordRecord) (data []byte) {
	data = make([]byte, 0, keywordRecordHeaderSize+8*len(record.Blocks)+ed25519.SignatureSize)
	data = append(data, record.Key[:]...)

	return appendKeywordRecordInfo(data, record)
}

// appendKeywordRecordInfo appends the fields of the keyword record that follow its key: version, time, count byte, block numbers and signature.
// They follow the peer record of an announcing peer in C_RESPONSE_KEYWORD.
func appendKeywordRecordInfo(data []byte, record *KeywordRecord) []byte {
	data = binary.LittleEndian.AppendUint64(data, record.Version)
	data = binary.LittleEndian.AppendUint32(data, record.Time)
	data = append(data, record.CountByte)
	for _, block := range record.BlockNumbers() {
		data = binary.LittleEndian.AppendUint64(data, block)
	}

	return append(data, record.Signature[:]...)
}

// decodeKeywordRecordInfo decodes the fields of a keyword record that follow its key, at the start of data. It returns their size, which follows from the count of block numbers.
func decodeKeywordRecordInfo(data []byte, record *KeywordRecord) (size int, valid bool) {
	if len(data) < keywordRecordInfoSize {
		return 0, false
	}

	record.Version = binary.LittleEndian.Uint64(data[0:8])
	record.Time = binary.LittleEndian.Uint32(data[8:12])
	record.CountByte = data[12]

	blocks := record.BlockNumbers()
	size = keywordRecordInfoSize + 8*len(blocks)
	if len(data) < size {
		return 0, false
	}

	for n := range blocks {
		blocks[n] = binary.LittleEndian.Uint64(data[13+8*n : 13+8*n+8])
	}
	copy(record.Signature[:], data[size-ed25519.SignatureSize:size])

	return size, true
}

// decodeKeywordRecords decodes the list of keyword records of C_STORE_KEYWORD. The records follow one another; the size of each follows from its count of block numbers.
func decodeKeywordRecords(data []byte) (records []KeywordRecord, valid bool) {
	for len(data) > 0 {
		if len(data) < HashSize {
			return nil, false
		}

		var record KeywordRecord
		copy(record.Key[:], data[:HashSize])

		size, valid := decodeKeywordRecordInfo(data[HashSize:], &record)
		if !valid {
			return nil, false
		}

		records = append(records, record)
		data = data[HashSize+size:]
	}

	return records, true
}
