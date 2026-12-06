/*
File Name:  Blockchain Record_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

// TestBlockchainRecordSignature checks what the signature of a blockchain record is computed over, and that a record with a field, the signature or the storing peer changed is not valid.
func TestBlockchainRecordSignature(t *testing.T) {
	storingPublicKey, storingPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublicKey, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blockchain := testKey(t)

	now := time.Unix(1795000000, 0)
	version, count, flags, recordTime := uint64(2), uint64(12), uint8(BlockchainFlagCompleteBlocks), uint32(now.Unix())

	record := BlockchainRecordSign(storingPrivateKey, blockchain, version, count, flags, recordTime)

	if !record.PublicKey.Equal(blockchain) || record.Version != version || record.Count != count || record.Flags != flags || record.Time != recordTime {
		t.Fatalf("signed record has other fields: %+v", record)
	}

	// The signed data: the ASCII text SWARM_JOIN (10), Peer ID of the blockchain (32), version (8), count (8), flags (1), time (4).
	fields := append([]byte{}, blockchain...)
	fields = binary.LittleEndian.AppendUint64(fields, version)
	fields = binary.LittleEndian.AppendUint64(fields, count)
	fields = append(fields, flags)
	fields = binary.LittleEndian.AppendUint32(fields, recordTime)
	signed := append([]byte("SWARM_JOIN"), fields...)

	if len(signed) != 63 || !ed25519.Verify(storingPublicKey, signed, record.Signature[:]) {
		t.Fatal("signature does not verify over the text followed by the fields of the record")
	}

	if !BlockchainRecordValid(storingPublicKey, &record, now) {
		t.Fatal("valid blockchain record rejected")
	}

	// a changed field
	changes := map[string]func(changed *BlockchainRecord){
		"another Peer ID of the blockchain": func(changed *BlockchainRecord) { changed.PublicKey = testKey(t) },
		"another version":                   func(changed *BlockchainRecord) { changed.Version++ },
		"another count":                     func(changed *BlockchainRecord) { changed.Count++ },
		"COMPLETE_BLOCKS taken out":         func(changed *BlockchainRecord) { changed.Flags = 0 },
		"COMPLETE_FILES added":              func(changed *BlockchainRecord) { changed.Flags |= BlockchainFlagCompleteFiles },
		"bit 7 of the flags added":          func(changed *BlockchainRecord) { changed.Flags |= 0x80 },
		"another time":                      func(changed *BlockchainRecord) { changed.Time++ },
		"version and count exchanged":       func(changed *BlockchainRecord) { changed.Version, changed.Count = changed.Count, changed.Version },
	}
	for name, change := range changes {
		changed := record
		change(&changed)
		if BlockchainRecordValid(storingPublicKey, &changed, now) {
			t.Fatalf("blockchain record with %s accepted", name)
		}
	}

	// a changed signature
	for _, n := range []int{0, 31, 32, 63} {
		changed := record
		changed.Signature[n] ^= 1
		if BlockchainRecordValid(storingPublicKey, &changed, now) {
			t.Fatalf("blockchain record with byte %d of the signature changed accepted", n)
		}
	}

	// another storing peer
	if BlockchainRecordValid(otherPublicKey, &record, now) {
		t.Fatal("blockchain record accepted for a peer that did not sign it")
	}
	if other := BlockchainRecordSign(otherPrivateKey, blockchain, version, count, flags, recordTime); BlockchainRecordValid(storingPublicKey, &other, now) {
		t.Fatal("blockchain record signed by another peer accepted")
	}

	// a signature over the fields without the text
	withoutText := record
	copy(withoutText.Signature[:], ed25519.Sign(storingPrivateKey, fields))
	if BlockchainRecordValid(storingPublicKey, &withoutText, now) {
		t.Fatal("blockchain record with a signature over the fields without the text accepted")
	}

	// a Peer ID of invalid size
	short := record
	short.PublicKey = blockchain[:31]
	if BlockchainRecordValid(storingPublicKey[:31], &record, now) || BlockchainRecordValid(storingPublicKey, &short, now) {
		t.Fatal("blockchain record with a Peer ID of 31 bytes accepted")
	}
}

// TestBlockchainRecordFlags checks the flags of a blockchain record: bit 0 is COMPLETE_BLOCKS, bit 1 COMPLETE_FILES. A record that sets bits 2 to 7 is valid, and the bits are signed as they are.
func TestBlockchainRecordFlags(t *testing.T) {
	storingPublicKey, storingPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1795000000, 0)

	tests := []struct {
		flags                         uint8
		completeBlocks, completeFiles bool
	}{
		{0x00, false, false},
		{0x01, true, false},
		{0x02, false, true},
		{0x03, true, true},
		{0xFC, false, false},
		{0xFD, true, false},
		{0xFE, false, true},
		{0xFF, true, true},
	}

	for _, test := range tests {
		record := BlockchainRecordSign(storingPrivateKey, testKey(t), 1, 5, test.flags, uint32(now.Unix()))

		if !BlockchainRecordValid(storingPublicKey, &record, now) {
			t.Errorf("flags %#x: valid blockchain record rejected", test.flags)
		}
		if record.Flags != test.flags || record.CompleteBlocks() != test.completeBlocks || record.CompleteFiles() != test.completeFiles {
			t.Errorf("flags %#x: flags %#x, COMPLETE_BLOCKS %t, COMPLETE_FILES %t", test.flags, record.Flags, record.CompleteBlocks(), record.CompleteFiles())
		}
	}
}

// TestBlockchainRecordTime checks the time a blockchain record is valid: at most 24 hours in the past and at most 1 hour in the future.
func TestBlockchainRecordTime(t *testing.T) {
	storingPublicKey, storingPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blockchain := testKey(t)

	now := time.Unix(1795000000, 0)

	tests := []struct {
		offset int64 // time of the record relative to now, in seconds
		valid  bool
	}{
		{0, true},
		{-12 * 3600, true},
		{-24 * 3600, true},
		{-24*3600 - 1, false},
		{-365 * 24 * 3600, false},
		{1800, true},
		{3600, true},
		{3600 + 1, false},
		{365 * 24 * 3600, false},
	}

	for _, test := range tests {
		recordTime := uint32(now.Unix() + test.offset)
		record := BlockchainRecordSign(storingPrivateKey, blockchain, 1, 5, 0, recordTime)

		if valid := BlockchainRecordValid(storingPublicKey, &record, now); valid != test.valid {
			t.Errorf("blockchain record with time %d seconds from now: valid %t, expected %t", test.offset, valid, test.valid)
		}
		if valid := BlockchainRecordTimeValid(recordTime, now); valid != test.valid {
			t.Errorf("time %d seconds from now: valid %t, expected %t", test.offset, valid, test.valid)
		}
	}
}
