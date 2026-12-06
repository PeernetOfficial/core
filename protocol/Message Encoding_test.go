/*
File Name:  Message Encoding_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Round-trip tests of the Announcement and Response messages.
*/

package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"
)

func testKey(t *testing.T) ed25519.PublicKey {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

// testKeys returns count keys of a find request with the limit.
func testKeys(t *testing.T, limit uint8, count int) (keys []FindKey) {
	for n := 0; n < count; n++ {
		keys = append(keys, FindKey{Key: testKey(t), Limit: limit})
	}
	return keys
}

// testPeerRecord returns a peer record with one IPv4 and one IPv6 address.
func testPeerRecord(t *testing.T, n int) PeerRecord {
	return testPeerRecordAddresses(t, n, 1, 1)
}

// testPeerRecordAddresses returns a peer record with the given count of addresses per family.
func testPeerRecordAddresses(t *testing.T, n, countIPv4, countIPv6 int) PeerRecord {
	record := PeerRecord{PublicKey: testKey(t), Features: 1<<FeatureIPv4Listen | 1<<FeatureIPv6Listen}

	for m := 0; m < countIPv4; m++ {
		record.IPv4 = append(record.IPv4, PeerRecordAddress{IP: net.IPv4(203, 0, byte(113+m), byte(n)).To4(), Port: uint16(1000 + 10*n + m), PortReportedInternal: uint16(2000 + 10*n + m), PortReportedExternal: uint16(3000 + 10*n + m)})
	}
	for m := 0; m < countIPv6; m++ {
		record.IPv6 = append(record.IPv6, PeerRecordAddress{IP: net.IP{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(m), 0, byte(n)}, Port: uint16(4000 + 10*n + m), PortReportedInternal: uint16(5000 + 10*n + m), PortReportedExternal: uint16(6000 + 10*n + m)})
	}

	return record
}

// responseWithRecord returns a response message with a single response record of the given raw data.
func responseWithRecord(recordType uint8, data []byte) *MessageRaw {
	raw := append(make([]byte, announcementPayloadHeaderSize), sequenceLastFlag|1, recordType, byte(len(data)), byte(len(data)>>8))
	raw = append(raw, data...)

	msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
	msg.Payload = raw
	return msg
}

func decodeAll(t *testing.T, packets [][]byte) (results []*MessageAnnouncement) {
	for _, packet := range packets {
		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandAnnouncement}}
		msg.Payload = packet
		result, err := DecodeAnnouncement(msg)
		if err != nil {
			t.Fatalf("DecodeAnnouncement: %s", err)
		}
		results = append(results, result)
	}
	return results
}

func TestAnnouncementHeader(t *testing.T) {
	packets := EncodeAnnouncement(true, nil, 1<<FeatureIPv4Listen, 7, 3, "Test Client/1.0")
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}

	// header per whitepaper: 23 bytes + User Agent + count byte
	if len(packets[0]) != announcementPayloadHeaderSize+len("Test Client/1.0")+1 {
		t.Fatalf("unexpected size %d", len(packets[0]))
	}
	// version at offset 2, height at offset 10
	if binary.LittleEndian.Uint64(packets[0][2:10]) != 3 || binary.LittleEndian.Uint64(packets[0][10:18]) != 7 || packets[0][22] != byte(len("Test Client/1.0")) {
		t.Fatal("header fields at wrong offsets")
	}
	if packets[0][len(packets[0])-1] != 0 {
		t.Fatal("record count must be 0 without requests, SEQUENCE_LAST must be 0 in an announcement")
	}

	result := decodeAll(t, packets)[0]
	if result.UserAgent != "Test Client/1.0" || result.BlockchainHeight != 7 || result.BlockchainVersion != 3 || result.Features != 1<<FeatureIPv4Listen || !result.Requests.IsEmpty() {
		t.Fatal("decoded header mismatch")
	}
}

func TestSelfReportedPorts(t *testing.T) {
	// The packet layer writes the ports into the payload header; the offsets must match the decoder.
	for _, sendUA := range []bool{false, true} {
		packets := EncodeAnnouncement(sendUA, &Requests{FindSelf: 5}, 0, 0, 0, "Test Client/1.0")
		packet := PacketRaw{Command: CommandAnnouncement, Payload: packets[0]}
		packet.SetSelfReportedPorts(20001, 443)

		result := decodeAll(t, [][]byte{packet.Payload})[0]
		if result.PortInternal != 20001 || result.PortExternal != 443 || result.FindSelf != 5 || sendUA && result.UserAgent != "Test Client/1.0" {
			t.Fatalf("self reported ports mismatch: %+v", result)
		}
	}
}

func TestAnnouncementRequests(t *testing.T) {
	requests := &Requests{
		FindSelf:        7,
		FindPeer:        testKeys(t, 5, 2),
		FindBlockchain:  testKeys(t, 20, 1),
		StoreBlockchain: []BlockchainRecord{{PublicKey: testKey(t), Version: 2, Count: 12, Flags: BlockchainFlagCompleteBlocks, Time: 1795000000}},
	}
	for n := range requests.StoreBlockchain[0].Signature {
		requests.StoreBlockchain[0].Signature[n] = byte(n + 1)
	}

	packets := EncodeAnnouncement(false, requests, 0, 0, 0, "")
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}
	if packets[0][announcementPayloadHeaderSize] != 4 {
		t.Fatalf("expected 4 records, got %d", packets[0][announcementPayloadHeaderSize])
	}

	// The records in the payload: type (1), size of data (2), data. The types are the numbers of the whitepaper.
	// The data of a find request starts with the limit (1), the keys follow at 1 + 32 * n.
	expected := []struct {
		recordType uint8
		size       int
		limit      uint8
		keys       []FindKey
	}{
		{0, 1, 7, nil},                           // A_FIND_SELF
		{1, 1 + 2*32, 5, requests.FindPeer},      // A_FIND_PEER
		{2, 1 + 32, 20, requests.FindBlockchain}, // B_FIND_BLOCKCHAIN
		{3, 117, 0, nil},                         // B_STORE_BLOCKCHAIN
	}
	offset := announcementPayloadHeaderSize + 1
	for n, record := range expected {
		if offset+recordHeaderSize > len(packets[0]) {
			t.Fatalf("record %d: payload too short", n)
		}
		if recordType, size := packets[0][offset], int(binary.LittleEndian.Uint16(packets[0][offset+1:offset+3])); recordType != record.recordType || size != record.size {
			t.Fatalf("record %d: type %d with %d bytes data, expected type %d with %d bytes", n, recordType, size, record.recordType, record.size)
		}
		if data := packets[0][offset+recordHeaderSize:]; record.limit > 0 {
			if data[0] != record.limit {
				t.Fatalf("record %d: limit %d at offset 0 of the data, expected %d", n, data[0], record.limit)
			}
			for k, find := range record.keys {
				if !bytes.Equal(data[1+32*k:1+32*k+32], find.Key) {
					t.Fatalf("record %d: key %d is not at offset %d of the data", n, k, 1+32*k)
				}
			}
		}
		offset += recordHeaderSize + record.size
	}
	if offset != len(packets[0]) {
		t.Fatalf("payload of %d bytes, expected %d", len(packets[0]), offset)
	}

	// The blockchain record is the last record: Peer ID of the blockchain (32), version (8), height (8), time (4), signature (64).
	store := requests.StoreBlockchain[0]
	if record := packets[0][offset-117:]; !bytes.Equal(record[0:32], store.PublicKey) || binary.LittleEndian.Uint64(record[32:40]) != 2 || binary.LittleEndian.Uint64(record[40:48]) != 12 || record[48] != 1 || binary.LittleEndian.Uint32(record[49:53]) != 1795000000 || !bytes.Equal(record[53:117], store.Signature[:]) {
		t.Fatal("blockchain record fields at wrong offsets")
	}

	result := decodeAll(t, packets)[0]
	if result.FindSelf != 7 || len(result.FindPeer) != 2 || len(result.FindBlockchain) != 1 || len(result.StoreBlockchain) != 1 {
		t.Fatal("record counts mismatch")
	}
	for n := range requests.FindPeer {
		if !bytes.Equal(result.FindPeer[n].Key, requests.FindPeer[n].Key) || result.FindPeer[n].Limit != 5 {
			t.Fatal("A_FIND_PEER key or limit mismatch")
		}
	}
	if !bytes.Equal(result.FindBlockchain[0].Key, requests.FindBlockchain[0].Key) || result.FindBlockchain[0].Limit != 20 {
		t.Fatal("B_FIND_BLOCKCHAIN key or limit mismatch")
	}
	if got := result.StoreBlockchain[0]; !got.PublicKey.Equal(store.PublicKey) || got.Version != 2 || got.Count != 12 || got.Flags != BlockchainFlagCompleteBlocks || got.Time != 1795000000 || got.Signature != store.Signature {
		t.Fatal("B_STORE_BLOCKCHAIN mismatch")
	}
}

func TestAnnouncementSplit(t *testing.T) {
	// 5000 keys = 160000 bytes: must be split over records (max 65535 bytes data) and messages (max ~65 KB)
	// With the lengths 0 to 31 of the User Agent, the space left in a message is at each remainder of the key size once.
	keys := testKeys(t, 5, 5000)

	for userAgent := 0; userAgent < 32; userAgent++ {
		packets := EncodeAnnouncement(true, &Requests{FindPeer: keys}, 0, 0, 0, string(bytes.Repeat([]byte{'a'}, userAgent)))
		if len(packets) < 3 {
			t.Fatalf("User Agent of %d bytes: expected at least 3 packets, got %d", userAgent, len(packets))
		}

		var decoded []FindKey
		for _, packet := range packets {
			if len(packet) > messagePayloadMax {
				t.Fatalf("User Agent of %d bytes: message of %d bytes", userAgent, len(packet))
			}
		}
		for _, result := range decodeAll(t, packets) {
			decoded = append(decoded, result.FindPeer...)
		}
		if len(decoded) != len(keys) {
			t.Fatalf("User Agent of %d bytes: expected %d keys, got %d", userAgent, len(keys), len(decoded))
		}
		for n := range keys {
			if !bytes.Equal(decoded[n].Key, keys[n].Key) || decoded[n].Limit != 5 {
				t.Fatalf("User Agent of %d bytes: key %d mismatch", userAgent, n)
			}
		}
	}
}

// TestAnnouncementLimit checks the limit of the find requests: keys of one limit share a request record, the limit is the first byte of its data,
// and a request with the limit 0 is skipped when decoding.
func TestAnnouncementLimit(t *testing.T) {
	// Keys with the limits 5, 5, 20, 255 are 3 request records.
	keys := append(append(testKeys(t, 5, 2), testKeys(t, 20, 1)...), testKeys(t, 255, 1)...)
	packets := EncodeAnnouncement(false, &Requests{FindBlockchain: keys}, 0, 0, 0, "")
	if len(packets) != 1 || packets[0][announcementPayloadHeaderSize] != 3 {
		t.Fatalf("%d packets with %d records, expected 1 with 3", len(packets), packets[0][announcementPayloadHeaderSize])
	}

	offset := announcementPayloadHeaderSize + 1
	for n, expected := range []struct {
		limit uint8
		size  int
	}{{5, 1 + 2*32}, {20, 1 + 32}, {255, 1 + 32}} {
		if recordType, size, limit := packets[0][offset], int(binary.LittleEndian.Uint16(packets[0][offset+1:offset+3])), packets[0][offset+3]; recordType != RequestBFindBlockchain || size != expected.size || limit != expected.limit {
			t.Fatalf("record %d: type %d with %d bytes data and limit %d, expected %d bytes and limit %d", n, recordType, size, limit, expected.size, expected.limit)
		}
		offset += recordHeaderSize + expected.size
	}

	result := decodeAll(t, packets)[0]
	if len(result.FindBlockchain) != len(keys) || result.FindSelf != 0 || len(result.FindPeer) != 0 {
		t.Fatalf("decoded requests %+v", result.Requests)
	}
	for n := range keys {
		if !bytes.Equal(result.FindBlockchain[n].Key, keys[n].Key) || result.FindBlockchain[n].Limit != keys[n].Limit {
			t.Fatalf("key %d: limit %d, expected %d", n, result.FindBlockchain[n].Limit, keys[n].Limit)
		}
	}

	// A request with the limit 0 is skipped. The requests after it are decoded.
	key := testKey(t)
	raw := append(make([]byte, announcementPayloadHeaderSize), 5)
	raw = append(raw, RequestAFindSelf, 1, 0, 0)
	raw = append(append(raw, RequestAFindPeer, 33, 0, 0), testKey(t)...)
	raw = append(append(raw, RequestBFindBlockchain, 33, 0, 0), testKey(t)...)
	raw = append(raw, RequestAFindPeer, 1, 0, 0)
	raw = append(append(raw, RequestAFindPeer, 33, 0, 3), key...)

	result = decodeAll(t, [][]byte{raw})[0]
	if result.FindSelf != 0 || len(result.FindBlockchain) != 0 || len(result.FindPeer) != 1 || !bytes.Equal(result.FindPeer[0].Key, key) || result.FindPeer[0].Limit != 3 {
		t.Fatalf("requests with the limit 0: decoded %+v", result.Requests)
	}

	// An announcement whose find requests all have the limit 0 has no requests.
	raw[announcementPayloadHeaderSize] = 4
	if result = decodeAll(t, [][]byte{raw})[0]; !result.Requests.IsEmpty() {
		t.Fatalf("requests with the limit 0 only: decoded %+v", result.Requests)
	}

	// An announcement with A_FIND_SELF has a request.
	if (&Requests{FindSelf: 1}).IsEmpty() || !(&Requests{}).IsEmpty() {
		t.Fatal("IsEmpty: A_FIND_SELF is not counted as request")
	}

	// Of several A_FIND_SELF records the highest limit counts.
	raw = append(make([]byte, announcementPayloadHeaderSize), 3, RequestAFindSelf, 1, 0, 3, RequestAFindSelf, 1, 0, 9, RequestAFindSelf, 1, 0, 0)
	if result = decodeAll(t, [][]byte{raw})[0]; result.FindSelf != 9 {
		t.Fatalf("several A_FIND_SELF records: limit %d, expected 9", result.FindSelf)
	}
}

func TestAnnouncementUnknownRecord(t *testing.T) {
	// Types 6 and 7 are not assigned.
	for _, unknown := range []struct {
		recordType uint8
		size       int
	}{{200, 5}, {6, 41}, {7, 32}} {
		packets := EncodeAnnouncement(false, &Requests{FindSelf: 5}, 0, 0, 0, "")
		raw := packets[0]

		// append a record of the unknown type, then a known A_FIND_PEER record
		raw[announcementPayloadHeaderSize] = 3
		raw = append(raw, unknown.recordType, byte(unknown.size), 0)
		raw = append(raw, bytes.Repeat([]byte{0xFF}, unknown.size)...)
		key := testKey(t)
		raw = append(raw, RequestAFindPeer, 33, 0, 5)
		raw = append(raw, key...)

		result := decodeAll(t, [][]byte{raw})[0]
		if result.FindSelf != 5 || len(result.FindPeer) != 1 || !bytes.Equal(result.FindPeer[0].Key, key) || len(result.FindBlockchain) != 0 || len(result.StoreBlockchain) != 0 || len(result.FindKeyword) != 0 || len(result.StoreKeyword) != 0 {
			t.Fatalf("record of unknown type %d was not skipped correctly", unknown.recordType)
		}
	}
}

func TestAnnouncementInvalid(t *testing.T) {
	invalid := [][]byte{
		make([]byte, announcementPayloadHeaderSize),                                              // missing count byte
		append(make([]byte, announcementPayloadHeaderSize), 1),                                   // count 1 but no record
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindPeer, 32, 0, 1, 2, 3), // record data overflow
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindPeer, 3, 0, 1, 2, 3),  // key list not a multiple of 32
		// find request without limit: no data, or keys only
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindSelf, 0, 0),
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindPeer, 0, 0),
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestBFindBlockchain, 0, 0),
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindPeer, 32, 0), make([]byte, 32)...),
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestBFindBlockchain, 64, 0), make([]byte, 64)...),
		// A_FIND_SELF with data after the limit
		append(make([]byte, announcementPayloadHeaderSize), 1, RequestAFindSelf, 2, 0, 5, 0),
		// list of blockchain records not a multiple of 117
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestBStoreBlockchain, 32, 0), make([]byte, 32)...),
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestBStoreBlockchain, 48, 0), make([]byte, 48)...),
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestBStoreBlockchain, 116, 0), make([]byte, 116)...),
		append(append(make([]byte, announcementPayloadHeaderSize), 1, RequestBStoreBlockchain, 118, 0), make([]byte, 118)...),
	}
	invalid[0][22] = 0

	for n, raw := range invalid {
		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandAnnouncement}}
		msg.Payload = raw
		if _, err := DecodeAnnouncement(msg); err == nil {
			t.Fatalf("invalid announcement %d accepted", n)
		}
	}
}

func TestResponseRecords(t *testing.T) {
	keyPeer := testKey(t)
	keyBlockchain := testKey(t)
	keyFile := HashData([]byte("some file"))

	records := []ResponseRecord{
		{Type: ResponseASelf, Closest: []PeerRecord{testPeerRecord(t, 1), testPeerRecordAddresses(t, 2, 3, 3)}, IsLast: true},
		{Type: ResponseASelf, Closest: []PeerRecord{testPeerRecordAddresses(t, 3, 1, 0)}, IsLast: false},
		{Type: ResponseAPeer, Key: keyPeer, Closest: []PeerRecord{testPeerRecordAddresses(t, 4, 2, 0), testPeerRecordAddresses(t, 5, 0, 2)}, IsLast: true},
		{Type: ResponseAPeer, Key: keyPeer, Closest: []PeerRecord{testPeerRecord(t, 6)}, IsLast: false},
		{Type: ResponseAPeer, Key: keyFile, IsLast: true}, // not found
		{Type: ResponseBBlockchain, Key: keyBlockchain, Storing: []StoringPeer{{PeerRecord: testPeerRecordAddresses(t, 7, 0, 0), Record: BlockchainRecord{Version: 1, Count: 10, Flags: BlockchainFlagCompleteFiles, Time: 1795000001, Signature: [64]byte{1, 2, 3}}}, {PeerRecord: testPeerRecord(t, 8), Record: BlockchainRecord{Version: 2, Count: 11, Flags: BlockchainFlagCompleteFiles, Time: 1795000002, Signature: [64]byte{63: 4}}}}, IsLast: true},
		{Type: ResponseBBlockchain, Key: keyBlockchain, Storing: []StoringPeer{{PeerRecord: testPeerRecordAddresses(t, 9, 0, 1), Record: BlockchainRecord{Version: 3, Count: 12, Flags: BlockchainFlagCompleteFiles, Time: 1795000003, Signature: [64]byte{5}}}}, IsLast: false},
		{Type: ResponseBBlockchain, Key: keyFile, IsLast: true}, // not found
	}

	packets, err := EncodeResponse(true, records, 1<<FeatureIPv6Listen, 5, 1, "Test Client/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}

	msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
	msg.Payload = packets[0]
	result, err := DecodeResponse(msg)
	if err != nil {
		t.Fatalf("DecodeResponse: %s", err)
	}

	if !result.SequenceLast || result.UserAgent != "Test Client/1.0" || result.BlockchainHeight != 5 || result.BlockchainVersion != 1 {
		t.Fatal("header mismatch")
	}
	if len(result.Records) != len(records) {
		t.Fatalf("expected %d records, got %d", len(records), len(result.Records))
	}

	for n, record := range result.Records {
		want := records[n]
		if record.Type != want.Type || !bytes.Equal(record.Key, want.Key) || record.IsLast != want.IsLast || len(record.Closest) != len(want.Closest) || len(record.Storing) != len(want.Storing) {
			t.Fatalf("record %d mismatch: %+v", n, record)
		}
		for m := range want.Closest {
			comparePeerRecord(t, &record.Closest[m], &want.Closest[m])
		}
		for m := range want.Storing {
			comparePeerRecord(t, &record.Storing[m].PeerRecord, &want.Storing[m].PeerRecord)
			if got, want := record.Storing[m].Record, want.Storing[m].Record; !bytes.Equal(got.PublicKey, record.Key) || got.Version != want.Version || got.Count != want.Count || got.Flags != want.Flags || got.Time != want.Time || got.Signature != want.Signature {
				t.Fatalf("record %d storing peer %d blockchain record mismatch", n, m)
			}
		}
	}
}

func comparePeerRecord(t *testing.T, got, want *PeerRecord) {
	equal := func(got, want []PeerRecordAddress) bool {
		if len(got) != len(want) {
			return false
		}
		for n := range want {
			if !got[n].IP.Equal(want[n].IP) || got[n].Port != want[n].Port || got[n].PortReportedInternal != want[n].PortReportedInternal || got[n].PortReportedExternal != want[n].PortReportedExternal {
				return false
			}
		}
		return true
	}

	if !got.PublicKey.Equal(want.PublicKey) || got.Features != want.Features || !equal(got.IPv4, want.IPv4) || !equal(got.IPv6, want.IPv6) {
		t.Fatalf("peer record mismatch:\n got %+v\nwant %+v", got, want)
	}
}

// TestPeerRecordSize checks the size and the layout of peer records by their address counts.
func TestPeerRecordSize(t *testing.T) {
	tests := []struct {
		countIPv4, countIPv6, size int
	}{
		{1, 0, 44},
		{0, 1, 56},
		{1, 1, 66},
		{3, 3, 130},
		{0, 0, 34},
	}

	for _, test := range tests {
		want := testPeerRecordAddresses(t, 1, test.countIPv4, test.countIPv6)

		raw, err := encodePeerRecord(nil, &want)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != test.size || want.Size() != test.size {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: encoded %d bytes, Size() %d, expected %d", test.countIPv4, test.countIPv6, len(raw), want.Size(), test.size)
		}

		// layout: Peer ID, features, address counts, IPv4 addresses, IPv6 addresses
		if !bytes.Equal(raw[0:32], want.PublicKey) || raw[32] != want.Features || raw[33] != byte(test.countIPv4|test.countIPv6<<2) {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: fields at wrong offsets", test.countIPv4, test.countIPv6)
		}
		if test.countIPv4 > 0 && (!bytes.Equal(raw[34:38], want.IPv4[0].IP.To4()) || binary.LittleEndian.Uint16(raw[38:40]) != want.IPv4[0].Port || binary.LittleEndian.Uint16(raw[40:42]) != want.IPv4[0].PortReportedInternal || binary.LittleEndian.Uint16(raw[42:44]) != want.IPv4[0].PortReportedExternal) {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: IPv4 address at wrong offsets", test.countIPv4, test.countIPv6)
		}
		if o := 34 + 10*test.countIPv4; test.countIPv6 > 0 && (!bytes.Equal(raw[o:o+16], want.IPv6[0].IP) || binary.LittleEndian.Uint16(raw[o+16:o+18]) != want.IPv6[0].Port || binary.LittleEndian.Uint16(raw[o+18:o+20]) != want.IPv6[0].PortReportedInternal || binary.LittleEndian.Uint16(raw[o+20:o+22]) != want.IPv6[0].PortReportedExternal) {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: IPv6 address at wrong offsets", test.countIPv4, test.countIPv6)
		}

		var got PeerRecord
		size, err := decodePeerRecord(append(raw, 0xFF, 0xFF), &got)
		if err != nil || size != test.size {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: decoded size %d (%v), expected %d", test.countIPv4, test.countIPv6, size, err, test.size)
		}
		comparePeerRecord(t, &got, &want)

		// a peer record cut short is rejected
		if _, err := decodePeerRecord(raw[:len(raw)-1], &got); err == nil {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: truncated peer record accepted", test.countIPv4, test.countIPv6)
		}

		// storing peer record in B_RESPONSE_BLOCKCHAIN: peer record followed by version (8), height (8), time (4) and signature (64)
		key := testKey(t)
		signature := [64]byte{0: 0xA1, 63: 0xA2}
		data, err := encodeResponseRecord(&ResponseRecord{Type: ResponseBBlockchain, Key: key, Storing: []StoringPeer{{PeerRecord: want, Record: BlockchainRecord{Version: 3, Count: 7, Flags: 0x82, Time: 1795000000, Signature: signature}}}, IsLast: true})
		if err != nil {
			t.Fatal(err)
		}
		if o := 33 + test.size; len(data) != o+85 || binary.LittleEndian.Uint64(data[o:]) != 3 || binary.LittleEndian.Uint64(data[o+8:]) != 7 || data[o+16] != 0x82 || binary.LittleEndian.Uint32(data[o+17:]) != 1795000000 || !bytes.Equal(data[o+21:o+85], signature[:]) {
			t.Fatalf("%d IPv4 + %d IPv6 addresses: storing peer record in B_RESPONSE_BLOCKCHAIN of %d bytes", test.countIPv4, test.countIPv6, len(data)-33)
		}
	}
}

// TestResponseCounts checks the one-byte count of peer records at its offset in the response data. The peer records follow it.
func TestResponseCounts(t *testing.T) {
	key := testKey(t)
	closest := []PeerRecord{testPeerRecord(t, 1), testPeerRecord(t, 2), testPeerRecord(t, 3)}
	storing := []StoringPeer{{PeerRecord: testPeerRecord(t, 4), Record: BlockchainRecord{Count: 10, Version: 1}}, {PeerRecord: testPeerRecord(t, 5), Record: BlockchainRecord{Count: 11, Version: 2}}}

	tests := []struct {
		record ResponseRecord
		offset int    // offset of the count
		counts []byte // expected count byte
	}{
		{ResponseRecord{Type: ResponseASelf, Closest: closest, IsLast: true}, 0, []byte{0x80 | 3}},
		{ResponseRecord{Type: ResponseASelf, Closest: closest}, 0, []byte{3}},
		{ResponseRecord{Type: ResponseASelf, IsLast: true}, 0, []byte{0x80}},
		{ResponseRecord{Type: ResponseAPeer, Key: key, Closest: closest, IsLast: true}, 32, []byte{0x80 | 3}},
		{ResponseRecord{Type: ResponseAPeer, Key: key, Closest: closest}, 32, []byte{3}},
		{ResponseRecord{Type: ResponseAPeer, Key: key, IsLast: true}, 32, []byte{0x80}}, // not found
		{ResponseRecord{Type: ResponseBBlockchain, Key: key, Storing: storing, IsLast: true}, 32, []byte{0x80 | 2}},
		{ResponseRecord{Type: ResponseBBlockchain, Key: key, Storing: storing}, 32, []byte{2}},
		{ResponseRecord{Type: ResponseBBlockchain, Key: key, IsLast: true}, 32, []byte{0x80}}, // not found
	}

	for n, test := range tests {
		data, err := encodeResponseRecord(&test.record)
		if err != nil {
			t.Fatal(err)
		}

		size := test.offset + len(test.counts) + len(test.record.Closest)*66 + len(test.record.Storing)*(66+85)
		if len(data) != size || !bytes.Equal(data[test.offset:test.offset+len(test.counts)], test.counts) {
			t.Fatalf("test %d: %d bytes with counts %v, expected %d bytes with counts %v", n, len(data), data[test.offset:test.offset+len(test.counts)], size, test.counts)
		}

		result, err := DecodeResponse(responseWithRecord(test.record.Type, data))
		if err != nil || len(result.Records) != 1 {
			t.Fatalf("test %d: DecodeResponse: %v", n, err)
		}
		if record := result.Records[0]; record.IsLast != test.record.IsLast || len(record.Closest) != len(test.record.Closest) || len(record.Storing) != len(test.record.Storing) {
			t.Fatalf("test %d: decoded record mismatch: %+v", n, record)
		}
	}
}

// TestResponseTrailingData checks that data after the counted peer records is ignored.
func TestResponseTrailingData(t *testing.T) {
	key := testKey(t)
	records := []ResponseRecord{
		{Type: ResponseASelf, Closest: []PeerRecord{testPeerRecord(t, 1)}, IsLast: true},
		{Type: ResponseAPeer, Key: key, Closest: []PeerRecord{testPeerRecord(t, 2), testPeerRecordAddresses(t, 3, 3, 3)}, IsLast: true},
		{Type: ResponseAPeer, Key: key, IsLast: true}, // not found
		{Type: ResponseBBlockchain, Key: key, Storing: []StoringPeer{{PeerRecord: testPeerRecordAddresses(t, 4, 0, 0), Record: BlockchainRecord{Count: 10, Version: 1}}}, IsLast: true},
	}

	for n := range records {
		want := records[n]
		data, err := encodeResponseRecord(&want)
		if err != nil {
			t.Fatal(err)
		}

		// The trailing data has the size of a peer record without addresses and of one with addresses.
		for _, trailing := range [][]byte{{0xFF}, make([]byte, 34), bytes.Repeat([]byte{0xFF}, 66)} {
			result, err := DecodeResponse(responseWithRecord(want.Type, append(append([]byte{}, data...), trailing...)))
			if err != nil || len(result.Records) != 1 {
				t.Fatalf("record %d with %d bytes trailing data: %v", n, len(trailing), err)
			}

			record := result.Records[0]
			if record.IsLast != want.IsLast || len(record.Closest) != len(want.Closest) || len(record.Storing) != len(want.Storing) {
				t.Fatalf("record %d with %d bytes trailing data: decoded record mismatch: %+v", n, len(trailing), record)
			}
			for m := range want.Closest {
				comparePeerRecord(t, &record.Closest[m], &want.Closest[m])
			}
			for m := range want.Storing {
				comparePeerRecord(t, &record.Storing[m].PeerRecord, &want.Storing[m].PeerRecord)
			}
		}
	}
}

// TestResponseEncodeLimits checks that the encoder refuses what the counts cannot express.
func TestResponseEncodeLimits(t *testing.T) {
	key := testKey(t)

	// 3 addresses per family are the maximum
	for _, counts := range [][2]int{{4, 0}, {0, 4}, {4, 4}} {
		record := testPeerRecordAddresses(t, 1, counts[0], counts[1])
		if _, err := encodePeerRecord(nil, &record); err == nil {
			t.Fatalf("peer record with %d IPv4 and %d IPv6 addresses accepted", counts[0], counts[1])
		}
		if _, err := EncodeResponse(false, []ResponseRecord{{Type: ResponseAPeer, Key: key, Closest: []PeerRecord{record}, IsLast: true}}, 0, 0, 0, ""); err == nil {
			t.Fatalf("response with a peer record with %d IPv4 and %d IPv6 addresses accepted", counts[0], counts[1])
		}
	}

	// 127 peer records per response record are the maximum
	peers := func(count int) (closest []PeerRecord, storing []StoringPeer) {
		for n := 0; n < count; n++ {
			closest = append(closest, testPeerRecordAddresses(t, n, 1, 0))
			storing = append(storing, StoringPeer{PeerRecord: testPeerRecordAddresses(t, n, 1, 0)})
		}
		return
	}
	closest127, storing127 := peers(127)
	closest128, storing128 := peers(128)

	accepted := []ResponseRecord{
		{Type: ResponseASelf, Closest: closest127, IsLast: true},
		{Type: ResponseAPeer, Key: key, Closest: closest127, IsLast: true},
		{Type: ResponseBBlockchain, Key: key, Storing: storing127, IsLast: true},
	}
	for n := range accepted {
		data, err := encodeResponseRecord(&accepted[n])
		if err != nil {
			t.Fatalf("record %d with 127 peer records refused: %s", n, err)
		}
		result, err := DecodeResponse(responseWithRecord(accepted[n].Type, data))
		if err != nil || len(result.Records) != 1 || len(result.Records[0].Closest) != len(accepted[n].Closest) || len(result.Records[0].Storing) != len(accepted[n].Storing) || !result.Records[0].IsLast {
			t.Fatalf("record %d with 127 peer records: decode mismatch (%v)", n, err)
		}
	}

	refused := []ResponseRecord{
		{Type: ResponseASelf, Closest: closest128, IsLast: true},
		{Type: ResponseAPeer, Key: key, Closest: closest128, IsLast: true},
		{Type: ResponseBBlockchain, Key: key, Storing: storing128, IsLast: true},
	}
	for n := range refused {
		if _, err := encodeResponseRecord(&refused[n]); err == nil {
			t.Fatalf("record %d with 128 peer records accepted", n)
		}
	}

	// B_RESPONSE_BLOCKCHAIN carries storing peers, the other records closest peers
	refused = []ResponseRecord{
		{Type: ResponseBBlockchain, Key: key, Closest: closest127[:1], IsLast: true},
		{Type: ResponseBBlockchain, Key: key, Storing: storing127[:1], Closest: closest127[:1], IsLast: true},
		{Type: ResponseASelf, Storing: storing127[:1], IsLast: true},
		{Type: ResponseAPeer, Key: key, Storing: storing127[:1], Closest: closest127[:1], IsLast: true},
	}
	for n := range refused {
		if _, err := encodeResponseRecord(&refused[n]); err == nil {
			t.Fatalf("record %d with peer records of another response record type accepted", n)
		}
	}

	// an address of the wrong family
	record := testPeerRecordAddresses(t, 1, 1, 1)
	record.IPv4[0].IP, record.IPv6[0].IP = record.IPv6[0].IP, record.IPv4[0].IP
	if _, err := encodePeerRecord(nil, &record); err == nil {
		t.Fatal("peer record with addresses of the wrong family accepted")
	}
}

func TestResponseEmpty(t *testing.T) {
	packets, err := EncodeResponse(false, nil, 0, 0, 0, "")
	if err != nil || len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d (%v)", len(packets), err)
	}
	if packets[0][announcementPayloadHeaderSize] != sequenceLastFlag {
		t.Fatal("empty response must carry count 0 with SEQUENCE_LAST")
	}

	msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
	msg.Payload = packets[0]
	result, err := DecodeResponse(msg)
	if err != nil || !result.SequenceLast || len(result.Records) != 0 {
		t.Fatal("empty response decode mismatch")
	}
}

func TestResponseSplit(t *testing.T) {
	// 40 records of 100 closest peers each = 40 * (32+1+6600) bytes: must be split over messages, only the last with SEQUENCE_LAST
	var records []ResponseRecord
	for n := 0; n < 40; n++ {
		record := ResponseRecord{Type: ResponseAPeer, Key: testKey(t), IsLast: true}
		for m := 0; m < 100; m++ {
			record.Closest = append(record.Closest, testPeerRecord(t, m))
		}
		records = append(records, record)
	}

	packets, err := EncodeResponse(true, records, 0, 0, 0, "Test Client/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) < 4 {
		t.Fatalf("expected at least 4 packets, got %d", len(packets))
	}

	total := 0
	for n, packet := range packets {
		if len(packet) > messagePayloadMax {
			t.Fatalf("packet %d exceeds the maximum payload", n)
		}
		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
		msg.Payload = packet
		result, err := DecodeResponse(msg)
		if err != nil {
			t.Fatalf("DecodeResponse packet %d: %s", n, err)
		}
		if result.SequenceLast != (n == len(packets)-1) {
			t.Fatalf("packet %d: SEQUENCE_LAST wrong", n)
		}
		for _, record := range result.Records {
			if !bytes.Equal(record.Key, records[total].Key) || len(record.Closest) != 100 {
				t.Fatalf("record %d mismatch", total)
			}
			total++
		}
	}
	if total != len(records) {
		t.Fatalf("expected %d records, got %d", len(records), total)
	}
}

// TestResponseSizeTarget checks that a response is split over messages so that a packet stays within 1232 bytes, and that a single record above that size is sent in a message of its own.
func TestResponseSizeTarget(t *testing.T) {
	// 7 records of 5 closest peers with one IPv4 and one IPv6 address each: 3 + 32 + 1 + 5 * 66 = 366 bytes per record.
	var records []ResponseRecord
	for n := 0; n < 7; n++ {
		record := ResponseRecord{Type: ResponseAPeer, Key: testKey(t), IsLast: true}
		for m := 0; m < 5; m++ {
			record.Closest = append(record.Closest, testPeerRecord(t, m))
		}
		records = append(records, record)
	}

	// A record of 20 closest peers: 3 + 32 + 1 + 20 * 66 = 1356 bytes.
	large := ResponseRecord{Type: ResponseAPeer, Key: testKey(t), IsLast: true}
	for m := 0; m < 20; m++ {
		large.Closest = append(large.Closest, testPeerRecord(t, m))
	}
	records = append(records, large, records[0])

	packets, err := EncodeResponse(true, records, 0, 0, 0, "Test Client/1.0")
	if err != nil {
		t.Fatal(err)
	}

	// The header with the User Agent and the record count is 39 bytes: 3 records fit into a payload of 1232 - 68 bytes.
	expected := []int{3, 3, 1, 1, 1}
	if len(packets) != len(expected) {
		t.Fatalf("%d packets, expected %d", len(packets), len(expected))
	}

	total := 0
	for n, packet := range packets {
		// The packet of the record of 1356 bytes is the one above 1232 bytes.
		if size := len(packet) + PacketLengthMin; (size > 1232) != (n == 3) {
			t.Fatalf("packet %d: %d bytes", n, size)
		}

		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
		msg.Payload = packet
		result, err := DecodeResponse(msg)
		if err != nil {
			t.Fatalf("DecodeResponse packet %d: %s", n, err)
		}
		if len(result.Records) != expected[n] || result.SequenceLast != (n == len(packets)-1) || result.UserAgent != "Test Client/1.0" {
			t.Fatalf("packet %d: %d records, SEQUENCE_LAST %t, expected %d records", n, len(result.Records), result.SequenceLast, expected[n])
		}
		for _, record := range result.Records {
			if !bytes.Equal(record.Key, records[total].Key) || len(record.Closest) != len(records[total].Closest) {
				t.Fatalf("record %d mismatch", total)
			}
			total++
		}
	}

	// 3 records of 366 bytes: with a User Agent of 42 bytes the payload is 23 + 42 + 1 + 3 * 366 = 1164 bytes, a packet of 1232 bytes. One byte more starts a second message.
	for _, test := range []struct {
		userAgent int
		packets   int
	}{{42, 1}, {43, 2}} {
		packets, err := EncodeResponse(true, records[:3], 0, 0, 0, string(bytes.Repeat([]byte{'a'}, test.userAgent)))
		if err != nil {
			t.Fatal(err)
		}
		if len(packets) != test.packets || test.packets == 1 && len(packets[0])+PacketLengthMin != 1232 {
			t.Fatalf("User Agent of %d bytes: %d packets, the first of %d bytes, expected %d packets", test.userAgent, len(packets), len(packets[0])+PacketLengthMin, test.packets)
		}
	}

	// A record above the size alone is one message.
	if packets, err := EncodeResponse(true, []ResponseRecord{large}, 0, 0, 0, "Test Client/1.0"); err != nil || len(packets) != 1 {
		t.Fatalf("record above the size: %d packets (%v), expected 1", len(packets), err)
	}
}

func TestResponseInvalid(t *testing.T) {
	// a count that runs past the data
	key := testKey(t)
	peer1, peer2 := testPeerRecord(t, 1), testPeerRecord(t, 2)
	raw1, _ := encodePeerRecord(nil, &peer1)
	raw2, _ := encodePeerRecord(nil, &peer2)

	join := func(parts ...[]byte) []byte {
		return bytes.Join(parts, nil)
	}

	overrun := []struct {
		recordType uint8
		data       []byte
	}{
		{ResponseASelf, []byte{0x80 | 1}},
		{ResponseASelf, join([]byte{0x80 | 2}, raw1)},
		{ResponseASelf, join([]byte{0x80 | 2}, raw1, raw2[:len(raw2)-1])},
		{ResponseAPeer, join(key, []byte{0x80 | 2})},
		{ResponseAPeer, join(key, []byte{0x80 | 2}, raw1, raw2[:33])},
		{ResponseBBlockchain, join(key, []byte{0x80 | 1}, raw1)},                   // version, height, time and signature missing
		{ResponseBBlockchain, join(key, []byte{0x80 | 1}, raw1, make([]byte, 16))}, // time and signature missing
		{ResponseBBlockchain, join(key, []byte{0x80 | 1}, raw1, make([]byte, 84))}, // signature cut short
		{ResponseBBlockchain, join(key, []byte{0x80 | 1})},                         // storing peer missing
		{ResponseBBlockchain, join(key, []byte{0x80 | 2}, raw1, make([]byte, 85))}, // second storing peer missing
		{ResponseBBlockchain, join(key, []byte{0x80 | 127})},                       // storing peers missing
		{ResponseBBlockchain, key},                                                 // count missing
		{ResponseAPeer, key[:31]},                                                  // key cut short
		{ResponseAPeer, key},                                                       // count missing
		// second storing peer cut short
		{ResponseBBlockchain, join(key, []byte{0x80 | 2}, raw1, make([]byte, 85), raw2[:len(raw2)-1])},
		{ResponseBBlockchain, join(key, []byte{0x80 | 2}, raw1, make([]byte, 85), raw2, make([]byte, 84))},
	}
	for n, test := range overrun {
		if _, err := DecodeResponse(responseWithRecord(test.recordType, test.data)); err == nil {
			t.Fatalf("overrun %d: record with a count that runs past the data accepted", n)
		}
	}

	// bits 4-7 of the address counts are reserved: they are ignored and the record decodes as without them
	for bit := 4; bit < 8; bit++ {
		reserved := append([]byte{}, raw1...)
		reserved[33] |= 1 << bit

		var record PeerRecord
		if size, err := decodePeerRecord(reserved, &record); err != nil || size != len(raw1) {
			t.Fatalf("peer record with bit %d of the address counts set: size %d (%v)", bit, size, err)
		}
		comparePeerRecord(t, &record, &peer1)

		result, err := DecodeResponse(responseWithRecord(ResponseAPeer, join(key, []byte{0x80 | 2}, reserved, raw2)))
		if err != nil || len(result.Records) != 1 || len(result.Records[0].Closest) != 2 {
			t.Fatalf("response with a peer record with bit %d of the address counts set: %v", bit, err)
		}
		comparePeerRecord(t, &result.Records[0].Closest[0], &peer1)
		comparePeerRecord(t, &result.Records[0].Closest[1], &peer2)

		result, err = DecodeResponse(responseWithRecord(ResponseBBlockchain, join(key, []byte{0x80 | 2}, reserved, make([]byte, 85), raw2, make([]byte, 85))))
		if err != nil || len(result.Records) != 1 || len(result.Records[0].Storing) != 2 || len(result.Records[0].Closest) != 0 {
			t.Fatalf("response with a storing peer record with bit %d of the address counts set: %v", bit, err)
		}
		comparePeerRecord(t, &result.Records[0].Storing[0].PeerRecord, &peer1)
		comparePeerRecord(t, &result.Records[0].Storing[1].PeerRecord, &peer2)
	}

	// an IPv4 address (IPv4-mapped) in the IPv6 addresses
	mapped := append([]byte{}, raw1...)
	copy(mapped[34+10:], net.ParseIP("203.0.113.7").To16())
	if _, err := DecodeResponse(responseWithRecord(ResponseAPeer, join(key, []byte{0x80 | 1}, mapped))); err == nil {
		t.Fatal("peer record with an IPv4 address in the IPv6 addresses accepted")
	}

	// unknown record type is skipped, following record decoded. Types 4 and 5 are not assigned.
	for _, unknown := range []uint8{200, 4, 5} {
		packets, _ := EncodeResponse(false, []ResponseRecord{{Type: ResponseASelf, IsLast: true}}, 0, 0, 0, "")
		raw := packets[0]
		raw[announcementPayloadHeaderSize] = sequenceLastFlag | 3
		raw = append(raw, unknown, 34, 0)
		raw = append(raw, join(key, []byte{0x80, 0})...)
		raw = append(raw, ResponseASelf, 1, 0, 0x80)

		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
		msg.Payload = raw
		result, err := DecodeResponse(msg)
		if err != nil || len(result.Records) != 2 || result.Records[1].Type != ResponseASelf || !result.Records[1].IsLast {
			t.Fatalf("record of unknown type %d not skipped: %v %+v", unknown, err, result)
		}
	}
}
