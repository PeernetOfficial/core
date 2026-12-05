/*
File Name:  Keyword Record_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

// testKeywordRecord returns a keyword record with count block numbers that is signed with a new key, and the Peer ID of that key.
func testKeywordRecord(t *testing.T, count int, recordTime uint32) (record KeywordRecord, publicKey ed25519.PublicKey) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	blocks := []uint64{7, 1 << 40, 3, 900, 12}
	record, err = KeywordRecordSign(privateKey, HashData([]byte("bitcoin")), 2, recordTime, blocks[:count])
	if err != nil {
		t.Fatal(err)
	}

	return record, publicKey
}

// TestKeywordRecordSignature checks what the signature of a keyword record is computed over, and that a record with a field, the signature or the announcing peer changed is not valid.
func TestKeywordRecordSignature(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublicKey, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1795000000, 0)
	key, version, recordTime := HashData([]byte("bitcoin")), uint64(2), uint32(now.Unix())
	allBlocks := []uint64{7, 1 << 40, 3, 900, 12}

	for count := 1; count <= 5; count++ {
		record, err := KeywordRecordSign(privateKey, key, version, recordTime, allBlocks[:count])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(record.Key[:], key) || record.Version != version || record.Time != recordTime || record.CountByte != uint8(count) || len(record.BlockNumbers()) != count {
			t.Fatalf("count %d: fields of the signed record mismatch: %+v", count, record)
		}

		// The signed data: the ASCII text C_STORE_KEYWORD (15), key (32), version (8), time (4), count byte (1), block numbers (8 each).
		signed := append([]byte("C_STORE_KEYWORD"), key...)
		signed = binary.LittleEndian.AppendUint64(signed, version)
		signed = binary.LittleEndian.AppendUint32(signed, recordTime)
		signed = append(signed, byte(count))
		for _, block := range allBlocks[:count] {
			signed = binary.LittleEndian.AppendUint64(signed, block)
		}

		if len(signed) != 60+8*count || !ed25519.Verify(publicKey, signed, record.Signature[:]) {
			t.Fatalf("count %d: signature does not verify over the text followed by the fields of the record", count)
		}

		if !KeywordRecordValid(publicKey, &record, now) {
			t.Fatalf("count %d: valid keyword record rejected", count)
		}

		// a changed field
		changed := []struct {
			name   string
			change func(record *KeywordRecord)
		}{
			{"key", func(record *KeywordRecord) { record.Key[0] ^= 1 }},
			{"version", func(record *KeywordRecord) { record.Version++ }},
			{"time", func(record *KeywordRecord) { record.Time++ }},
			{"bit 3 of the count byte", func(record *KeywordRecord) { record.CountByte |= 1 << 3 }},
			{"bit 7 of the count byte", func(record *KeywordRecord) { record.CountByte |= 1 << 7 }},
			{"first block number", func(record *KeywordRecord) { record.Blocks[0]++ }},
			{"last block number", func(record *KeywordRecord) { record.Blocks[count-1]++ }},
			{"signature", func(record *KeywordRecord) { record.Signature[0] ^= 1 }},
		}
		for _, test := range changed {
			other := record
			test.change(&other)
			if KeywordRecordValid(publicKey, &other, now) {
				t.Fatalf("count %d: keyword record with another %s accepted", count, test.name)
			}
		}

		// a count that is 1 lower: the last block number is left out
		if count > 1 {
			other := record
			other.CountByte--
			if KeywordRecordValid(publicKey, &other, now) {
				t.Fatalf("count %d: keyword record with a block number left out accepted", count)
			}
		}

		// another announcing peer
		if KeywordRecordValid(otherPublicKey, &record, now) {
			t.Fatalf("count %d: keyword record of another peer accepted", count)
		}
		if KeywordRecordValid(publicKey[:31], &record, now) {
			t.Fatalf("count %d: keyword record with a Peer ID of 31 bytes accepted", count)
		}
	}

	// A count of 0, 6 or 7 is not valid, with a signature that verifies.
	for _, count := range []uint8{0, 6, 7} {
		record := KeywordRecord{Version: version, Time: recordTime, CountByte: count, Blocks: [7]uint64{1, 2, 3, 4, 5, 6, 7}}
		copy(record.Key[:], key)
		copy(record.Signature[:], ed25519.Sign(privateKey, keywordRecordSigned(&record)))

		if !ed25519.Verify(publicKey, keywordRecordSigned(&record), record.Signature[:]) || KeywordRecordValid(publicKey, &record, now) {
			t.Fatalf("keyword record with the count %d accepted", count)
		}
	}

	// Bits 3 to 7 of the count byte are ignored: a record that was signed with them set is valid, and its count is that of bits 0 to 2.
	for bit := 3; bit < 8; bit++ {
		record := KeywordRecord{Version: version, Time: recordTime, CountByte: 1<<bit | 2, Blocks: [7]uint64{7, 9}}
		copy(record.Key[:], key)
		copy(record.Signature[:], ed25519.Sign(otherPrivateKey, keywordRecordSigned(&record)))

		if blocks := record.BlockNumbers(); len(blocks) != 2 || blocks[0] != 7 || blocks[1] != 9 {
			t.Fatalf("bit %d of the count byte set: block numbers %v", bit, blocks)
		}
		if !KeywordRecordValid(otherPublicKey, &record, now) {
			t.Fatalf("keyword record signed with bit %d of the count byte set rejected", bit)
		}
	}

	// 1 to 5 block numbers and a key of 32 bytes are signed
	if _, err := KeywordRecordSign(privateKey, key, version, recordTime, nil); err == nil {
		t.Fatal("keyword record without a block number signed")
	}
	if _, err := KeywordRecordSign(privateKey, key, version, recordTime, []uint64{1, 2, 3, 4, 5, 6}); err == nil {
		t.Fatal("keyword record with 6 block numbers signed")
	}
	if _, err := KeywordRecordSign(privateKey, key[:31], version, recordTime, allBlocks); err == nil {
		t.Fatal("keyword record with a key of 31 bytes signed")
	}
}

// TestKeywordRecordTime checks the time of a keyword record that is valid: at most 24 hours in the past and at most 1 hour in the future.
func TestKeywordRecordTime(t *testing.T) {
	now := time.Unix(1795000000, 0)

	tests := []struct {
		offset int64 // seconds from now
		valid  bool
	}{
		{0, true},
		{-1, true},
		{1, true},
		{-24 * 3600, true},
		{-24*3600 - 1, false},
		{-48 * 3600, false},
		{3600, true},
		{3601, false},
		{2 * 3600, false},
	}

	for _, test := range tests {
		recordTime := uint32(now.Unix() + test.offset)

		if valid := KeywordRecordTimeValid(recordTime, now); valid != test.valid {
			t.Fatalf("time %d seconds from now: valid %t, expected %t", test.offset, valid, test.valid)
		}

		record, publicKey := testKeywordRecord(t, 1, recordTime)
		if valid := KeywordRecordValid(publicKey, &record, now); valid != test.valid {
			t.Fatalf("keyword record with the time %d seconds from now: valid %t, expected %t", test.offset, valid, test.valid)
		}
	}
}

// TestKeywordRequests checks C_FIND_KEYWORD and C_STORE_KEYWORD in the Announcement: the type numbers and the offsets of the whitepaper.
func TestKeywordRequests(t *testing.T) {
	requests := &Requests{FindKeyword: testKeys(t, 30, 2)}
	for count := 1; count <= 5; count++ {
		record, _ := testKeywordRecord(t, count, 1795000000+uint32(count))
		requests.StoreKeyword = append(requests.StoreKeyword, record)
	}
	if requests.IsEmpty() || !(&Requests{}).IsEmpty() || (&Requests{FindKeyword: requests.FindKeyword}).IsEmpty() || (&Requests{StoreKeyword: requests.StoreKeyword}).IsEmpty() {
		t.Fatal("IsEmpty mismatch")
	}

	packets := EncodeAnnouncement(false, requests, 0, 0, 0, "")
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}
	if packets[0][announcementPayloadHeaderSize] != 2 {
		t.Fatalf("expected 2 records, got %d", packets[0][announcementPayloadHeaderSize])
	}

	// C_FIND_KEYWORD is type 4: limit (1), keys (32 each)
	raw := packets[0][announcementPayloadHeaderSize+1:]
	if raw[0] != 4 || binary.LittleEndian.Uint16(raw[1:3]) != 65 || raw[3] != 30 || !bytes.Equal(raw[4:36], requests.FindKeyword[0].Key) || !bytes.Equal(raw[36:68], requests.FindKeyword[1].Key) {
		t.Fatal("C_FIND_KEYWORD record mismatch")
	}

	// C_STORE_KEYWORD is type 5. The keyword records follow one another, 117 to 149 bytes each:
	// key (32), version (8), time (4), count byte (1), block numbers (8 each), signature (64).
	raw = raw[68:]
	if raw[0] != 5 || binary.LittleEndian.Uint16(raw[1:3]) != 117+125+133+141+149 || len(raw) != 3+117+125+133+141+149 {
		t.Fatalf("C_STORE_KEYWORD record: type %d with %d bytes data in %d bytes", raw[0], binary.LittleEndian.Uint16(raw[1:3]), len(raw)-3)
	}
	raw = raw[3:]
	for n, record := range requests.StoreKeyword {
		count := n + 1
		if !bytes.Equal(raw[0:32], record.Key[:]) || binary.LittleEndian.Uint64(raw[32:40]) != 2 || binary.LittleEndian.Uint32(raw[40:44]) != record.Time || raw[44] != byte(count) || !bytes.Equal(raw[45+8*count:45+8*count+64], record.Signature[:]) {
			t.Fatalf("keyword record %d: fields at wrong offsets", n)
		}
		for m, block := range record.BlockNumbers() {
			if binary.LittleEndian.Uint64(raw[45+8*m:45+8*m+8]) != block {
				t.Fatalf("keyword record %d: block number %d at wrong offset", n, m)
			}
		}
		if !bytes.Equal(raw[:117+8*n], encodeKeywordRecord(&record)) {
			t.Fatalf("keyword record %d: encoding mismatch", n)
		}
		raw = raw[117+8*n:]
	}

	result := decodeAll(t, packets)[0]
	if result.FindSelf != 0 || len(result.FindPeer) != 0 || len(result.FindBlockchain) != 0 || len(result.StoreBlockchain) != 0 || len(result.FindKeyword) != 2 || len(result.StoreKeyword) != 5 {
		t.Fatal("record counts mismatch")
	}
	for n := range requests.FindKeyword {
		if !bytes.Equal(result.FindKeyword[n].Key, requests.FindKeyword[n].Key) || result.FindKeyword[n].Limit != 30 {
			t.Fatal("C_FIND_KEYWORD key or limit mismatch")
		}
	}
	for n := range requests.StoreKeyword {
		if result.StoreKeyword[n] != requests.StoreKeyword[n] {
			t.Fatalf("keyword record %d mismatch", n)
		}
	}

	// A C_FIND_KEYWORD request with the limit 0 is not answered: its keys are not returned.
	if result := decodeAll(t, EncodeAnnouncement(false, &Requests{FindKeyword: testKeys(t, 0, 2)}, 0, 0, 0, ""))[0]; len(result.FindKeyword) != 0 {
		t.Fatal("keys of C_FIND_KEYWORD with the limit 0 returned")
	}

	// A keyword record with a count of 0, 6 or 7, or with bits 3 to 7 of the count byte set, is decoded with the size that follows from its count; the record after it is decoded.
	// Whether a record is valid is not checked by the decoder.
	for _, countByte := range []uint8{0, 6, 7, 1<<3 | 1, 1<<7 | 5} {
		first, second := KeywordRecord{Version: 9, Time: 8, CountByte: countByte, Signature: [64]byte{63: 0xAA}}, requests.StoreKeyword[2]
		for n := range first.BlockNumbers() {
			first.Blocks[n] = uint64(100 + n)
		}

		result := decodeAll(t, EncodeAnnouncement(false, &Requests{StoreKeyword: []KeywordRecord{first, second}}, 0, 0, 0, ""))[0]
		if len(result.StoreKeyword) != 2 || result.StoreKeyword[0] != first || result.StoreKeyword[1] != second {
			t.Fatalf("keyword records with the count byte %#x: mismatch", countByte)
		}
	}

	// a list of keyword records that is cut short, at any length
	list := append(encodeKeywordRecord(&requests.StoreKeyword[0]), encodeKeywordRecord(&requests.StoreKeyword[4])...)
	for size := 1; size < len(list); size++ {
		if size == 117 {
			continue
		}

		raw := append(make([]byte, announcementPayloadHeaderSize), 1, RequestCStoreKeyword, byte(size), byte(size>>8))
		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandAnnouncement}}
		msg.Payload = append(raw, list[:size]...)
		if _, err := DecodeAnnouncement(msg); err == nil {
			t.Fatalf("list of keyword records cut to %d bytes accepted", size)
		}
	}

	// a key list without limit, and one that is not a multiple of 32
	for _, size := range []int{0, 32, 34} {
		raw := append(make([]byte, announcementPayloadHeaderSize), 1, RequestCFindKeyword, byte(size), 0)
		msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandAnnouncement}}
		msg.Payload = append(raw, bytes.Repeat([]byte{5}, size)...)
		if _, err := DecodeAnnouncement(msg); err == nil {
			t.Fatalf("C_FIND_KEYWORD with %d bytes data accepted", size)
		}
	}
}

// TestKeywordRequestsSplit checks that keyword records that do not fit into one message are split over messages, each record whole.
func TestKeywordRequestsSplit(t *testing.T) {
	requests := &Requests{}
	for n := 0; n < 700; n++ {
		record, _ := testKeywordRecord(t, 1+n%5, uint32(n))
		requests.StoreKeyword = append(requests.StoreKeyword, record)
	}

	packets := EncodeAnnouncement(false, requests, 0, 0, 0, "")
	if len(packets) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(packets))
	}

	var decoded []KeywordRecord
	for _, result := range decodeAll(t, packets) {
		decoded = append(decoded, result.StoreKeyword...)
	}
	if len(decoded) != len(requests.StoreKeyword) {
		t.Fatalf("expected %d keyword records, got %d", len(requests.StoreKeyword), len(decoded))
	}
	for n := range decoded {
		if decoded[n] != requests.StoreKeyword[n] {
			t.Fatalf("keyword record %d mismatch", n)
		}
	}
}

// TestKeywordResponse checks C_RESPONSE_KEYWORD in the Response: the type number and the offsets of the whitepaper.
func TestKeywordResponse(t *testing.T) {
	record1, _ := testKeywordRecord(t, 1, 1795000001)
	record5, _ := testKeywordRecord(t, 5, 1795000005)
	key := record1.Key[:]

	announcing := []AnnouncingPeer{
		{PeerRecord: testPeerRecordAddresses(t, 1, 0, 0), KeywordRecord: record1}, // the sender itself, without an address
		{PeerRecord: testPeerRecord(t, 2), KeywordRecord: record5},
	}
	records := []ResponseRecord{
		{Type: ResponseCKeyword, Key: key, Announcing: announcing, IsLast: false},
		{Type: ResponseCKeyword, Key: key, Announcing: announcing[1:], IsLast: true},
		{Type: ResponseCKeyword, Key: HashData([]byte("unknown")), IsLast: true}, // not found
	}

	packets, err := EncodeResponse(false, records, 0, 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(packets))
	}

	// C_RESPONSE_KEYWORD is type 3: requested key (32), count of announcing peer records (1), then each a peer record
	// followed by the version (8), time (4), count byte (1), block numbers (8 each) and signature (64) of the keyword record.
	raw := packets[0][announcementPayloadHeaderSize+1:]
	peerSize1, peerSize2 := announcing[0].PeerRecord.Size(), announcing[1].PeerRecord.Size()
	if peerSize1 != 34 || peerSize2 != 66 {
		t.Fatalf("peer record sizes %d and %d", peerSize1, peerSize2)
	}
	if size := 33 + 34 + 85 + 66 + 117; raw[0] != 3 || int(binary.LittleEndian.Uint16(raw[1:3])) != size {
		t.Fatalf("first record: type %d with %d bytes data, expected type 3 with %d bytes", raw[0], binary.LittleEndian.Uint16(raw[1:3]), size)
	}
	data := raw[3:]
	if !bytes.Equal(data[0:32], key) || data[32] != 2 {
		t.Fatal("first record: key or count mismatch")
	}

	item := data[33:]
	if !bytes.Equal(item[0:32], announcing[0].PublicKey) || item[33] != 0 {
		t.Fatal("first announcing peer: peer record mismatch")
	}
	item = item[34:]
	if binary.LittleEndian.Uint64(item[0:8]) != 2 || binary.LittleEndian.Uint32(item[8:12]) != 1795000001 || item[12] != 1 || binary.LittleEndian.Uint64(item[13:21]) != 7 || !bytes.Equal(item[21:85], record1.Signature[:]) {
		t.Fatal("first announcing peer: fields of the keyword record at wrong offsets")
	}
	item = item[85:]
	if !bytes.Equal(item[0:32], announcing[1].PublicKey) || item[33] != 1|1<<2 {
		t.Fatal("second announcing peer: peer record mismatch")
	}
	item = item[66:]
	if binary.LittleEndian.Uint64(item[0:8]) != 2 || binary.LittleEndian.Uint32(item[8:12]) != 1795000005 || item[12] != 5 || !bytes.Equal(item[53:117], record5.Signature[:]) {
		t.Fatal("second announcing peer: fields of the keyword record at wrong offsets")
	}
	for n, block := range record5.BlockNumbers() {
		if binary.LittleEndian.Uint64(item[13+8*n:13+8*n+8]) != block {
			t.Fatalf("second announcing peer: block number %d at wrong offset", n)
		}
	}

	// the second record has the last result flag, the third one is a key that was not found
	data = data[33+34+85+66+117:]
	if data[0] != 3 || data[3+32] != 0x80|1 {
		t.Fatal("second record: type or count mismatch")
	}
	data = data[3+33+66+117:]
	if data[0] != 3 || binary.LittleEndian.Uint16(data[1:3]) != 33 || data[3+32] != 0x80 || len(data) != 3+33 {
		t.Fatal("third record mismatch")
	}

	msg := &MessageRaw{PacketRaw: PacketRaw{Command: CommandResponse}}
	msg.Payload = packets[0]
	result, err := DecodeResponse(msg)
	if err != nil {
		t.Fatalf("DecodeResponse: %s", err)
	}
	if len(result.Records) != len(records) {
		t.Fatalf("expected %d records, got %d", len(records), len(result.Records))
	}
	for n, record := range result.Records {
		want := records[n]
		if record.Type != ResponseCKeyword || !bytes.Equal(record.Key, want.Key) || record.IsLast != want.IsLast || len(record.Announcing) != len(want.Announcing) || len(record.Closest) != 0 || len(record.Storing) != 0 {
			t.Fatalf("record %d mismatch: %+v", n, record)
		}
		for m := range want.Announcing {
			comparePeerRecord(t, &record.Announcing[m].PeerRecord, &want.Announcing[m].PeerRecord)
			if record.Announcing[m].KeywordRecord != want.Announcing[m].KeywordRecord {
				t.Fatalf("record %d announcing peer %d: keyword record mismatch", n, m)
			}
		}
	}

	// The keyword record that is decoded verifies: its key is the requested key.
	now := time.Unix(1795000000, 0)
	recordSigned, publicKey := testKeywordRecord(t, 3, 1795000000)
	packets, err = EncodeResponse(false, []ResponseRecord{{Type: ResponseCKeyword, Key: recordSigned.Key[:], Announcing: []AnnouncingPeer{{PeerRecord: testPeerRecord(t, 1), KeywordRecord: recordSigned}}, IsLast: true}}, 0, 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	msg.Payload = packets[0]
	if result, err = DecodeResponse(msg); err != nil || len(result.Records) != 1 || len(result.Records[0].Announcing) != 1 || !KeywordRecordValid(publicKey, &result.Records[0].Announcing[0].KeywordRecord, now) {
		t.Fatalf("keyword record of a decoded response is not valid (%v)", err)
	}

	// a keyword record of another key than the requested one is not encoded
	if _, err := encodeResponseRecord(&ResponseRecord{Type: ResponseCKeyword, Key: HashData([]byte("other")), Announcing: announcing[:1], IsLast: true}); err == nil {
		t.Fatal("keyword record of another key accepted")
	}

	// 127 announcing peer records per response record are the maximum
	var announcing128 []AnnouncingPeer
	for n := 0; n < 128; n++ {
		announcing128 = append(announcing128, AnnouncingPeer{PeerRecord: testPeerRecordAddresses(t, n, 1, 0), KeywordRecord: record1})
	}
	data, err = encodeResponseRecord(&ResponseRecord{Type: ResponseCKeyword, Key: key, Announcing: announcing128[:127], IsLast: true})
	if err != nil {
		t.Fatalf("record with 127 announcing peer records refused: %s", err)
	}
	if result, err = DecodeResponse(responseWithRecord(ResponseCKeyword, data)); err != nil || len(result.Records) != 1 || len(result.Records[0].Announcing) != 127 || !result.Records[0].IsLast {
		t.Fatalf("record with 127 announcing peer records: decode mismatch (%v)", err)
	}
	if _, err := encodeResponseRecord(&ResponseRecord{Type: ResponseCKeyword, Key: key, Announcing: announcing128, IsLast: true}); err == nil {
		t.Fatal("record with 128 announcing peer records accepted")
	}

	// C_RESPONSE_KEYWORD carries announcing peers, and no other record does
	closest, storing := []PeerRecord{testPeerRecord(t, 1)}, []StoringPeer{{PeerRecord: testPeerRecord(t, 1)}}
	refused := []ResponseRecord{
		{Type: ResponseCKeyword, Key: key, Closest: closest, IsLast: true},
		{Type: ResponseCKeyword, Key: key, Storing: storing, IsLast: true},
		{Type: ResponseCKeyword, Key: key, Announcing: announcing, Closest: closest, IsLast: true},
		{Type: ResponseASelf, Announcing: announcing, IsLast: true},
		{Type: ResponseAPeer, Key: key, Announcing: announcing, IsLast: true},
		{Type: ResponseBBlockchain, Key: key, Announcing: announcing, IsLast: true},
		{Type: ResponseCKeyword, Key: key[:31], IsLast: true},
	}
	for n := range refused {
		if _, err := encodeResponseRecord(&refused[n]); err == nil {
			t.Fatalf("record %d with peer records of another response record type accepted", n)
		}
	}

	// a count that runs past the data: the record is cut short at any length
	whole, err := encodeResponseRecord(&records[0])
	if err != nil {
		t.Fatal(err)
	}
	for size := 0; size < len(whole); size++ {
		if _, err := DecodeResponse(responseWithRecord(ResponseCKeyword, whole[:size])); err == nil {
			t.Fatalf("C_RESPONSE_KEYWORD record cut to %d bytes accepted", size)
		}
	}

	// data after the counted announcing peer records is ignored
	if result, err = DecodeResponse(responseWithRecord(ResponseCKeyword, append(whole, 1, 2, 3))); err != nil || len(result.Records) != 1 || len(result.Records[0].Announcing) != 2 {
		t.Fatalf("C_RESPONSE_KEYWORD record with data after the announcing peer records: %v", err)
	}
}
