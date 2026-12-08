/*
File Name:  Header.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Encoding of a header of a blockchain file. All numbers are little endian.

Offset  Size   Info
0       8      Magic "PeernetB"
8       2      Format of the file, 0
10      2      Flags. Bit 0: Permanent
12      32     Public key of the owner of the blockchain
44      8      Blockchain version of the blocks
52      8      File offset of the next header, 0 for none
60      8      Size of the file that the headers describe
68      2      Count of block ranges in this header
70      2      Local: Count of reasons
72      8      Local: Count of file records in the blocks
80      8      Local: Size of all files of those file records
88      144    Local: 8 reasons of 18 bytes
232     768    32 block ranges of 24 bytes
1000    20     Reserved, 0
1020    4      CRC-32 (IEEE) of the bytes 0 to 1019

A reason:
Offset  Size   Info
0       1      Reason
1       8      Date the reason was set
9       8      Date the reason was last set
17      1      Flags of the reason

A block range lists blocks that follow each other in number and in the file:
Offset  Size   Info
0       8      Number of the first block
8       8      Count of blocks
16      8      File offset of the first block

The first header of a file is at offset 0. A header after it uses the magic, the format, the offset of the next header, the block ranges and the CRC; its other fields are 0.
*/

package blockchainfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"time"
)

// HeaderSize is the size of a header of a blockchain file in bytes.
const HeaderSize = 1024

// MaxReasons is the maximum count of reasons that a blockchain file holds.
const MaxReasons = 8

// maxRanges is the count of block ranges that a header holds.
const maxRanges = 32

// formatFile is the format of the file that this package reads and writes.
const formatFile = 0

// flagPermanent marks a blockchain that is kept without a reason and without an end.
const flagPermanent = 1 << 0

const reasonSize = 18
const rangeSize = 24

// magic starts every header.
var magic = []byte("PeernetB")

// ErrFormat is returned for a file of a format that this package does not read. The file is left as it is.
var ErrFormat = errors.New("blockchain file is of a format that is not supported")

// errInvalid is returned if the headers differ from the file.
var errInvalid = errors.New("headers of the blockchain file differ from the file")

// Local is the part of the first header that describes the copy of the peer that holds the file. An exported file has an empty one.
type Local struct {
	CountFileRecords uint64   // Count of file records in the blocks
	SizeAllFiles     uint64   // Size of all files of those file records
	Reasons          []Reason // Reasons for which the blockchain is kept, up to MaxReasons
}

// Reason is a reason for which a blockchain is kept. The dates are stored in seconds.
type Reason struct {
	Number uint8     // The reason. Its meaning is the one of the software that sets it.
	Since  time.Time // Date the reason was set
	Last   time.Time // Date the reason was last set
	Flags  uint8     // Flags of the reason. Their meaning is the one of the software that sets them.
}

// clone returns a copy of the local part. The dates of its reasons are in seconds, as they are stored.
func (local Local) clone() Local {
	local.Reasons = append([]Reason(nil), local.Reasons...)

	for n := range local.Reasons {
		local.Reasons[n].Since = time.Unix(local.Reasons[n].Since.Unix(), 0)
		local.Reasons[n].Last = time.Unix(local.Reasons[n].Last.Unix(), 0)
	}

	return local
}

// blockRange is a block range of a header: blocks that follow each other in number and in the file.
type blockRange struct {
	number uint64 // Number of the first block
	count  uint64 // Count of blocks
	offset int64  // File offset of the first block
}

// headerFields are the fields of a header. A header after the first one uses next and ranges.
type headerFields struct {
	flags     uint16
	publicKey []byte
	version   uint64
	next      int64 // File offset of the next header, 0 for none
	size      int64 // Size of the file that the headers describe
	local     Local
	ranges    []blockRange
}

// encodeHeader encodes a header. It holds up to maxRanges block ranges and up to MaxReasons reasons.
func encodeHeader(fields *headerFields) (raw []byte) {
	raw = make([]byte, HeaderSize)

	copy(raw[0:8], magic)
	binary.LittleEndian.PutUint16(raw[8:10], formatFile)
	binary.LittleEndian.PutUint16(raw[10:12], fields.flags)
	copy(raw[12:44], fields.publicKey)
	binary.LittleEndian.PutUint64(raw[44:52], fields.version)
	binary.LittleEndian.PutUint64(raw[52:60], uint64(fields.next))
	binary.LittleEndian.PutUint64(raw[60:68], uint64(fields.size))
	binary.LittleEndian.PutUint16(raw[68:70], uint16(len(fields.ranges)))
	binary.LittleEndian.PutUint16(raw[70:72], uint16(len(fields.local.Reasons)))
	binary.LittleEndian.PutUint64(raw[72:80], fields.local.CountFileRecords)
	binary.LittleEndian.PutUint64(raw[80:88], fields.local.SizeAllFiles)

	for n, reason := range fields.local.Reasons {
		entry := raw[88+n*reasonSize:]
		entry[0] = reason.Number
		binary.LittleEndian.PutUint64(entry[1:9], uint64(reason.Since.Unix()))
		binary.LittleEndian.PutUint64(entry[9:17], uint64(reason.Last.Unix()))
		entry[17] = reason.Flags
	}

	for n, blocks := range fields.ranges {
		entry := raw[232+n*rangeSize:]
		binary.LittleEndian.PutUint64(entry[0:8], blocks.number)
		binary.LittleEndian.PutUint64(entry[8:16], blocks.count)
		binary.LittleEndian.PutUint64(entry[16:24], uint64(blocks.offset))
	}

	binary.LittleEndian.PutUint32(raw[1020:1024], crc32.ChecksumIEEE(raw[:1020]))

	return raw
}

// decodeHeader decodes a header. It returns errInvalid if the bytes are not a header as it was written, and ErrFormat for a header of another format.
func decodeHeader(raw []byte) (fields *headerFields, err error) {
	if len(raw) != HeaderSize || !bytes.Equal(raw[0:8], magic) || binary.LittleEndian.Uint32(raw[1020:1024]) != crc32.ChecksumIEEE(raw[:1020]) {
		return nil, errInvalid
	} else if binary.LittleEndian.Uint16(raw[8:10]) != formatFile {
		return nil, ErrFormat
	}

	fields = &headerFields{
		flags:     binary.LittleEndian.Uint16(raw[10:12]),
		publicKey: bytes.Clone(raw[12:44]),
		version:   binary.LittleEndian.Uint64(raw[44:52]),
	}
	fields.local.CountFileRecords = binary.LittleEndian.Uint64(raw[72:80])
	fields.local.SizeAllFiles = binary.LittleEndian.Uint64(raw[80:88])

	// An offset or size above the highest signed number is a negative one here, which no file has.
	fields.next, fields.size = int64(binary.LittleEndian.Uint64(raw[52:60])), int64(binary.LittleEndian.Uint64(raw[60:68]))

	countRanges, countReasons := int(binary.LittleEndian.Uint16(raw[68:70])), int(binary.LittleEndian.Uint16(raw[70:72]))
	if countRanges > maxRanges || countReasons > MaxReasons {
		return nil, errInvalid
	}

	for n := 0; n < countReasons; n++ {
		entry := raw[88+n*reasonSize:]
		fields.local.Reasons = append(fields.local.Reasons, Reason{
			Number: entry[0],
			Since:  time.Unix(int64(binary.LittleEndian.Uint64(entry[1:9])), 0),
			Last:   time.Unix(int64(binary.LittleEndian.Uint64(entry[9:17])), 0),
			Flags:  entry[17],
		})
	}

	for n := 0; n < countRanges; n++ {
		entry := raw[232+n*rangeSize:]
		fields.ranges = append(fields.ranges, blockRange{number: binary.LittleEndian.Uint64(entry[0:8]), count: binary.LittleEndian.Uint64(entry[8:16]), offset: int64(binary.LittleEndian.Uint64(entry[16:24]))})
	}

	return fields, nil
}
