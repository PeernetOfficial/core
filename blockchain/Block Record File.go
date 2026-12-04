/*
File Name:  Block Record File.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

File records:
Offset  Size    Info
0       32      Hash blake3 of the file content
32      16      File ID
48      32      Merkle Root Hash
80      8       Fragment Size
88      1       File Type
89      2       File Format
91      8       File Size
99      2       Count of Tags
101     ?       Tags

Each file tag provides additional optional information:
Offset  Size    Info
0       2       Type
2       4       Size of data that follows
6       ?       Data according to the tag type

*/

package blockchain

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"time"
	"uuid"

	"github.com/PeernetOfficial/core/protocol"
)

// BlockRecordFile is the metadata of a file published on the blockchain
type BlockRecordFile struct {
	Hash           []byte               // Hash of the file data
	ID             uuid.UUID            // ID of the file
	MerkleRootHash []byte               // Merkle Root Hash
	FragmentSize   uint64               // Fragment Size
	Type           uint8                // File Type
	Format         uint16               // File Format
	Size           uint64               // Size of the file data
	OwnerPublicKey ed25519.PublicKey    // Peer ID of the owner of the file. Set from the block at decode time, not stored in the record.
	Date           time.Time            // Date the file was published on the blockchain, UTC. Set from the date of the block record at decode time.
	Tags           []BlockRecordFileTag // Tags provide additional metadata
}

// BlockRecordFileTag provides metadata about the file.
type BlockRecordFileTag struct {
	Type uint16 // See TagX constants.
	Data []byte // Data
}

const blockRecordFileMinSize = 101

// decodeBlockRecordFiles decodes only file records. Other records are ignored.
func decodeBlockRecordFiles(recordsRaw []BlockRecordRaw, ownerPublicKey ed25519.PublicKey) (files []BlockRecordFile, err error) {
	for _, record := range recordsRaw {
		switch record.Type {
		case RecordTypeFile:
			if len(record.Data) < blockRecordFileMinSize {
				return nil, errors.New("file record invalid size")
			}

			file := BlockRecordFile{OwnerPublicKey: ownerPublicKey, Date: record.Date.UTC()}
			file.Hash = make([]byte, protocol.HashSize)
			copy(file.Hash, record.Data[0:0+protocol.HashSize])
			copy(file.ID[:], record.Data[32:32+16])

			file.MerkleRootHash = make([]byte, protocol.HashSize)
			copy(file.MerkleRootHash, record.Data[48:48+protocol.HashSize])
			file.FragmentSize = binary.LittleEndian.Uint64(record.Data[80 : 80+8])

			file.Type = record.Data[88]
			file.Format = binary.LittleEndian.Uint16(record.Data[89 : 89+2])
			file.Size = binary.LittleEndian.Uint64(record.Data[91 : 91+8])

			countTags := binary.LittleEndian.Uint16(record.Data[99 : 99+2])

			index := blockRecordFileMinSize

			for n := uint16(0); n < countTags; n++ {
				if index+6 > len(record.Data) {
					return nil, errors.New("file record tags invalid size")
				}

				tag := BlockRecordFileTag{}
				tag.Type = binary.LittleEndian.Uint16(record.Data[index : index+2])
				tagSize := binary.LittleEndian.Uint32(record.Data[index+2 : index+2+4])

				if index+6+int(tagSize) > len(record.Data) {
					return nil, errors.New("file record tag data invalid size")
				}

				tag.Data = record.Data[index+6 : index+6+int(tagSize)]

				file.Tags = append(file.Tags, tag)

				index += 6 + int(tagSize)
			}

			files = append(files, file)
		}
	}

	return files, err
}

// encodeBlockRecordFiles encodes files into the block record data
// Note that this function only stores the folder names as tags; it does not create separate TypeFolder file records.
func encodeBlockRecordFiles(files []BlockRecordFile) (recordsRaw []BlockRecordRaw, err error) {
	for n := range files {
		data := make([]byte, blockRecordFileMinSize)

		if len(files[n].Hash) != protocol.HashSize {
			return nil, errors.New("encodeBlockRecords invalid file hash")
		} else if len(files[n].MerkleRootHash) != protocol.HashSize {
			return nil, errors.New("encodeBlockRecords invalid merkle root hash")
		}

		copy(data[0:32], files[n].Hash[0:32])
		copy(data[32:32+16], files[n].ID[:])
		copy(data[48:48+32], files[n].MerkleRootHash[0:32])
		binary.LittleEndian.PutUint64(data[80:80+8], files[n].FragmentSize)

		data[88] = files[n].Type
		binary.LittleEndian.PutUint16(data[89:89+2], files[n].Format)
		binary.LittleEndian.PutUint64(data[91:91+8], files[n].Size)

		var tagCount uint16

		for _, tag := range files[n].Tags {
			tagCount++

			var tempTag [6]byte

			binary.LittleEndian.PutUint16(tempTag[0:2], tag.Type)
			binary.LittleEndian.PutUint32(tempTag[2:2+4], uint32(len(tag.Data)))

			data = append(data, tempTag[:]...)
			data = append(data, tag.Data...)
		}

		binary.LittleEndian.PutUint16(data[99:99+2], tagCount)

		recordsRaw = append(recordsRaw, BlockRecordRaw{Type: RecordTypeFile, Data: data})
	}

	return recordsRaw, nil
}

// SizeInBlock returns the full size this file takes up in a single block. (i.e., the record size)
func (file *BlockRecordFile) SizeInBlock() (size uint64) {
	size = blockRecordHeaderSize + blockRecordFileMinSize

	for _, tag := range file.Tags {
		size += 6 + uint64(len(tag.Data))
	}

	return size
}
