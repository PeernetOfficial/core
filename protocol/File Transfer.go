/*
File Name:  File Transfer.go
Copyright:  2021 Peernet s.r.o.
Author:     Peter Kleissner

Encoding of file transfer protocol. Each transfer starts with a header:
Offset  Size   Info
0       8      Total File Size
8       8      Offset of the file data that follows
16      8      Transfer Size
*/

package protocol

import (
	"encoding/binary"
	"errors"
	"io"
)

// FileTransferHeaderSize is the size of the header of a file transfer.
const FileTransferHeaderSize = 24

// FileTransferWriteHeader starts writing the header for a file transfer.
func FileTransferWriteHeader(writer io.Writer, fileSize, offset, transferSize uint64) (err error) {
	// Send the header: Total File Size, Offset and Transfer Size.
	header := make([]byte, FileTransferHeaderSize)
	binary.LittleEndian.PutUint64(header[0:8], fileSize)
	binary.LittleEndian.PutUint64(header[8:16], offset)
	binary.LittleEndian.PutUint64(header[16:24], transferSize)
	if n, err := writer.Write(header); err != nil {
		return err
	} else if n != len(header) {
		return errors.New("error sending header")
	}

	return nil
}

// FileTransferReadHeader starts reading the header for a file transfer. It will only read the header and keeps the connection open.
func FileTransferReadHeader(reader io.Reader) (fileSize, offset, transferSize uint64, err error) {
	// read the header
	header := make([]byte, FileTransferHeaderSize)
	if _, err = io.ReadFull(reader, header); err != nil {
		return 0, 0, 0, err
	}

	fileSize = binary.LittleEndian.Uint64(header[0:8])
	offset = binary.LittleEndian.Uint64(header[8:16])
	transferSize = binary.LittleEndian.Uint64(header[16:24])

	return fileSize, offset, transferSize, nil
}
