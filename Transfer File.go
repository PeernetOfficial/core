/*
File Name:  Transfer File.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// transferTimeout is the timeout for the next lite packet of a transfer to appear, otherwise the transfer will be terminated.
var transferTimeout = time.Second * 30

// transferTimeoutFirst is the timeout for the first lite packet to appear at the peer that requests a transfer, otherwise the transfer will be terminated.
var transferTimeoutFirst = time.Second * 10

// transferMaxPacketSize returns the max size of the data of the transfer protocol in a lite packet to the peer.
// A lite packet to a peer that is reached via a relay is embedded in a relay message.
func (peer *PeerInfo) transferMaxPacketSize() uint {
	if peer.relayPeer != nil {
		return protocol.TransferMaxEmbedSizeLiteRelay
	}

	return protocol.TransferMaxEmbedSizeLite
}

// startFileTransfer starts a file transfer from the local warehouse to the remote peer. fileSize is the size of the file.
// It sends the header, followed by the file data of the transfer size from the offset on. The warehouse stores that data, as the whole file or as fragments of it.
// With hashTree it is the transfer of the hash tree of the file: the encoded hash tree is sent in place of the file data, and the offset and the transfer size count its bytes.
// It returns when all data is acknowledged, or when the transfer ended before.
func (peer *PeerInfo) startFileTransfer(hash []byte, hashTree bool, fileSize uint64, offset, transferSize uint64, liteID protocol.LiteID) (err error) {
	virtualConn := newVirtualPacketConn(peer, true)
	virtualConn.fileHash = hash
	virtualConn.Stats = &FileTransferStats{Hash: hash, HashTree: hashTree, Direction: DirectionOut, FileSize: fileSize, Offset: offset, Limit: transferSize}
	virtualConn.setFileDataSize(transferSize)

	if virtualConn.sender, err = pdt.NewSender(int(peer.transferMaxPacketSize()), virtualConn.sendLite); err != nil {
		virtualConn.terminate(TransferEndLocal, err)
		return err
	}

	// Use the Lite ID indicated by the remote peer. A request with a Lite ID that is in use is ignored.
	virtualConn.liteID = liteID
	if _, registered := peer.Backend.networks.LiteRouter.RegisterLiteID(liteID, peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeout, virtualConn.sequenceTerminate); !registered {
		virtualConn.Terminate(TransferEndExpired)
		return errors.New("lite ID in use")
	}

	// First send the header (Total File Size, Offset, Transfer Size) and then the file data, or the hash tree.
	if err = protocol.FileTransferWriteHeader(virtualConn.sender, fileSize, offset, transferSize); err == nil && transferSize > 0 {
		var bytesRead int64
		if hashTree {
			_, bytesRead, err = peer.Backend.UserWarehouse.ReadHashTree(hash, offset, transferSize, virtualConn.sender)
		} else {
			_, bytesRead, err = peer.Backend.UserWarehouse.ReadStored(hash, offset, transferSize, virtualConn.sender)
		}

		if err == nil && uint64(bytesRead) != transferSize {
			err = errors.New("file ended before the size of the file data")
		}
	}

	return virtualConn.finish(err)
}

// FileTransferRequest requests file data from a remote peer: the data of the file from the offset on that the remote peer stores without a gap, at most the limit. The limit is a count of bytes.
// It returns when the remote peer answers. fileSize is the size of the file, transferSize the size of the file data that the reader returns:
// it is below the limit if the file ends before it, and if the remote peer stores fragments of the file that end before it. A peer that stores no file data at the offset answers Not available.
// The caller must close the reader. Closing it before all file data was read ends the transfer.
// A peer that is reached via a relay is requested via that relay. It fails if the relay does not set RELAY_FILE in its feature bit array.
func (peer *PeerInfo) FileTransferRequest(hash []byte, offset, limit uint64) (reader io.ReadCloser, fileSize, transferSize uint64, virtualConn *VirtualPacketConn, err error) {
	return peer.transferRequest(protocol.TransferControlRequestStart, hash, offset, limit)
}

// transferRequest sends a request with the control to the remote peer: for file data as FileTransferRequest describes it, or for the hash tree of the file.
// The answer to a request for the hash tree is the encoded hash tree in place of the file data: the offset, the limit and the transfer size count its bytes.
func (peer *PeerInfo) transferRequest(control uint8, hash []byte, offset, limit uint64) (reader io.ReadCloser, fileSize, transferSize uint64, virtualConn *VirtualPacketConn, err error) {
	if peer.relayPeer != nil && peer.relayPeer.Features&(1<<protocol.FeatureRelayFile) == 0 {
		return nil, 0, 0, nil, errors.New("relay does not forward file transfers")
	}

	virtualConn = newVirtualPacketConn(peer, true)
	virtualConn.fileHash = hash
	virtualConn.receiver = pdt.NewReceiver(virtualConn.sendLite)

	// New Lite ID. The transfer is terminated if the first lite packet does not appear within transferTimeoutFirst.
	liteID, err := peer.Backend.networks.LiteRouter.NewLiteID(peer.PublicKey, &peer.packetKeys, virtualConn, transferTimeoutFirst, transferTimeout, virtualConn.sequenceTerminate)
	if err != nil {
		virtualConn.Terminate(TransferEndExpired)
		return nil, 0, 0, nil, err
	}
	virtualConn.liteID = liteID.ID
	stats := &FileTransferStats{Hash: hash, HashTree: control == protocol.TransferControlRequestHashTree, Direction: DirectionIn, Offset: offset, Limit: limit}
	virtualConn.Stats = stats

	// request file transfer
	err = peer.sendTransfer(control, protocol.TransferProtocolPDT, hash, virtualConn.liteID, offset, limit, atomic.AddUint32(&peer.messageSequence, 1))
	if err != nil {
		virtualConn.terminate(TransferEndLocal, err)
		return nil, 0, 0, nil, err
	}

	fileReader, fileSize, err := virtualConn.readFileHeader(offset, limit)
	if err != nil {
		return nil, 0, 0, nil, err
	}
	stats.FileSize = fileSize

	return fileReader, fileSize, fileReader.remaining, virtualConn, nil
}

// readFileHeader reads the header of a file transfer that this peer requested with the offset and the limit. It returns the reader of the file data that follows the header.
// The offset of the header has to be the one of the request, and the size of the file data at most the limit. Otherwise it closes the reader, which ends the transfer, and returns an error.
func (v *VirtualPacketConn) readFileHeader(offset, limit uint64) (reader *fileTransferReader, fileSize uint64, err error) {
	transfer := transferReader{v}

	fileSize, offsetData, transferSize, err := protocol.FileTransferReadHeader(transfer)
	if err == nil && (offsetData != offset || transferSize > limit) {
		err = errors.New("file transfer: the header is not one of the request")
	}
	if err != nil {
		transfer.Close()
		return nil, 0, err
	}

	v.setFileDataSize(transferSize)

	return &fileTransferReader{transfer: transfer, remaining: transferSize}, fileSize, nil
}

// fileTransferReader reads the file data of a file transfer at the peer that requested it: the data of the transfer after the header.
type fileTransferReader struct {
	transfer  transferReader
	remaining uint64 // Count of bytes of the file data that are not read yet.
	err       error  // The error that ended the reading.
}

// Read reads the file data in order. It returns io.EOF after the last byte, and the error of the transfer if it ended before.
// The data of the transfer has to end with the file data, as the header states its size. Otherwise it returns an error; if data follows the file data, it ends the transfer.
// The last byte is returned once the end of the data of the transfer is read.
func (reader *fileTransferReader) Read(p []byte) (n int, err error) {
	if reader.err != nil {
		return 0, reader.err
	} else if len(p) == 0 {
		return 0, nil
	}

	if reader.remaining > 0 {
		n, err = reader.transfer.Read(p[:min(uint64(len(p)), reader.remaining)])
		reader.remaining -= uint64(n)

		if err == io.EOF {
			err = errors.New("file transfer: data ended before the size of the file data")
		}

		if reader.err = err; err != nil || reader.remaining > 0 {
			return n, err
		}
	}

	if err = reader.transfer.readEnd(); err != nil {
		reader.err = err
		return n, err
	} else if n > 0 {
		// The file data read is returned first, io.EOF by the Read after it.
		return n, nil
	}

	return 0, io.EOF
}

// Close ends the reading. If the data of the transfer is not complete, it ends the transfer.
func (reader *fileTransferReader) Close() (err error) {
	return reader.transfer.Close()
}

type FileTransferStats struct {
	Hash      []byte // Hash of the file to transfer
	HashTree  bool   // Whether the encoded hash tree of the file is transferred in place of file data. The offset and the limit then count its bytes.
	Direction int    // Direction of the data transfer
	FileSize  uint64 // File size if known
	Offset    uint64 // Offset to start the transfer
	Limit     uint64 // Limit in bytes to transfer
}

// Transfer directions
const (
	DirectionIn  = 0
	DirectionOut = 1
	DirectionBi  = 2
)
