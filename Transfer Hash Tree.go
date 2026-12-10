/*
File Name:  Transfer Hash Tree.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Transfer of the hash tree of a file (whitepaper § Transfer, Request hash tree; § Blockchain, Hash Tree).
*/

package core

import (
	"errors"
	"io"

	"github.com/PeernetOfficial/core/hashtree"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// hashTreeWriteSize is the count of bytes of a hash tree that is received which are checked and stored in one step. It is a count of whole nodes.
var hashTreeWriteSize = 1024 * hashtree.NodeSize

// Errors of a download of a hash tree.
var (
	ErrHashTreeInvalid    = errors.New("hash tree: a node that the peer sent is not valid")     // The nodes before it are stored. The transfer is ended.
	ErrHashTreeIncomplete = errors.New("hash tree: the peer sent a part of the hash tree only") // The nodes that the peer sent are stored.

	// No node is stored. What the warehouse stores of a file that it does not store whole is deleted with warehouse.DeleteFragments.
	ErrHashTreeFileSize = errors.New("hash tree: the size of the file differs from the size that the warehouse stores for the file")
)

// storedHashTree returns the size of the file, and the size of the encoded hash tree of the file that the peer stores from the offset on.
// It is 0 if the peer does not store the whole hash tree of the file, and at the end of the hash tree. A file of at most one fragment has no hash tree.
func (backend *Backend) storedHashTree(hash []byte, offset uint64) (fileSize, size uint64) {
	if backend.UserWarehouse == nil {
		return 0, 0
	}

	fileSize, treeSize, complete := backend.UserWarehouse.HashTreeStored(hash)
	if !complete || offset >= treeSize {
		return fileSize, 0
	}

	return fileSize, treeSize - offset
}

// HashTreeDownload requests the hash tree of a file from the remote peer and stores it in the warehouse. The hash and the size of the file are those of its file record.
// It requests the bytes that follow the ones of the hash tree that the warehouse stores, and checks each node against the file hash as it arrives.
// It returns nil once the warehouse stores the whole hash tree: fragments of the file are written from then on, see warehouse.WriteFragment. A file of at most one fragment has no hash tree.
// With a node that is not valid it ends the transfer and returns ErrHashTreeInvalid. If the peer sends a part of the hash tree only, it returns ErrHashTreeIncomplete.
// In both cases the valid nodes received are stored, and a further call continues after them, with this peer or another one. A peer that does not store the hash tree answers Not available.
// It returns ErrHashTreeFileSize if the warehouse stores the file, a fragment or a node of its hash tree with another size of the file.
func (peer *PeerInfo) HashTreeDownload(hash []byte, fileSize uint64) (err error) {
	_, err = peer.hashTreeDownload(hash, fileSize, nil, nil)

	return err
}

// hashTreeDownload requests the hash tree of a file from the remote peer and stores it in the warehouse, as HashTreeDownload describes it. The transfer ends when cancel is closed.
// status is the status of the warehouse that ended the download: StatusErrorHashMismatch with ErrHashTreeInvalid, StatusErrorFileSize with ErrHashTreeFileSize, and the status of an error of the warehouse.
// It is StatusOK otherwise: with the whole hash tree stored, and with an error of the transfer.
// stored, if it is set, is called after each step in which nodes were stored: with the count of their bytes, and with whether the hash tree is complete with them.
func (peer *PeerInfo) hashTreeDownload(hash []byte, fileSize uint64, cancel <-chan struct{}, stored func(size uint64, complete bool)) (status int, err error) {
	wh := peer.Backend.UserWarehouse
	if wh == nil {
		return warehouse.StatusOK, errors.New("hash tree: no warehouse")
	}

	treeSize := hashtree.Size(fileSize)
	if treeSize == 0 {
		return warehouse.StatusOK, nil
	}

	// The size of the file is 0 here if the warehouse stores nothing of the file.
	fileSizeStored, offset, complete := wh.HashTreeStored(hash)
	if fileSizeStored != 0 && fileSizeStored != fileSize {
		return warehouse.StatusErrorFileSize, ErrHashTreeFileSize
	} else if complete {
		return warehouse.StatusOK, nil
	}

	transfer, _, transferSize, _, err := peer.transferRequest(protocol.TransferControlRequestHashTree, hash, offset, treeSize-offset)
	if err != nil {
		return warehouse.StatusOK, err
	}

	reader := closeOnCancel(transfer, cancel)
	defer reader.Close()

	buffer := make([]byte, hashTreeWriteSize)

	// A part of a node at the end of what the peer sends is not read.
	for remaining := transferSize / hashtree.NodeSize * hashtree.NodeSize; remaining > 0; {
		nodes := buffer[:min(uint64(len(buffer)), remaining)]
		if _, err = io.ReadFull(reader, nodes); err != nil {
			return warehouse.StatusOK, err
		}

		complete, status, err := wh.WriteHashTree(hash, fileSize, offset, nodes)
		if status == warehouse.StatusErrorHashMismatch {
			return status, ErrHashTreeInvalid
		} else if status == warehouse.StatusErrorFileSize {
			return status, ErrHashTreeFileSize
		} else if status != warehouse.StatusOK {
			return status, err
		}

		if stored != nil {
			stored(uint64(len(nodes)), complete)
		}
		if complete {
			return warehouse.StatusOK, nil
		}

		offset += uint64(len(nodes))
		remaining -= uint64(len(nodes))
	}

	return warehouse.StatusOK, ErrHashTreeIncomplete
}
