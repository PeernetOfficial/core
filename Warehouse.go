/*
File Name:  Warehouse.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"errors"

	"github.com/PeernetOfficial/core/blockchain"
	"github.com/PeernetOfficial/core/warehouse"
)

func (backend *Backend) initUserWarehouse() {
	var err error
	backend.UserWarehouse, err = warehouse.Init(backend.Config.WarehouseMain)

	if err != nil {
		backend.LogError("initUserWarehouse", "error: %s\n", err.Error())
	}
}

// DeleteFileUnused deletes what the warehouse stores of a file that no file record names: the ledger of the warehouse lists no file record that the file was downloaded for, see warehouse.AddRecord,
// and the own blockchain has no file record with the hash of the file. deleted is false for a file that a file record names: it stays in the warehouse.
// It is called after a file record was deleted: one of the own blockchain, or one that a file was downloaded for.
// The status is the one of the warehouse, warehouse.StatusFileNotFound for a file that the warehouse stores nothing of.
func (backend *Backend) DeleteFileUnused(hash []byte) (deleted bool, status int, err error) {
	if backend.UserWarehouse == nil {
		return false, warehouse.StatusFileNotFound, errors.New("no warehouse")
	}

	// The own blockchain is read for a file record with the hash. If it is not read, the file stays.
	files, statusBlockchain := backend.UserBlockchain.FileExists(hash)
	if statusBlockchain != blockchain.StatusOK {
		return false, warehouse.StatusErrorDeleteFile, errors.New("the own blockchain is not read")
	} else if len(files) > 0 {
		return false, warehouse.StatusOK, nil
	}

	return backend.UserWarehouse.DeleteFileUnlisted(hash)
}
