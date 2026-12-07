/*
File Name:  Hash Tree.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The hash tree of a file (whitepaper § Blockchain, Hash Tree). The warehouse stores the encoded hash tree of each file above the size of a fragment that it stores whole or in fragments,
in a file next to the place of the file, with the extension ".tree". A file of at most one fragment has no hash tree.
The hash tree of a file that is stored is computed from its data. The one of a file that is stored in fragments is received from another peer, see WriteHashTree.
*/

package warehouse

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/PeernetOfficial/core/hashtree"
)

// hashTreeExt is the extension of the file with the encoded hash tree of a file.
const hashTreeExt = ".tree"

// hashTreePath returns the path of the file with the encoded hash tree of the file.
func (wh *Warehouse) hashTreePath(hashA string) (path string) {
	directory, filename := buildPath(wh.Directory, hashA)

	return filepath.Join(directory, filename) + hashTreeExt
}

// createHashTree computes the hash tree of the file with the hash from its data, the file at the path with the size, and stores it. Nothing is stored for a file of at most one fragment.
// The hash tree is stored only if its root is the hash: the data is then the data of the file.
func (wh *Warehouse) createHashTree(hash []byte, pathData string, fileSize uint64) (status int, err error) {
	if fileSize <= hashtree.FragmentSize {
		return StatusOK, nil
	}

	pathFull, err := wh.createFilePath(hash)
	if err != nil {
		return StatusErrorCreatePath, err
	}

	file, err := os.Open(pathData)
	if err != nil {
		return StatusErrorOpenFile, err
	}
	defer file.Close()

	// The hash tree is written to a temporary file and moved to its place once it is complete.
	treeFile, err := wh.tempFile()
	if err != nil {
		return StatusErrorCreateTempFile, err
	}

	root, err := hashtree.Create(treeFile, file, fileSize)
	if errClose := treeFile.Close(); err == nil {
		err = errClose
	}
	if err == nil && !bytes.Equal(root, hash) {
		err = errors.New("data of the file does not match its hash")
	}
	if err == nil {
		err = os.Rename(treeFile.Name(), pathFull+hashTreeExt)
	}
	if err != nil {
		os.Remove(treeFile.Name())
		return StatusErrorCreateHashTree, err
	}

	return StatusOK, nil
}

// ReadHashTree reads the encoded hash tree of a file and outputs it to the writer: limit bytes from the offset on. The bytes must be stored, see HashTreeStored.
// Return status codes: StatusInvalidHash, StatusFileNotFound, StatusErrorOpenFile, StatusErrorSeekFile, StatusErrorReadFile, StatusOK
func (wh *Warehouse) ReadHashTree(hash []byte, offset, limit uint64, writer io.Writer) (status int, bytesRead int64, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return StatusInvalidHash, 0, err
	}

	file, err := os.Open(wh.hashTreePath(hashA))
	if err != nil && os.IsNotExist(err) {
		return StatusFileNotFound, 0, err
	} else if err != nil {
		return StatusErrorOpenFile, 0, err
	}
	defer file.Close()

	if _, err = file.Seek(int64(offset), io.SeekStart); err != nil {
		return StatusErrorSeekFile, 0, err
	}

	if bytesRead, err = io.Copy(writer, io.LimitReader(file, int64(limit))); err != nil {
		return StatusErrorReadFile, bytesRead, err
	}

	return StatusOK, bytesRead, nil
}
