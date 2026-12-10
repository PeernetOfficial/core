/*
File Name:  Store.go
Copyright:  2021 Peernet Foundation s.r.o.
Author:     Peter Kleissner
*/

package warehouse

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lukechampine.com/blake3"
)

const (
	StatusOK                  = 0  // Success.
	StatusErrorCreateTempFile = 1  // Error creating a temporary file.
	StatusErrorWriteTempFile  = 2  // Error writing temporary file.
	StatusErrorCloseTempFile  = 3  // Error closing temporary file.
	StatusErrorRenameTempFile = 4  // Error renaming temporary file.
	StatusErrorCreatePath     = 5  // Error creating path for target file in warehouse.
	StatusErrorOpenFile       = 7  // Error opening file.
	StatusInvalidHash         = 8  // Invalid hash.
	StatusFileNotFound        = 9  // File not found.
	StatusErrorDeleteFile     = 10 // Error deleting file.
	StatusErrorReadFile       = 11 // Error reading file.
	StatusErrorSeekFile       = 12 // Error seeking to position in file.
	StatusErrorTargetExists   = 13 // Target file already exists.
	StatusErrorCreateTarget   = 14 // Error creating target file.
	StatusErrorCreateHashTree = 15 // Error creating the hash tree of the file.
	StatusErrorHashTree       = 16 // The hash tree of the file is not stored whole, or the nodes stored are not valid.
	StatusErrorWriteFile      = 17 // Error writing file.
	StatusErrorPartRange      = 18 // The data is not a fragment of the file or not the nodes that follow in its hash tree, or the data to read is not stored.
	StatusErrorHashMismatch   = 19 // The fragment or the node of the hash tree is not valid.
	StatusErrorFileSize       = 20 // The size of the file differs from the size that the warehouse stores for the file.
	StatusInvalidBlockchain   = 21 // Invalid Peer ID of a blockchain.
)

// CreateFile creates a new file in the warehouse. The hash tree of a file above the size of a fragment is stored with it.
// A file that the ledger lists with fragments is listed as stored whole from then on.
func (wh *Warehouse) CreateFile(data io.Reader) (hash []byte, status int, err error) {
	// create a temporary file to hold the body content
	tmpFile, err := wh.tempFile()
	if err != nil {
		return nil, StatusErrorCreateTempFile, err
	}

	tmpFileName := tmpFile.Name()

	// create the hash-writer
	hashWriter := blake3.New(hashSize, nil)

	// the multi-writer writes to the temp-file and the hash simultaneously
	mw := io.MultiWriter(tmpFile, hashWriter)

	// copy into the multiwriter
	fileSize, err := io.Copy(mw, data)
	if err != nil {
		tmpFile.Close()
		os.Remove(tmpFileName)
		return nil, StatusErrorWriteTempFile, err
	}

	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpFileName)
		return nil, StatusErrorCloseTempFile, err
	}

	hash = hashWriter.Sum(nil)

	// Check if the file exists
	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		// file exists already, temp file not needed
		os.Remove(tmpFileName)

		// return success
		return hash, StatusOK, nil
	}

	// Destination
	pathFull, err := wh.createFilePath(hash)
	if err != nil {
		os.Remove(tmpFileName)
		return nil, StatusErrorCreatePath, err
	}

	// first check if the file is already stored. if not rename the temp file to the final one
	if _, err := os.Stat(pathFull); err == nil {
		// file exists already, temp file not needed
		os.Remove(tmpFileName)
	} else {
		// The hash tree is stored before the file: a file that is stored has its hash tree.
		if status, err = wh.createHashTree(hash, tmpFileName, uint64(fileSize)); status != StatusOK {
			os.Remove(tmpFileName)
			return nil, status, err
		}

		// rename temp file to final one with proper path
		if err := os.Rename(tmpFileName, pathFull); err != nil {
			os.Remove(tmpFileName)

			// A race condition may exist where the file exists here. If it does, continue successfully.
			if _, err = os.Stat(pathFull); err != nil {
				return nil, StatusErrorRenameTempFile, err
			}
		}

		if err = wh.swarmWhole(hash); err != nil {
			return nil, StatusErrorWriteFile, err
		}
	}

	return hash, StatusOK, nil
}

// CreateFileFromPath creates a file from an existing file path.
// Warning: An attacker could supply any local file using this function, put them into storage and read them! No input path verification or limitation is done.
func (wh *Warehouse) CreateFileFromPath(file string) (hash []byte, status int, err error) {
	fileHandle, err := os.Open(file)
	if err != nil && os.IsNotExist(err) {
		return nil, StatusFileNotFound, err
	} else if err != nil {
		// cannot open file
		return nil, StatusErrorOpenFile, err
	}
	defer fileHandle.Close()

	// create the file using the opened file
	return wh.CreateFile(fileHandle)
}

// ReadFile reads a file from the warehouse and outputs it to the writer
// Offset is the position in the file to start reading. Limit (0 = not used) defines how many bytes to read starting at the offset.
// Return status codes: StatusInvalidHash, StatusFileNotFound, StatusErrorOpenFile, StatusErrorSeekFile, StatusErrorReadFile, StatusOK
func (wh *Warehouse) ReadFile(hash []byte, offset, limit int64, writer io.Writer) (status int, bytesRead int64, err error) {
	// validate the hash and build the path
	// 17.01.2022: This code previously used wh.FileExists which is not performant when used frequently. It is faster to instead catch the file-not-exist error on os.Open.
	hashA, err := ValidateHash(hash)
	if err != nil {
		return StatusInvalidHash, 0, err
	}

	a, b := buildPath(wh.Directory, hashA)
	path := filepath.Join(a, b)

	// read the file from disk
	var reader io.ReadSeeker
	retryCount := 0
retryOpenFile:

	file, err := os.Open(path)
	if err != nil && os.IsNotExist(err) {
		// Catch the error file not exist here.
		return StatusFileNotFound, 0, err
	} else if err != nil {
		// There may be a race condition when the file is being written: "The process cannot access the file because it is being used by another process."
		// Wait up to 3 times for 400ms.
		if strings.Contains(err.Error(), "cannot access the file because it is being used by another process") && retryCount < 3 {
			retryCount++
			time.Sleep(time.Millisecond * 400)
			goto retryOpenFile
		}

		return StatusErrorOpenFile, 0, err
	}
	defer file.Close()

	reader = file

	// seek to offset, if provided
	if offset > 0 {
		if _, err = reader.Seek(offset, io.SeekStart); err != nil {
			return StatusErrorSeekFile, 0, err
		}
	}

	// read the file and copy it into the output
	if limit > 0 {
		bytesRead, err = io.Copy(writer, io.LimitReader(reader, limit))
	} else {
		bytesRead, err = io.Copy(writer, reader)
	}

	// do not consider EOF an error if all bytes were read
	if err != nil {
		return StatusErrorReadFile, bytesRead, err
	}

	return StatusOK, bytesRead, nil
}

// DeleteFile deletes a file from the warehouse, with its hash tree, with fragments of the file that are stored next to it, and with the file records that it was downloaded for.
func (wh *Warehouse) DeleteFile(hash []byte) (status int, err error) {
	path, _, status, err := wh.FileExists(hash)
	if status != StatusOK {
		return status, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if status, err = wh.deleteWhole(hash, path); status != StatusOK {
		return status, err
	}

	return wh.swarmDeleted(hash, hex.EncodeToString(hash))
}

// deleteWhole deletes a file that is stored whole at the path, with its hash tree and with fragments of the file that are stored next to it. The caller holds the lock of the fragments.
func (wh *Warehouse) deleteWhole(hash []byte, path string) (status int, err error) {
	if err := os.Remove(path); err != nil {
		return StatusErrorDeleteFile, err
	}

	if err := os.Remove(path + hashTreeExt); err != nil && !os.IsNotExist(err) {
		return StatusErrorDeleteFile, err
	}

	if status, err := wh.deleteFragments(hash, hex.EncodeToString(hash)); status != StatusOK && status != StatusFileNotFound {
		return status, err
	}

	return StatusOK, nil
}

// DeleteFileUnlisted deletes what the warehouse stores of a file that the ledger does not list, see AddRecord: the file with its hash tree, and fragments of it.
// deleted is false with StatusOK for a file that the ledger lists: the file was downloaded for a file record, and it stays. No file record is added for the file in between.
// Return status codes: StatusInvalidHash, StatusFileNotFound, StatusErrorDeleteFile, StatusOK
func (wh *Warehouse) DeleteFileUnlisted(hash []byte) (deleted bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	wh.swarmMutex.Lock()
	_, listed := wh.swarmFiles[[hashSize]byte(hash)]
	wh.swarmMutex.Unlock()

	if listed {
		return false, StatusOK, nil
	}

	if path, _, statusWhole, _ := wh.FileExists(hash); statusWhole == StatusOK {
		status, err = wh.deleteWhole(hash, path)
	} else {
		status, err = wh.deleteFragments(hash, hashA)
	}

	return status == StatusOK, status, err
}

// FileExists checks if the file exists. It returns StatusInvalidHash, StatusFileNotFound, or StatusOK.
func (wh *Warehouse) FileExists(hash []byte) (path string, fileSize uint64, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return "", 0, StatusInvalidHash, err
	}

	a, b := buildPath(wh.Directory, hashA)
	path = filepath.Join(a, b)

	if fileInfo, err := os.Stat(path); err == nil {
		// file exists
		return path, uint64(fileInfo.Size()), StatusOK, nil
	}

	return "", 0, StatusFileNotFound, os.ErrNotExist
}

// DeleteWarehouse deletes all files in the warehouse, all fragments of files, all hash trees, and the file records that the files were downloaded for.
func (wh *Warehouse) DeleteWarehouse() (err error) {
	if err = wh.swarmClear(); err != nil {
		return err
	}

	if err = wh.deleteAllFragments(); err != nil {
		return err
	}

	return wh.IterateFiles(func(Hash []byte, Size int64) (Continue bool) {
		wh.DeleteFile(Hash)

		return true
	})
}

// ReadFileToDisk reads a file from the warehouse and outputs it to the target file. The function fails with StatusErrorTargetExists if the target file already exists.
// Offset is the position in the file to start reading. Limit (0 = not used) defines how many bytes to read starting at the offset.
// Return status codes: StatusInvalidHash, StatusFileNotFound, StatusErrorTargetExists, StatusErrorCreateTarget, StatusErrorOpenFile, StatusErrorSeekFile, StatusErrorReadFile, StatusOK
func (wh *Warehouse) ReadFileToDisk(hash []byte, offset, limit int64, fileTarget string) (status int, bytesRead int64, err error) {
	// check if the target file already exist
	if _, err := os.Stat(fileTarget); err == nil {
		return StatusErrorTargetExists, 0, nil
	}

	// create the target file
	fileT, err := os.OpenFile(fileTarget, os.O_WRONLY|os.O_CREATE, 0666) // 666 = All uses can read/write
	if err != nil {
		return StatusErrorCreateTarget, 0, err
	}
	defer fileT.Close()

	return wh.ReadFile(hash, offset, limit, fileT)
}
