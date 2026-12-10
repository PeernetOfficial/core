/*
File Name:  Fragments.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Fragments of files (whitepaper § Blockchain, Hash Tree). A file that the warehouse does not store whole may be stored in fragments: parts of the file of 262,144 bytes, the last one may be shorter,
written in any order. A fragment is checked before it is stored: against the hash tree of the file, or against the file hash if the file is one fragment.
The warehouse stores the hash tree of the file before the first fragment, see WriteHashTree.

The data of the fragments is kept in one file per file hash in the sub-folder "_Fragments", next to the list of the byte ranges that are stored:

Offset  Size    Info
0       8       Size of the file
8       16 * n  Byte ranges stored, in ascending order. Each is an offset and a size, 8 bytes each.

A hash tree that is received is kept there as well, with the extension ".tree": its first nodes, each one checked. Once it is complete it is moved to its place, next to the place of the file.

Once the fragments cover the file, the file is moved to the files that the warehouse stores whole.
*/

package warehouse

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/PeernetOfficial/core/hashtree"
)

// fragmentsDirectory is the sub-folder of the warehouse for the fragments of files, and fragmentsRangesExt the extension of the file with the byte ranges stored.
const (
	fragmentsDirectory = "_Fragments"
	fragmentsRangesExt = ".ranges"
)

// Range is a part of a file: an offset and a size in bytes.
type Range struct {
	Offset uint64 // Offset in the file
	Size   uint64 // Size in bytes
}

// fragmentsPath returns the path of the file with the data of the fragments of the file, of the file with the byte ranges stored, and of the hash tree while it is received.
func (wh *Warehouse) fragmentsPath(hashA string) (pathData, pathRanges, pathTree string) {
	pathData = filepath.Join(wh.Directory, fragmentsDirectory, hashA)

	return pathData, pathData + fragmentsRangesExt, pathData + hashTreeExt
}

// readRanges reads the size of the file and the byte ranges stored from the file at the path. found is false if the file does not exist.
func readRanges(pathRanges string) (fileSize uint64, ranges []Range, found bool, err error) {
	data, err := os.ReadFile(pathRanges)
	if err != nil && os.IsNotExist(err) {
		return 0, nil, false, nil
	} else if err != nil {
		return 0, nil, false, err
	} else if len(data) < 8 || (len(data)-8)%16 != 0 {
		return 0, nil, false, errors.New("invalid file of byte ranges")
	}

	fileSize = binary.LittleEndian.Uint64(data[0:8])
	for data = data[8:]; len(data) > 0; data = data[16:] {
		ranges = append(ranges, Range{Offset: binary.LittleEndian.Uint64(data[0:8]), Size: binary.LittleEndian.Uint64(data[8:16])})
	}

	return fileSize, ranges, true, nil
}

// writeRanges writes the size of the file and the byte ranges stored to the file at the path. It replaces the file in one step.
func writeRanges(pathRanges string, fileSize uint64, ranges []Range) (err error) {
	data := binary.LittleEndian.AppendUint64(make([]byte, 0, 8+16*len(ranges)), fileSize)
	for _, part := range ranges {
		data = binary.LittleEndian.AppendUint64(data, part.Offset)
		data = binary.LittleEndian.AppendUint64(data, part.Size)
	}

	pathTemp := pathRanges + ".new"
	if err = os.WriteFile(pathTemp, data, 0666); err != nil {
		return err
	}

	return os.Rename(pathTemp, pathRanges)
}

// rangesAdd returns the byte ranges with the part added, in ascending order. Ranges that overlap or touch are one range.
func rangesAdd(ranges []Range, part Range) (merged []Range) {
	ranges = append(slices.Clone(ranges), part)
	slices.SortFunc(ranges, func(a, b Range) int {
		if a.Offset < b.Offset {
			return -1
		} else if a.Offset > b.Offset {
			return 1
		}
		return 0
	})

	for _, next := range ranges {
		if count := len(merged); count > 0 && next.Offset <= merged[count-1].Offset+merged[count-1].Size {
			merged[count-1].Size = max(merged[count-1].Offset+merged[count-1].Size, next.Offset+next.Size) - merged[count-1].Offset
			continue
		}

		merged = append(merged, next)
	}

	return merged
}

// checkFileSize checks the size of a file against the size that the warehouse stores for the file: the size of the file that is stored whole,
// or the size that the hash tree and the fragments of the file were written with. Any size is the one of a file that the warehouse stores nothing of.
// The caller holds the lock of the fragments.
func (wh *Warehouse) checkFileSize(hash []byte, hashA string, fileSize uint64) (status int, err error) {
	if fileSizeStored, _, found := wh.storedRanges(hash, hashA); found && fileSizeStored != fileSize {
		return StatusErrorFileSize, errors.New("size of the file differs from the size stored")
	}

	return StatusOK, nil
}

// WriteHashTree stores bytes of the encoded hash tree of a file as they are received from another peer: the data is whole nodes, and it follows the bytes of the hash tree that are stored.
// Each node is checked against the file hash through the nodes before it, and the nodes that are valid are stored. With a node that is not valid it returns StatusErrorHashMismatch:
// the nodes before it are stored, and the hash tree continues at that node. See HashTreeStored for the bytes stored.
// If the nodes stored are not valid themselves, they are deleted and StatusErrorHashTree is returned: the hash tree starts again.
// complete is true once the warehouse stores the whole hash tree. Fragments of the file are written from then on, see WriteFragment.
// The size of the file is the one that the warehouse stores for the file, if it stores the file, a fragment or a node of it: with another size StatusErrorFileSize is returned, whatever the data is.
// DeleteFragments deletes what is stored of a file that is not stored whole; the file is then written with any size.
// Return status codes: StatusInvalidHash, StatusErrorFileSize, StatusErrorPartRange, StatusErrorCreatePath, StatusErrorOpenFile, StatusErrorReadFile, StatusErrorWriteFile, StatusErrorHashTree,
// StatusErrorHashMismatch, StatusErrorRenameTempFile, StatusOK
func (wh *Warehouse) WriteHashTree(hash []byte, fileSize, offset uint64, data []byte) (complete bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if status, err = wh.checkFileSize(hash, hashA, fileSize); status != StatusOK {
		return false, status, err
	}

	// The data is at least one node and lies within the hash tree. A file of at most one fragment has no hash tree.
	treeSize := hashtree.Size(fileSize)
	if len(data) == 0 || len(data)%hashtree.NodeSize != 0 || offset >= treeSize || uint64(len(data)) > treeSize-offset {
		return false, StatusErrorPartRange, errors.New("data is not nodes within the hash tree")
	}

	// A hash tree that is stored whole needs no node.
	if _, treeSizeStored, complete := wh.hashTreeStored(hash, hashA); complete {
		return true, StatusOK, nil
	} else if treeSizeStored != offset {
		return false, StatusErrorPartRange, errors.New("data does not follow the hash tree stored")
	}

	_, pathRanges, pathTree := wh.fragmentsPath(hashA)

	_, _, found, err := readRanges(pathRanges)
	if err != nil {
		return false, StatusErrorReadFile, err
	}

	if err = createDirectory(filepath.Dir(pathTree)); err != nil {
		return false, StatusErrorCreatePath, err
	}

	file, err := os.OpenFile(pathTree, os.O_RDWR|os.O_CREATE, 0666)
	if err != nil {
		return false, StatusErrorOpenFile, err
	}

	// The nodes that follow are checked against the nodes above them, which are stored.
	verifier, err := hashtree.NewVerifierAt(hash, fileSize, file, offset/hashtree.NodeSize)
	if err != nil {
		file.Close()
		os.Remove(pathTree)
		return false, StatusErrorHashTree, err
	}

	valid := 0
	for ; valid < len(data) && verifier.Node(data[valid:valid+hashtree.NodeSize]); valid += hashtree.NodeSize {
	}

	// The size of the file is stored before the first node.
	if valid > 0 && !found {
		err = writeRanges(pathRanges, fileSize, nil)
	}
	if err == nil {
		_, err = file.WriteAt(data[:valid], int64(offset))
	}
	if errClose := file.Close(); err == nil {
		err = errClose
	}
	if err != nil {
		return false, StatusErrorWriteFile, err
	}

	if valid == 0 && offset == 0 {
		os.Remove(pathTree)
	}

	if valid < len(data) {
		return false, StatusErrorHashMismatch, errors.New("node of the hash tree is not valid")
	} else if !verifier.Complete() {
		return false, StatusOK, nil
	}

	// The hash tree is complete: it is moved to its place.
	if _, err = wh.createFilePath(hash); err != nil {
		return false, StatusErrorCreatePath, err
	} else if err = os.Rename(pathTree, wh.hashTreePath(hashA)); err != nil {
		return false, StatusErrorRenameTempFile, err
	}

	return true, StatusOK, nil
}

// checkFragment checks a fragment of a file against the hash tree of the file that the warehouse stores, or against the file hash if the file is one fragment.
func (wh *Warehouse) checkFragment(hash []byte, hashA string, fileSize, offset uint64, data []byte) (status int, err error) {
	var tree io.ReaderAt

	if hashtree.Size(fileSize) > 0 {
		file, err := os.Open(wh.hashTreePath(hashA))
		if err != nil {
			return StatusErrorHashTree, err
		}
		defer file.Close()

		tree = file
	}

	if valid, err := hashtree.FragmentValid(hash, fileSize, offset, data, tree); err != nil {
		return StatusErrorHashTree, err
	} else if !valid {
		return StatusErrorHashMismatch, errors.New("data of the fragment does not match the hash tree of the file")
	}

	return StatusOK, nil
}

// WriteFragment stores a fragment of a file: the data of the fragment that starts at the offset of the file with the hash and the size. Fragments may be written in any order.
// The fragment is checked against the hash tree of the file, which the warehouse has to store whole (see WriteHashTree), or against the file hash if the file is one fragment.
// A fragment that is not valid is not stored, and StatusErrorHashMismatch is returned. A fragment that is stored is reported and served to other peers.
// complete is true once the warehouse stores the file whole: when the fragments cover the file, it is moved to the files stored whole.
// The size of the file is the one that the warehouse stores for the file, see WriteHashTree: with another size StatusErrorFileSize is returned, whatever the data is.
// Return status codes: StatusInvalidHash, StatusErrorFileSize, StatusErrorPartRange, StatusErrorHashTree, StatusErrorHashMismatch, StatusErrorCreatePath, StatusErrorOpenFile, StatusErrorWriteFile,
// StatusErrorReadFile, StatusErrorRenameTempFile, StatusOK
func (wh *Warehouse) WriteFragment(hash []byte, fileSize, offset uint64, data []byte) (complete bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if status, err = wh.checkFileSize(hash, hashA, fileSize); status != StatusOK {
		return false, status, err
	}

	// The data is the one of a whole fragment of the file.
	if size, valid := hashtree.FragmentLength(fileSize, offset); !valid || uint64(len(data)) != size {
		return false, StatusErrorPartRange, errors.New("data is not a fragment of the file")
	}

	// A file that is stored whole needs no fragment.
	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		return true, StatusOK, nil
	}

	pathData, pathRanges, _ := wh.fragmentsPath(hashA)

	_, ranges, _, err := readRanges(pathRanges)
	if err != nil {
		return false, StatusErrorReadFile, err
	}

	if status, err = wh.checkFragment(hash, hashA, fileSize, offset, data); status != StatusOK {
		return false, status, err
	}

	if err = createDirectory(filepath.Dir(pathData)); err != nil {
		return false, StatusErrorCreatePath, err
	}

	// The data is written before the byte range is listed: a fragment that is listed is stored.
	file, err := os.OpenFile(pathData, os.O_WRONLY|os.O_CREATE, 0666)
	if err != nil {
		return false, StatusErrorOpenFile, err
	}

	_, err = file.WriteAt(data, int64(offset))
	if errClose := file.Close(); err == nil {
		err = errClose
	}
	if err != nil {
		return false, StatusErrorWriteFile, err
	}

	ranges = rangesAdd(ranges, Range{Offset: offset, Size: uint64(len(data))})
	if err = writeRanges(pathRanges, fileSize, ranges); err != nil {
		return false, StatusErrorWriteFile, err
	}

	if len(ranges) != 1 || ranges[0].Offset != 0 || ranges[0].Size != fileSize {
		return false, StatusOK, nil
	}

	if status, err = wh.completeFragments(hash, pathData, pathRanges); status != StatusOK {
		return false, status, err
	}

	return true, StatusOK, nil
}

// completeFragments moves a file whose fragments cover it to the files stored whole. Each fragment was checked when it was written, and the hash tree of the file is at its place.
// The ledger lists the file as stored whole from then on. If the ledger is not written, StatusErrorWriteFile is returned: the file is stored whole.
func (wh *Warehouse) completeFragments(hash []byte, pathData, pathRanges string) (status int, err error) {
	pathFull, err := wh.createFilePath(hash)
	if err != nil {
		return StatusErrorCreatePath, err
	}

	// If the file cannot be moved, for example while its data is read, the fragments stay: they are served as before.
	if err = os.Rename(pathData, pathFull); err != nil {
		return StatusErrorRenameTempFile, err
	}
	os.Remove(pathRanges)

	if err = wh.swarmWhole(hash); err != nil {
		return StatusErrorWriteFile, err
	}

	return StatusOK, nil
}

// CompleteFragments moves a file whose fragments cover it to the files stored whole. WriteFragment does so with the fragment that completes the file;
// this function repeats it after it failed with StatusErrorRenameTempFile. complete is true if the warehouse stores the file whole.
func (wh *Warehouse) CompleteFragments(hash []byte) (complete bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		return true, StatusOK, nil
	}

	pathData, pathRanges, _ := wh.fragmentsPath(hashA)

	fileSize, ranges, found, err := readRanges(pathRanges)
	if err != nil {
		return false, StatusErrorReadFile, err
	} else if !found {
		return false, StatusFileNotFound, os.ErrNotExist
	} else if len(ranges) != 1 || ranges[0].Offset != 0 || ranges[0].Size != fileSize {
		return false, StatusOK, nil
	}

	if status, err = wh.completeFragments(hash, pathData, pathRanges); status != StatusOK {
		return false, status, err
	}

	return true, StatusOK, nil
}

// storedRanges returns the size of the file and the byte ranges of it that the warehouse stores. The caller holds the lock of the fragments.
func (wh *Warehouse) storedRanges(hash []byte, hashA string) (fileSize uint64, ranges []Range, found bool) {
	if _, fileSize, status, _ := wh.FileExists(hash); status == StatusOK {
		if fileSize == 0 {
			return 0, nil, true
		}
		return fileSize, []Range{{Offset: 0, Size: fileSize}}, true
	}

	_, pathRanges, _ := wh.fragmentsPath(hashA)
	fileSize, ranges, found, err := readRanges(pathRanges)
	if err != nil || !found {
		return 0, nil, false
	}

	return fileSize, ranges, true
}

// StoredRanges returns the size of the file and the byte ranges of it that the warehouse stores, in ascending order: one range from 0 to the size for a file that is stored whole,
// otherwise the fragments stored. found is false if the warehouse stores nothing of the file. A file without data has no byte range, and a file of which the hash tree alone is stored.
func (wh *Warehouse) StoredRanges(hash []byte) (fileSize uint64, ranges []Range, found bool) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return 0, nil, false
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	return wh.storedRanges(hash, hashA)
}

// hashTreeStored returns what the warehouse stores of the hash tree of a file, see HashTreeStored. The caller holds the lock of the fragments.
func (wh *Warehouse) hashTreeStored(hash []byte, hashA string) (fileSize, treeSize uint64, complete bool) {
	// The size of the file is the one of the file stored whole, or the one stored with its fragments.
	fileSize, _, _ = wh.storedRanges(hash, hashA)

	// The hash tree at its place is the one of the file if it has the size of the hash tree of a file of that size.
	if info, err := os.Stat(wh.hashTreePath(hashA)); err == nil && uint64(info.Size()) == hashtree.Size(fileSize) {
		return fileSize, uint64(info.Size()), true
	}

	// The hash tree while it is received: its first nodes.
	_, _, pathTree := wh.fragmentsPath(hashA)
	if info, err := os.Stat(pathTree); err == nil {
		return fileSize, uint64(info.Size()) / hashtree.NodeSize * hashtree.NodeSize, false
	}

	return fileSize, 0, false
}

// HashTreeStored returns the size of the file, and the size of the encoded hash tree of the file that the warehouse stores from the start of the tree on.
// complete is true if it is the whole hash tree: the one of a file that is stored, or one that was received whole. Otherwise the size is that of the first nodes received, see WriteHashTree.
// A file of at most one fragment has no hash tree.
func (wh *Warehouse) HashTreeStored(hash []byte) (fileSize, treeSize uint64, complete bool) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return 0, 0, false
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	return wh.hashTreeStored(hash, hashA)
}

// ReadStored reads data of a file that the warehouse stores whole or in fragments, and outputs it to the writer: limit bytes from the offset on. The bytes must be stored, see StoredRanges.
// The data of fragments is read in pieces of at most the size of a fragment. The file with the data of the fragments is open while a piece is read from it, and closed while the piece is output to the writer:
// a fragment that completes the file moves it to the files stored whole while the reader outputs data, and the reader reads the rest from there.
// Return status codes: StatusInvalidHash, StatusFileNotFound, StatusErrorPartRange, StatusErrorOpenFile, StatusErrorSeekFile, StatusErrorReadFile, StatusOK
func (wh *Warehouse) ReadStored(hash []byte, offset, limit uint64, writer io.Writer) (status int, bytesRead int64, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return StatusInvalidHash, 0, err
	} else if limit == 0 {
		return StatusOK, 0, nil
	}

	_, ranges, found := wh.StoredRanges(hash)
	if !found {
		return StatusFileNotFound, 0, os.ErrNotExist
	}

	index := slices.IndexFunc(ranges, func(part Range) bool {
		return offset >= part.Offset && offset-part.Offset < part.Size && limit <= part.Size-(offset-part.Offset)
	})
	if index == -1 {
		return StatusErrorPartRange, 0, errors.New("data is not stored")
	}

	buffer := make([]byte, min(limit, hashtree.FragmentSize))

	for limit > 0 {
		piece := buffer[:min(limit, uint64(len(buffer)))]

		// Without a file of fragments the file is stored whole. It may have been moved there since the byte ranges were read, or since the piece before.
		if status, err = wh.readFragments(hashA, offset, piece); status == StatusFileNotFound {
			status, count, err := wh.ReadFile(hash, int64(offset), int64(limit), writer)
			return status, bytesRead + count, err
		} else if status != StatusOK {
			return status, bytesRead, err
		}

		count, err := writer.Write(piece)
		bytesRead += int64(count)
		if err != nil {
			return StatusErrorReadFile, bytesRead, err
		}

		offset += uint64(len(piece))
		limit -= uint64(len(piece))
	}

	return StatusOK, bytesRead, nil
}

// readFragments reads the bytes at the offset of the file with the data of the fragments of a file. It returns StatusFileNotFound if there is no such file.
// The lock of the fragments is held while the file is open: it is closed when a fragment that completes the file moves it.
func (wh *Warehouse) readFragments(hashA string, offset uint64, data []byte) (status int, err error) {
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	pathData, _, _ := wh.fragmentsPath(hashA)

	file, err := os.Open(pathData)
	if err != nil && os.IsNotExist(err) {
		return StatusFileNotFound, err
	} else if err != nil {
		return StatusErrorOpenFile, err
	}
	defer file.Close()

	if _, err = file.ReadAt(data, int64(offset)); err != nil {
		return StatusErrorReadFile, err
	}

	return StatusOK, nil
}

// deleteFragments deletes the fragments of a file and the hash tree while it is received. The hash tree at its place is deleted if the file is not stored whole.
// The caller holds the lock of the fragments.
func (wh *Warehouse) deleteFragments(hash []byte, hashA string) (status int, err error) {
	pathData, pathRanges, pathTree := wh.fragmentsPath(hashA)

	// The byte ranges are removed first: data that is not listed is not stored.
	if err = os.Remove(pathRanges); err != nil && os.IsNotExist(err) {
		return StatusFileNotFound, err
	} else if err != nil {
		return StatusErrorDeleteFile, err
	}

	paths := []string{pathData, pathTree}
	if _, _, status, _ := wh.FileExists(hash); status != StatusOK {
		paths = append(paths, wh.hashTreePath(hashA))
	}

	for _, path := range paths {
		if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
			return StatusErrorDeleteFile, err
		}
	}

	return StatusOK, nil
}

// DeleteFragments deletes the fragments of a file, and its hash tree and the file records that it was downloaded for if the file is not stored whole.
// It returns StatusFileNotFound if the warehouse stores no fragment of the file and received no node of its hash tree.
func (wh *Warehouse) DeleteFragments(hash []byte) (status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return StatusInvalidHash, err
	}

	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	if status, err = wh.deleteFragments(hash, hashA); status != StatusOK {
		return status, err
	}

	return wh.swarmDeleted(hash, hashA)
}

// deleteAllFragments deletes the fragments of all files, and their hash trees.
func (wh *Warehouse) deleteAllFragments() (err error) {
	wh.fragmentsMutex.Lock()
	defer wh.fragmentsMutex.Unlock()

	entries, err := os.ReadDir(filepath.Join(wh.Directory, fragmentsDirectory))
	if err != nil && os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}

	for _, entry := range entries {
		hashA, isRanges := strings.CutSuffix(entry.Name(), fragmentsRangesExt)
		if !isRanges {
			continue
		}

		if hash, err := hex.DecodeString(hashA); err == nil && len(hash) == hashSize {
			wh.deleteFragments(hash, hashA)
		}
	}

	return os.RemoveAll(filepath.Join(wh.Directory, fragmentsDirectory))
}
