/*
File Name:  Fragments.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

Parts of files. A file that the warehouse does not store whole may be stored in parts: byte ranges of the file, written in any order.
The data of the parts is kept in one file per file hash in the sub-folder "_Parts", next to the list of the byte ranges that are stored:

Offset  Size    Info
0       8       Size of the file
8       16 * n  Byte ranges stored, in ascending order. Each is an offset and a size, 8 bytes each.

Once the parts cover the file and its data matches the file hash, the file is moved to the files that the warehouse stores whole.
*/

package warehouse

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"lukechampine.com/blake3"
)

// partsDirectory is the sub-folder of the warehouse for the parts of files, and partsRangesExt the extension of the file with the byte ranges stored.
const (
	partsDirectory = "_Parts"
	partsRangesExt = ".ranges"
)

// Range is a part of a file: an offset and a size in bytes.
type Range struct {
	Offset uint64 // Offset in the file
	Size   uint64 // Size in bytes
}

// partsPath returns the path of the file with the data of the parts of the file, and of the file with the byte ranges stored.
func (wh *Warehouse) partsPath(hashA string) (pathData, pathRanges string) {
	pathData = filepath.Join(wh.Directory, partsDirectory, hashA)

	return pathData, pathData + partsRangesExt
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

// WritePart stores a part of a file: the data at the offset of the file with the hash and the size. Parts may be written in any order and may overlap.
// A part is reported and served to other peers once it is written, and it cannot be checked on its own: the caller writes only data that it has checked.
// complete is true once the warehouse stores the file whole: when the parts cover the file and its data matches the hash, the file is moved to the files stored whole.
// If the data does not match the hash, all parts of the file are deleted and StatusErrorHashMismatch is returned.
// Return status codes: StatusInvalidHash, StatusErrorPartRange, StatusErrorCreatePath, StatusErrorOpenFile, StatusErrorWriteFile, StatusErrorReadFile, StatusErrorHashMismatch,
// StatusErrorRenameTempFile, StatusErrorCreateHashTree, StatusOK
func (wh *Warehouse) WritePart(hash []byte, fileSize, offset uint64, data []byte) (complete bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	// The part has at least one byte and lies within the file.
	if len(data) == 0 || offset >= fileSize || uint64(len(data)) > fileSize-offset {
		return false, StatusErrorPartRange, errors.New("part is not within the file")
	}

	wh.partsMutex.Lock()
	defer wh.partsMutex.Unlock()

	// A file that is stored whole needs no part.
	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		return true, StatusOK, nil
	}

	pathData, pathRanges := wh.partsPath(hashA)

	fileSizeStored, ranges, found, err := readRanges(pathRanges)
	if err != nil {
		return false, StatusErrorReadFile, err
	} else if found && fileSizeStored != fileSize {
		return false, StatusErrorPartRange, errors.New("size of the file differs from the size of the parts stored")
	}

	if err = createDirectory(filepath.Dir(pathData)); err != nil {
		return false, StatusErrorCreatePath, err
	}

	// The data is written before the byte range is listed: a part that is listed is stored.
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

	if status, err = wh.completeParts(hash, pathData, pathRanges); status != StatusOK {
		return false, status, err
	}

	return true, StatusOK, nil
}

// completeParts moves a file whose parts cover it to the files stored whole, if its data matches the hash. Otherwise it deletes the parts.
func (wh *Warehouse) completeParts(hash []byte, pathData, pathRanges string) (status int, err error) {
	file, err := os.Open(pathData)
	if err != nil {
		return StatusErrorOpenFile, err
	}

	hashWriter := blake3.New(hashSize, nil)
	fileSize, err := io.Copy(hashWriter, file)
	file.Close()
	if err != nil {
		return StatusErrorReadFile, err
	}

	if !slices.Equal(hashWriter.Sum(nil), hash) {
		os.Remove(pathData)
		os.Remove(pathRanges)
		return StatusErrorHashMismatch, errors.New("data of the file does not match its hash")
	}

	pathFull, err := wh.createFilePath(hash)
	if err != nil {
		return StatusErrorCreatePath, err
	}

	// The hash tree is stored before the file: a file that is stored has its hash tree.
	if status, err = wh.createHashTree(hash, pathData, uint64(fileSize)); status != StatusOK {
		return status, err
	}

	// If the file cannot be moved, for example while its data is read, the parts stay: they are served as before.
	if err = os.Rename(pathData, pathFull); err != nil {
		return StatusErrorRenameTempFile, err
	}
	os.Remove(pathRanges)

	return StatusOK, nil
}

// CompleteParts moves a file whose parts cover it to the files stored whole, if its data matches the hash. WritePart does so with the part that completes the file;
// this function repeats it after it failed with StatusErrorRenameTempFile. complete is true if the warehouse stores the file whole.
// If the data does not match the hash, all parts of the file are deleted and StatusErrorHashMismatch is returned.
func (wh *Warehouse) CompleteParts(hash []byte) (complete bool, status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return false, StatusInvalidHash, err
	}

	wh.partsMutex.Lock()
	defer wh.partsMutex.Unlock()

	if _, _, status, _ := wh.FileExists(hash); status == StatusOK {
		return true, StatusOK, nil
	}

	pathData, pathRanges := wh.partsPath(hashA)

	fileSize, ranges, found, err := readRanges(pathRanges)
	if err != nil {
		return false, StatusErrorReadFile, err
	} else if !found {
		return false, StatusFileNotFound, os.ErrNotExist
	} else if len(ranges) != 1 || ranges[0].Offset != 0 || ranges[0].Size != fileSize {
		return false, StatusOK, nil
	}

	if status, err = wh.completeParts(hash, pathData, pathRanges); status != StatusOK {
		return false, status, err
	}

	return true, StatusOK, nil
}

// StoredRanges returns the size of the file and the byte ranges of it that the warehouse stores, in ascending order: one range from 0 to the size for a file that is stored whole,
// otherwise the parts stored. found is false if the warehouse stores no data of the file. A file without data has no byte range.
func (wh *Warehouse) StoredRanges(hash []byte) (fileSize uint64, ranges []Range, found bool) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return 0, nil, false
	}

	if _, fileSize, status, _ := wh.FileExists(hash); status == StatusOK {
		if fileSize == 0 {
			return 0, nil, true
		}
		return fileSize, []Range{{Offset: 0, Size: fileSize}}, true
	}

	wh.partsMutex.Lock()
	defer wh.partsMutex.Unlock()

	_, pathRanges := wh.partsPath(hashA)
	if fileSize, ranges, found, err = readRanges(pathRanges); err != nil || !found {
		return 0, nil, false
	}

	return fileSize, ranges, true
}

// ReadStored reads data of a file that the warehouse stores whole or in parts, and outputs it to the writer: limit bytes from the offset on. The bytes must be stored, see StoredRanges.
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

	// Without a file of parts the file is stored whole. It may have been moved there since the byte ranges were read.
	pathData, _ := wh.partsPath(hashA)

	file, err := os.Open(pathData)
	if err != nil && os.IsNotExist(err) {
		return wh.ReadFile(hash, int64(offset), int64(limit), writer)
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

// DeleteParts deletes the parts of a file. It returns StatusFileNotFound if the warehouse stores no parts of the file.
func (wh *Warehouse) DeleteParts(hash []byte) (status int, err error) {
	hashA, err := ValidateHash(hash)
	if err != nil {
		return StatusInvalidHash, err
	}

	wh.partsMutex.Lock()
	defer wh.partsMutex.Unlock()

	pathData, pathRanges := wh.partsPath(hashA)

	// The byte ranges are removed first: data that is not listed is not stored.
	if err = os.Remove(pathRanges); err != nil && os.IsNotExist(err) {
		return StatusFileNotFound, err
	} else if err != nil {
		return StatusErrorDeleteFile, err
	}

	if err = os.Remove(pathData); err != nil && !os.IsNotExist(err) {
		return StatusErrorDeleteFile, err
	}

	return StatusOK, nil
}
