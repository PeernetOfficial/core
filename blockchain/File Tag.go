/*
File Name:  File Tag.go
Copyright:  2021 Kleissner Ventures Ltd
Author:     Peter Kleissner

Metadata tags provide meta information about files.
*/

package blockchain

import (
	"encoding/binary"
	"errors"
	"time"
)

// List of defined file tags.
const (
	TagName        = 0 // Name of file.
	TagFolder      = 1 // Folder of the file. Folders are separated by "/".
	TagDescription = 2 // Arbitrary description of the file. May contain hashtags.
	TagDateCreated = 3 // Date when the file was originally created. This may differ from the date in the block record, which indicates when the file was shared.
)

// Future tags to be defined for audio/video: Artist, Album, Title, Length, Bitrate, Codec
// Windows list: https://docs.microsoft.com/en-us/windows/win32/wmdm/metadata-constants

// ---- encoding ----

// Date returns the tags data as date encoded
func (tag *BlockRecordFileTag) Date() (time.Time, error) {
	if tag == nil {
		return time.Time{}, errors.New("tag not available")
	} else if len(tag.Data) != 8 {
		return time.Time{}, errors.New("file tag date invalid size")
	}

	timeB := int64(binary.LittleEndian.Uint64(tag.Data[0:8]))
	return time.Unix(timeB, 0).UTC(), nil
}

// Text returns the tags data as text encoded
func (tag *BlockRecordFileTag) Text() string {
	return string(tag.Data)
}

// TagFromDate returns a tag from date
func TagFromDate(Type uint16, Date time.Time) BlockRecordFileTag {
	var tempDate [8]byte
	binary.LittleEndian.PutUint64(tempDate[0:8], uint64(Date.UTC().Unix()))

	return BlockRecordFileTag{Type: Type, Data: tempDate[:]}
}

// TagFromText returns a tag from text
func TagFromText(Type uint16, Text string) BlockRecordFileTag {
	return BlockRecordFileTag{Type: Type, Data: []byte(Text)}
}

// GetTag returns the tag with the type or nil if not available.
func (file *BlockRecordFile) GetTag(Type uint16) (tag *BlockRecordFileTag) {
	for n := range file.Tags {
		if file.Tags[n].Type == Type {
			return &file.Tags[n]
		}
	}

	return nil
}
