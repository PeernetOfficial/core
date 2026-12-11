/*
File Name:  File Detection_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package webapi

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeernetOfficial/core"
)

// TestFileDetectType tests the File Type and File Format of a file: the ones of the extension of its name, and the ones of the first 512 bytes of its data if the name has none.
// The file is closed after the detection: it is deleted right after, and Windows deletes no file that is open.
func TestFileDetectType(t *testing.T) {
	folder := t.TempDir()

	text := bytes.Repeat([]byte("plain text "), 60)
	binary := make([]byte, 2000)
	for n := range binary {
		binary[n] = byte(n)
	}

	tests := []struct {
		name                 string
		data                 []byte
		fileType, fileFormat uint16
	}{
		// a name without an extension: the data decides
		{"text 13 bytes", text[:13], core.TypeText, core.FormatText},
		{"text 99 bytes", text[:99], core.TypeText, core.FormatText},
		{"text 511 bytes", text[:511], core.TypeText, core.FormatText},
		{"text 512 bytes", text[:512], core.TypeText, core.FormatText},
		{"text 660 bytes", text, core.TypeText, core.FormatText},
		{"text then binary", append(bytes.Clone(text[:512]), binary...), core.TypeText, core.FormatText},
		{"pdf 9 bytes", []byte("%PDF-1.7\n"), core.TypeDocument, core.FormatPDF},
		{"pdf 2009 bytes", append([]byte("%PDF-1.7\n"), binary...), core.TypeDocument, core.FormatPDF},
		{"binary 1 byte", binary[:1], core.TypeBinary, core.FormatBinary},
		{"binary 2000 bytes", binary, core.TypeBinary, core.FormatBinary},
		{"without data", nil, core.TypeText, core.FormatText},

		// a name with an extension: the extension decides
		{"Report.PDF", text, core.TypeDocument, core.FormatPDF},
		{"binary.txt", binary, core.TypeText, core.FormatText},
		{"without data.csv", nil, core.TypeText, core.FormatCSV},
		{"file.unknown", text, core.TypeBinary, core.FormatBinary},
	}

	for _, test := range tests {
		path := filepath.Join(folder, test.name)
		if err := os.WriteFile(path, test.data, 0666); err != nil {
			t.Fatal(err)
		}

		fileType, fileFormat, err := FileDetectType(path)
		if err != nil || fileType != test.fileType || fileFormat != test.fileFormat {
			t.Errorf("file %q: File Type %d, File Format %d, %v; expected %d and %d", test.name, fileType, fileFormat, err, test.fileType, test.fileFormat)
		}

		if err = os.Remove(path); err != nil {
			t.Errorf("file %q after the detection: %v", test.name, err)
		}
	}
}

// TestFileDetectTypeError tests the detection for a path whose data is not read: the error is returned with the File Type and File Format binary, and the path is closed.
func TestFileDetectTypeError(t *testing.T) {
	folder := t.TempDir()

	// a path without a file, and a folder: its data is not read
	missing := filepath.Join(folder, "missing")
	directory := filepath.Join(folder, "directory")
	if err := os.Mkdir(directory, 0777); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{missing, directory} {
		fileType, fileFormat, err := FileDetectType(path)
		if err == nil || fileType != core.TypeBinary || fileFormat != core.FormatBinary {
			t.Errorf("path %q: File Type %d, File Format %d, %v; expected an error and binary", filepath.Base(path), fileType, fileFormat, err)
		}
	}

	if err := os.Remove(directory); err != nil {
		t.Errorf("folder after the detection: %v", err)
	}
}
