/*
File Name:  URI_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	mathrand "math/rand"
	"strings"
	"testing"
	"uuid"
)

// TestParseURI checks the three forms of the URI: the Peer ID alone, format 0 with the File ID, and format 1 with folder and file name.
// The scheme, the Peer ID and the File ID are read in upper or lower case, and a Peer ID alone is read without the scheme. Folder and file name are percent-decoded.
func TestParseURI(t *testing.T) {
	publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	peerID := hex.EncodeToString(publicKey)
	fileID := uuid.NewV7()

	tests := []struct {
		name     string
		text     string
		expected URI
	}{
		{"Peer ID", "peer://" + peerID, URI{Type: URIPeer}},
		{"Peer ID in upper case", "peer://" + strings.ToUpper(peerID), URI{Type: URIPeer}},
		{"Peer ID without the scheme", peerID, URI{Type: URIPeer}},
		{"Peer ID in upper case without the scheme", strings.ToUpper(peerID), URI{Type: URIPeer}},
		{"Peer ID and /", "peer://" + peerID + "/", URI{Type: URIPeer}},
		{"scheme in upper case", "PEER://" + peerID, URI{Type: URIPeer}},
		{"File ID", "peer://" + peerID + "/0/" + fileID.String(), URI{Type: URIFileID, FileID: fileID}},
		{"File ID in upper case", "Peer://" + strings.ToUpper(peerID) + "/0/" + strings.ToUpper(fileID.String()), URI{Type: URIFileID, FileID: fileID}},
		{"file name", "peer://" + peerID + "/1/test.txt", URI{Type: URIPath, Path: "test.txt"}},
		{"folder and file name", "peer://" + peerID + "/1/Folder/Sub/Test.txt", URI{Type: URIPath, Path: "Folder/Sub/Test.txt"}},
		{"folder", "peer://" + peerID + "/1/Folder/Sub/", URI{Type: URIPath, Path: "Folder/Sub/"}},
		{"percent-encoded", "peer://" + peerID + "/1/my%20folder/100%25%20stra%C3%9Fe%3F%23.txt", URI{Type: URIPath, Path: "my folder/100% straße?#.txt"}},
		{"percent-encoded in lower case", "peer://" + peerID + "/1/%f0%9f%98%82/%f0%9f%9a%80", URI{Type: URIPath, Path: "😂/🚀"}},
		{"percent-encoded separator", "peer://" + peerID + "/1/folder%2Ffile", URI{Type: URIPath, Path: "folder/file"}},
		{"not encoded", "peer://" + peerID + "/1/my folder/straße +1.txt", URI{Type: URIPath, Path: "my folder/straße +1.txt"}},
		{"path of numbers", "peer://" + peerID + "/1/0/1", URI{Type: URIPath, Path: "0/1"}},
	}

	for _, test := range tests {
		uri, err := ParseURI(test.text)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		} else if !uri.PeerID.Equal(publicKey) || uri.Type != test.expected.Type || uri.FileID != test.expected.FileID || uri.Path != test.expected.Path {
			t.Fatalf("%s: parsed as type %d, File ID %s, path %q", test.name, uri.Type, uri.FileID, uri.Path)
		}
	}

	invalid := []struct {
		name     string
		text     string
		expected error
	}{
		{"empty", "", ErrURIPeerID},
		{"scheme alone", "peer://", ErrURIPeerID},
		{"Peer ID of 63 characters", "peer://" + peerID[:63], ErrURIPeerID},
		{"Peer ID of 66 characters", "peer://" + peerID + "00", ErrURIPeerID},
		{"Peer ID that is not hex encoded", "peer://" + peerID[:63] + "g", ErrURIPeerID},
		{"Peer ID of 63 characters without the scheme", peerID[:63], ErrURIPeerID},
		{"other scheme", "http://" + peerID, ErrURIPeerID},
		{"File ID without the scheme", peerID + "/0/" + fileID.String(), ErrURIPeerID},
		{"format indicator 2", "peer://" + peerID + "/2/" + fileID.String(), ErrURIFormat},
		{"format indicator 2 alone", "peer://" + peerID + "/2", ErrURIFormat},
		{"format indicator 00", "peer://" + peerID + "/00/" + fileID.String(), ErrURIFormat},
		{"format indicator 01", "peer://" + peerID + "/01/test.txt", ErrURIFormat},
		{"format indicator that is no number", "peer://" + peerID + "/file/test.txt", ErrURIFormat},
		{"empty format indicator", "peer://" + peerID + "//test.txt", ErrURIFormat},
		{"format 0 without File ID", "peer://" + peerID + "/0", ErrURIFileID},
		{"format 0 with empty File ID", "peer://" + peerID + "/0/", ErrURIFileID},
		{"File ID of 35 characters", "peer://" + peerID + "/0/" + fileID.String()[:35], ErrURIFileID},
		{"File ID of 32 characters", "peer://" + peerID + "/0/" + strings.ReplaceAll(fileID.String(), "-", ""), ErrURIFileID},
		{"File ID in braces", "peer://" + peerID + "/0/{" + fileID.String() + "}", ErrURIFileID},
		{"File ID that is not hex encoded", "peer://" + peerID + "/0/" + fileID.String()[:35] + "g", ErrURIFileID},
		{"File ID followed by /", "peer://" + peerID + "/0/" + fileID.String() + "/", ErrURIFileID},
		{"format 1 without path", "peer://" + peerID + "/1", ErrURIPath},
		{"format 1 with empty path", "peer://" + peerID + "/1/", ErrURIPath},
		{"invalid percent-encoding", "peer://" + peerID + "/1/100%.txt", ErrURIPath},
	}

	for _, test := range invalid {
		if uri, err := ParseURI(test.text); err != test.expected {
			t.Fatalf("%s: parsed as %v with the error %v, expected the error %v", test.name, uri, err, test.expected)
		}
	}
}

// TestURIString checks the text of a URI: the Peer ID and the File ID are written in lower case, each folder and the file name are percent-encoded and separated by "/".
// A URI that is written and parsed is the same URI.
func TestURIString(t *testing.T) {
	publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
	peerID := hex.EncodeToString(publicKey)
	fileID := uuid.NewV7()

	tests := []struct {
		uri      URI
		expected string
	}{
		{URI{Type: URIPeer}, "peer://" + peerID},
		{URI{Type: URIFileID, FileID: fileID}, "peer://" + peerID + "/0/" + fileID.String()},
		{URI{Type: URIPath, Path: "test.txt"}, "peer://" + peerID + "/1/test.txt"},
		{URI{Type: URIPath, Path: "Folder/Sub/Test.txt"}, "peer://" + peerID + "/1/Folder/Sub/Test.txt"},
		{URI{Type: URIPath, Path: "Folder/Sub/"}, "peer://" + peerID + "/1/Folder/Sub/"},
		{URI{Type: URIPath, Path: "my folder/100% straße?#.txt"}, "peer://" + peerID + "/1/my%20folder/100%25%20stra%C3%9Fe%3F%23.txt"},
		{URI{Type: URIPath, Path: "😂/🚀"}, "peer://" + peerID + "/1/%F0%9F%98%82/%F0%9F%9A%80"},
		{URI{Type: URIPath, Path: "a+b/c&d=e;f,g"}, "peer://" + peerID + "/1/a+b/c&d=e%3Bf%2Cg"},
	}

	for _, test := range tests {
		test.uri.PeerID = publicKey

		text := test.uri.String()
		if text != test.expected {
			t.Fatalf("URI of type %d, File ID %s, path %q: written as %s, expected %s", test.uri.Type, test.uri.FileID, test.uri.Path, text, test.expected)
		}
		if text != strings.ToLower(text) && test.uri.Type != URIPath {
			t.Fatalf("URI %s: not in lower case", text)
		}

		parsed, err := ParseURI(text)
		if err != nil {
			t.Fatalf("URI %s: %v", text, err)
		} else if !parsed.PeerID.Equal(publicKey) || parsed.Type != test.uri.Type || parsed.FileID != test.uri.FileID || parsed.Path != test.uri.Path {
			t.Fatalf("URI %s: parsed as type %d, File ID %s, path %q", text, parsed.Type, parsed.FileID, parsed.Path)
		}
	}

	// Paths of random characters, among them the ones that a URI reserves.
	characters := []rune("abcXYZ019 %?#&+=;,:@[]'\"<>\\|^`{}~.-_äßЖ中😂\u00a0\t")

	for n := 0; n < 1000; n++ {
		var names []string
		for count := 1 + mathrand.Intn(4); len(names) < count; {
			name := make([]rune, 1+mathrand.Intn(12))
			for index := range name {
				name[index] = characters[mathrand.Intn(len(characters))]
			}
			names = append(names, string(name))
		}

		uri := &URI{PeerID: publicKey, Type: URIPath, Path: strings.Join(names, "/")}
		if mathrand.Intn(4) == 0 {
			uri.Path += "/"
		}

		text := uri.String()
		parsed, err := ParseURI(text)
		if err != nil {
			t.Fatalf("path %q written as %s: %v", uri.Path, text, err)
		} else if parsed.Type != URIPath || parsed.Path != uri.Path {
			t.Fatalf("path %q written as %s: parsed as type %d, path %q", uri.Path, text, parsed.Type, parsed.Path)
		}

		// The text holds the unreserved characters, the separator, and the characters that a path may hold without encoding.
		if index := strings.IndexFunc(text[len("peer://"):], func(character rune) bool {
			return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/%$&+=:@", character)
		}); index >= 0 {
			t.Fatalf("path %q written as %s: character at %d is not encoded", uri.Path, text, index)
		}
	}
}
