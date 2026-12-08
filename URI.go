/*
File Name:  URI.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

The peer:// URI (whitepaper § File Discovery, URI). It names the publisher by Peer ID, followed by a format indicator that defines the structure of the remainder:

	peer://[PEER ID]
	peer://[PEER ID]/0/[FILE ID]
	peer://[PEER ID]/1/folder/filename
*/

package core

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"uuid"
)

// uriScheme is the scheme of the URI with the separator that follows it.
const uriScheme = "peer://"

// uriFileIDSize is the size of a File ID in the UUID text form.
const uriFileIDSize = 36

// What a URI names.
const (
	URIPeer   = iota // The peer itself, that is its blockchain: the Peer ID alone.
	URIFileID        // Format 0: a file record by its File ID.
	URIPath          // Format 1: a file record by its folder and file name, or a folder.
)

// URI is a peer:// URI.
type URI struct {
	PeerID ed25519.PublicKey // Peer ID of the publisher
	Type   int               // What the URI names, see URIX.
	FileID uuid.UUID         // URIFileID: the File ID of the file record.
	Path   string            // URIPath: the folder and the file name as the tags of the file record hold them, separated by "/". A path that ends in "/" names a folder.
}

// Errors of ParseURI.
var (
	ErrURIPeerID = errors.New("URI: invalid Peer ID")
	ErrURIFormat = errors.New("URI: unknown format indicator")
	ErrURIFileID = errors.New("URI: invalid File ID")
	ErrURIPath   = errors.New("URI: invalid folder and file name")
)

// ParseURI parses a peer:// URI. The scheme, the Peer ID and the File ID are read in upper or lower case. Folder and file name are percent-decoded.
// A Peer ID alone, without the scheme, is read as the URI of the peer. A format indicator other than 0 and 1 returns ErrURIFormat.
func ParseURI(text string) (uri *URI, err error) {
	if len(text) < len(uriScheme) || !strings.EqualFold(text[:len(uriScheme)], uriScheme) {
		publicKey, err := PublicKeyFromPeerID(text)
		if err != nil {
			return nil, ErrURIPeerID
		}

		return &URI{PeerID: publicKey, Type: URIPeer}, nil
	}

	peerID, remainder, _ := strings.Cut(text[len(uriScheme):], "/")

	publicKey, err := PublicKeyFromPeerID(peerID)
	if err != nil {
		return nil, ErrURIPeerID
	} else if remainder == "" {
		return &URI{PeerID: publicKey, Type: URIPeer}, nil
	}

	switch format, remainder, _ := strings.Cut(remainder, "/"); format {
	case "0":
		if len(remainder) != uriFileIDSize {
			return nil, ErrURIFileID
		}

		fileID, err := uuid.Parse(remainder)
		if err != nil {
			return nil, ErrURIFileID
		}

		return &URI{PeerID: publicKey, Type: URIFileID, FileID: fileID}, nil

	case "1":
		path, err := url.PathUnescape(remainder)
		if err != nil || path == "" {
			return nil, ErrURIPath
		}

		return &URI{PeerID: publicKey, Type: URIPath, Path: path}, nil

	default:
		return nil, ErrURIFormat
	}
}

// String returns the URI as text. The Peer ID and the File ID are written in lower case. Each folder and the file name are percent-encoded.
func (uri *URI) String() string {
	text := uriScheme + hex.EncodeToString(uri.PeerID)

	switch uri.Type {
	case URIFileID:
		return text + "/0/" + uri.FileID.String()

	case URIPath:
		names := strings.Split(uri.Path, "/")
		for n := range names {
			names[n] = url.PathEscape(names[n])
		}

		return text + "/1/" + strings.Join(names, "/")

	default:
		return text
	}
}
