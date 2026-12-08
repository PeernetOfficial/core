# Blockchain File

A blockchain file stores one blockchain in one file: blocks of one blockchain version, and headers that list them. A block is stored as it is transferred; its encoding is defined in the Peernet Whitepaper published at [peernet.org](https://peernet.org). The file is the same for the blockchain of the user and for a blockchain of another peer, and it holds public data only.

The package uses the standard library only.

## File

The name of a file is the public key of the owner of the blockchain in hex, with the extension `.blockchain`.

```
[header 1 KB][blocks][header 1 KB][blocks] ...
```

* The first header holds the public key, the blockchain version of the blocks, the flags and the local part. Its encoding is in `Header.go`.
* Each header holds up to 32 block ranges. A block range lists blocks that follow each other in number and in the file, with the file offset of the first one. A header that is full points to the next header.
* The flag Permanent marks a blockchain that is kept without a reason and without an end.
* The local part describes the copy of the peer that holds the file: the reasons for which the blockchain is kept, up to 8, and statistics of its blocks. `Export` writes a copy of the file with an empty local part.

## Blocks and headers

The blocks are the content of the file, and the headers are an index of them. Every block is signed by the owner of the blockchain and carries its number, its blockchain version and its size.

* A block is appended to the file: the block is written first, then the header that lists it, then the first header with the size of the file.
* A block that is read is checked: it is signed by the owner and states the number and the blockchain version that the file lists it with.
* When a file is opened, its headers are checked against it: each has its checksum, the first one states the size of the file, and the block ranges lie in the file and list each block once.
* A file whose headers differ from it is rebuilt: it is searched for blocks signed by the owner, and they are written to a new file. If the first header is damaged, the blockchain version is the highest one of the blocks, and the flags and the local part are empty. `OpenChecked` takes a check of the blocks found: if it refuses them, the file is left as it is.
* A file is replaced in one step: the new file is written beside it as `<name>.tmp`, flushed to disk and renamed over it. This is how a file is rebuilt and how its blocks are replaced by those of a new blockchain version.
