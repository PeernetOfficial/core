# Warehouse

This package manages provides a warehouse for files that are shared by the user (i.e., published via the user's blockchain). Since the blockchain only stores the metadata, the actual file data needs to be stored in a separate local database.

Features:
* Automatic deduplication
* Addressing files based on the data hash
* Read/Write/Delete
* Provide the entire file or parts of it at anytime
* Store files as large as supported by the target disk
* Store the hash tree of each file above the size of a fragment (262,144 bytes): computed when the file is stored, or received from another peer and checked node by node
* Store fragments of a file, written in any order and each checked against the hash tree of the file. Once the fragments cover the file, the file is stored whole.
* Keep the ledger of the files that were downloaded, in the file `swarm.json` in the directory of the warehouse: the file records that each file was downloaded for

## Limitations

There is currently no hard or soft limit of used storage. If the underlying target disk does not have enough available storage, adding new files will fail.

## Implementation

This package uses blake3 for hashing.
