// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract DCASRegistry {
    struct FileRecord {
        bool exists;
        bytes32 contentHash;
        bytes32 merkleRoot;
        address owner;
        uint256 registeredAt;
        string metadataCid;
    }

    address public immutable registrar;
    mapping(bytes32 => FileRecord) private fileRecords;
    mapping(bytes32 => address) public owners;

    event FileRegistered(
        bytes32 indexed fileId,
        bytes32 contentHash,
        bytes32 recordedMerkleRoot,
        address indexed registeredBy,
        uint256 registeredAt,
        string metadataCid
    );

    constructor() {
        registrar = msg.sender;
    }

    function registerFile(
        bytes32 fileId,
        bytes32 contentHash,
        bytes32 merkleRoot,
        string calldata metadataCid
    ) external {
        require(fileId != bytes32(0), "empty file id");
        FileRecord storage record = fileRecords[fileId];
        require(!record.exists || record.owner == msg.sender, "not file owner");

        record.exists = true;
        record.contentHash = contentHash;
        record.merkleRoot = merkleRoot;
        record.owner = msg.sender;
        record.registeredAt = block.timestamp;
        record.metadataCid = metadataCid;
        owners[fileId] = msg.sender;

        emit FileRegistered(
            fileId,
            contentHash,
            merkleRoot,
            msg.sender,
            block.timestamp,
            metadataCid
        );
    }

    function getFileRecord(
        bytes32 fileId,
        bytes32 expectedMerkleRoot
    )
        external
        view
        returns (
            bool exists,
            bytes32 contentHash,
            bytes32 merkleRoot,
            address registeredBy,
            uint256 registeredAt
        )
    {
        FileRecord storage record = fileRecords[fileId];
        if (!record.exists || record.merkleRoot != expectedMerkleRoot) {
            return (false, bytes32(0), bytes32(0), address(0), 0);
        }
        return (
            true,
            record.contentHash,
            record.merkleRoot,
            record.owner,
            record.registeredAt
        );
    }

    function getFileRecordById(
        bytes32 fileId
    )
        external
        view
        returns (
            bool exists,
            bytes32 contentHash,
            bytes32 merkleRoot,
            address owner,
            uint256 registeredAt,
            string memory metadataCid
        )
    {
        FileRecord storage record = fileRecords[fileId];
        return (
            record.exists,
            record.contentHash,
            record.merkleRoot,
            record.owner,
            record.registeredAt,
            record.metadataCid
        );
    }
}
