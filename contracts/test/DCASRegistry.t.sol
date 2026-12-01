// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../DCASRegistry.sol";

interface Vm {
    function prank(address sender) external;
}

contract DCASRegistryTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    DCASRegistry private registry;
    bytes32 private constant FILE_ID = keccak256("dcas-file");
    bytes32 private constant CONTENT_HASH = keccak256("content");
    bytes32 private constant MERKLE_ROOT = keccak256("merkle");
    address private constant FIRST_OWNER = address(0xA11CE);
    address private constant OTHER_OWNER = address(0xB0B);

    function setUp() public {
        registry = new DCASRegistry();
    }

    function testNonDeployerCanRegister() public {
        vm.prank(FIRST_OWNER);
        registry.registerFile(FILE_ID, CONTENT_HASH, MERKLE_ROOT, "bafy-metadata");

        require(registry.owners(FILE_ID) == FIRST_OWNER, "wrong file owner");
        (
            bool exists,
            bytes32 contentHash,
            bytes32 merkleRoot,
            address owner,
            uint256 registeredAt,
            string memory metadataCid
        ) = registry.getFileRecordById(FILE_ID);
        require(exists, "record missing");
        require(contentHash == CONTENT_HASH, "wrong content hash");
        require(merkleRoot == MERKLE_ROOT, "wrong Merkle root");
        require(owner == FIRST_OWNER, "wrong owner");
        require(registeredAt != 0, "timestamp missing");
        require(
            keccak256(bytes(metadataCid)) == keccak256(bytes("bafy-metadata")),
            "wrong metadata CID"
        );
    }

    function testDifferentOwnerCannotOverwriteCid() public {
        vm.prank(FIRST_OWNER);
        registry.registerFile(FILE_ID, CONTENT_HASH, MERKLE_ROOT, "first");

        vm.prank(OTHER_OWNER);
        (bool success, ) = address(registry).call(
            abi.encodeCall(
                registry.registerFile,
                (FILE_ID, CONTENT_HASH, keccak256("replacement"), "second")
            )
        );
        require(!success, "another owner overwrote the CID");
        require(registry.owners(FILE_ID) == FIRST_OWNER, "duplicate changed owner");
    }

    function testOriginalOwnerCanUpdateMetadataCid() public {
        vm.prank(FIRST_OWNER);
        registry.registerFile(FILE_ID, CONTENT_HASH, MERKLE_ROOT, "first");

        vm.prank(FIRST_OWNER);
        registry.registerFile(FILE_ID, CONTENT_HASH, keccak256("updated"), "second");

        (
            bool exists,
            ,
            bytes32 merkleRoot,
            address owner,
            ,
            string memory metadataCid
        ) = registry.getFileRecordById(FILE_ID);
        require(exists, "record missing");
        require(merkleRoot == keccak256("updated"), "owner update failed");
        require(owner == FIRST_OWNER, "owner changed");
        require(
            keccak256(bytes(metadataCid)) == keccak256(bytes("second")),
            "metadata update failed"
        );
    }
}
