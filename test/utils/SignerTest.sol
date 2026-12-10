// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";

import {LeanSphincsLib} from "../../contracts/libraries/LeanSphincsLib.sol";

/// What the tests of the signers share: the fixtures, the Safe's official build, the packing of the verifiers.
abstract contract SignerTest is Test {
    /// The keys and signatures are made by `script/sign.py` with the seed 0x5a5a...5a (32 bytes).
    struct Fixture {
        bytes32 message;
        bytes18 publicSeed;
        bytes18 root;
        bytes signature;
    }

    function _fixture(string memory name) internal view returns (Fixture memory f) {
        string memory json = vm.readFile(string.concat("test/fixtures/", name, ".json"));
        f.message = vm.parseJsonBytes32(json, ".message");
        f.publicSeed = bytes18(vm.parseJsonBytes(json, ".publicSeed"));
        f.root = bytes18(vm.parseJsonBytes(json, ".root"));
        f.signature = vm.parseJsonBytes(json, ".signature");
    }

    /// The creation code of a contract of the official Safe 1.5.0 build (the npm package safe-global/safe-smart-account 1.5.0).
    function _safeCode(string memory name) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/fixtures/safe-1.5.0.json"), string.concat(".", name));
    }

    function _create(bytes memory code, bytes memory arguments) internal returns (address created) {
        code = bytes.concat(code, arguments);
        assembly ("memory-safe") {
            created := create(0, add(code, 0x20), mload(code))
        }
        require(created != address(0), "the creation failed");
    }

    function _verifiers(address precompile, address fallbackVerifier) internal pure returns (LeanSphincsLib.Verifiers) {
        require(uint160(precompile) <= type(uint16).max, "not a precompile address");
        return LeanSphincsLib.Verifiers.wrap((uint176(uint160(precompile)) << 160) | uint160(fallbackVerifier));
    }
}
