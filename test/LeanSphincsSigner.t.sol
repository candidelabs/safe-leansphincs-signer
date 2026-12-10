// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";

import {LeanSphincsLib} from "../contracts/libraries/LeanSphincsLib.sol";
import {LeanSphincs} from "../contracts/verifiers/LeanSphincs.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

/// The test signer makes signatures that the reference verifier accepts.
contract LeanSphincsSignerTest is Test {
    LeanSphincs internal verifier = new LeanSphincs();

    function _check(bytes32 seed, bytes32 hash) internal {
        (bytes18 publicSeed, bytes18 root) = LeanSphincsSigner.publicKey(seed);
        uint256 gas = gasleft();
        bytes memory signature = LeanSphincsSigner.sign(seed, hash, LeanSphincsLib.MESSAGE_DOMAIN);
        emit log_named_uint("gas of a signature", gas - gasleft());
        bytes32 domain = bytes32(LeanSphincsLib.MESSAGE_DOMAIN);

        assertEq(signature.length, 5646);
        assertTrue(verifier.verify(publicSeed, root, hash, domain, signature), "the signature is rejected");
        assertFalse(verifier.verify(publicSeed, root, ~hash, domain, signature));
        assertFalse(verifier.verify(publicSeed, ~root, hash, domain, signature));
        signature[5645] ^= 0x01;
        assertFalse(verifier.verify(publicSeed, root, hash, domain, signature));
    }

    function test_SignaturesVerify() public {
        _check(keccak256("a seed"), keccak256("a message"));
        _check(keccak256("a seed"), keccak256("another message"));
        _check(keccak256("another seed"), bytes32(0));
    }

    /// forge-config: default.fuzz.runs = 16
    function testFuzz_SignaturesVerify(bytes32 seed, bytes32 hash) public {
        _check(seed, hash);
    }

    function test_KeysAndSignaturesAreDeterministic() public pure {
        (bytes18 publicSeed, bytes18 root) = LeanSphincsSigner.publicKey(keccak256("a seed"));
        (bytes18 publicSeed2, bytes18 root2) = LeanSphincsSigner.publicKey(keccak256("a seed"));
        (bytes18 otherSeed, bytes18 otherRoot) = LeanSphincsSigner.publicKey(keccak256("another seed"));
        assertEq(publicSeed, publicSeed2);
        assertEq(root, root2);
        assertNotEq(publicSeed, otherSeed);
        assertNotEq(root, otherRoot);
        assertEq(
            keccak256(LeanSphincsSigner.sign(keccak256("a seed"), keccak256("m"), 0x2ee407d5)),
            keccak256(LeanSphincsSigner.sign(keccak256("a seed"), keccak256("m"), 0x2ee407d5))
        );
    }
}
