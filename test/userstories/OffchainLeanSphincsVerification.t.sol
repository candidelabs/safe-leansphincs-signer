// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {ERC1271} from "../../contracts/libraries/ERC1271.sol";
import {LeanSphincsLib} from "../../contracts/libraries/LeanSphincsLib.sol";
import {Erc4337Test} from "../utils/Erc4337Test.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";

/**
 * User story: Verify a leanSPHINCS signature offchain, before anything is deployed.
 * 1. The user makes a leanSPHINCS key, and signs a hash (of a login challenge, of an order, ...).
 * 2. A service verifies the signature with an `eth_call` to the factory, which does not need the signer of the key
 *    to exist: it answers as the signer will.
 */
contract OffchainLeanSphincsVerificationTest is Erc4337Test {
    function test_VerifiesSignatureWithoutDeployedSigner() public view {
        Key memory key = _key("user");
        bytes32 hash = keccak256("a challenge");
        bytes memory signature = LeanSphincsSigner.sign(key.seed, hash, LeanSphincsLib.MESSAGE_DOMAIN);
        assertEq(_signerOf(key).code.length, 0);

        // an `eth_call`: a static call
        (bool success, bytes memory result) = address(signerFactory)
            .staticcall(abi.encodeCall(signerFactory.isValidSignatureForSigner, (hash, signature, key.publicSeed, key.root, _verifiers())));
        assertTrue(success);
        assertEq(abi.decode(result, (bytes4)), ERC1271.MAGIC_VALUE);
        assertEq(_signerOf(key).code.length, 0);

        // another hash, or another key
        assertEq(
            signerFactory.isValidSignatureForSigner(keccak256("another challenge"), signature, key.publicSeed, key.root, _verifiers()),
            bytes4(0)
        );
        Key memory other = _key("another user");
        assertEq(signerFactory.isValidSignatureForSigner(hash, signature, other.publicSeed, other.root, _verifiers()), bytes4(0));
    }

    /// The factory answers as the signer does once it exists.
    function test_FactoryAnswersAsTheSigner() public {
        Key memory key = _key("user");
        bytes32 hash = keccak256("a challenge");
        bytes memory signature = LeanSphincsSigner.sign(key.seed, hash, LeanSphincsLib.MESSAGE_DOMAIN);

        bytes4 before = signerFactory.isValidSignatureForSigner(hash, signature, key.publicSeed, key.root, _verifiers());
        (bool success, bytes memory result) =
            _createSigner(key).staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, signature));
        assertTrue(success);
        assertEq(abi.decode(result, (bytes4)), before);
        assertEq(before, ERC1271.MAGIC_VALUE);
    }
}
