// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {ERC1271} from "../../contracts/libraries/ERC1271.sol";
import {Erc4337Test} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: Creation of a leanSPHINCS key for the ownership of a Safe.
 * 1. The user makes a leanSPHINCS key: a secret seed of 32 bytes, from which the public key (36 bytes: the public
 *    seed and the root) is computed. Nothing is registered anywhere: the public key is all that the chain needs.
 * 2. The signer of the public key is created, and a Safe that it owns.
 * 3. The user signs a transaction of the Safe with the key.
 */
contract LeanSphincsKeyCreationTest is Erc4337Test {
    function test_ExecutesTransactionSignedByANewKey() public {
        // the key: its secret seed stays with the user
        Key memory key = _key("a new key");
        assertNotEq(key.publicSeed, bytes18(0));
        assertNotEq(key.root, bytes18(0));

        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        bytes32 hash = _transactionHash(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call);
        assertTrue(_execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, _sign(key, signer, hash)));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }

    /// The same seed gives the same key, and so the same signer: a key is restored from its seed alone.
    function test_KeyIsRestoredFromItsSeed() public {
        Key memory key = _key("a new key");
        address signer = _createSigner(key);

        Key memory restored = _key("a new key");
        assertEq(restored.publicSeed, key.publicSeed);
        assertEq(restored.root, key.root);
        assertEq(_signerOf(restored), signer);
        assertNotEq(_signerOf(_key("another key")), signer);
    }

    /// A key made by the reference signer (`script/sign.py`, with the standard profile, as a wallet would) owns a Safe
    /// in the same way: the Safe accepts a message that the reference signer signed.
    function test_KeyOfTheReferenceSignerOwnsASafe() public {
        Fixture memory f = _fixture("message");
        address signer = signerFactory.createSigner(f.publicSeed, f.root, _verifiers());
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        assertEq(safe.getOwners(), _owners(signer));

        (bool success, bytes memory result) =
            signer.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", f.message, f.signature));
        assertTrue(success);
        assertEq(abi.decode(result, (bytes4)), ERC1271.MAGIC_VALUE);
    }
}
