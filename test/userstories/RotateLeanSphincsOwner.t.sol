// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Erc4337Test, PackedUserOperation} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: Rotate the leanSPHINCS owner of a Safe.
 * A leanSPHINCS key must not sign more than its limit of signatures, and may be lost: the owner is replaced.
 * 1. The user has a Safe owned with a leanSPHINCS key, and makes a new key.
 * 2. One user operation, signed with the old key, creates the signer of the new key and makes it the owner in
 *    place of the old one (or configures the shared signer with the new key).
 * 3. From then on the new key signs for the Safe, and the old one does not.
 */
contract RotateLeanSphincsOwnerTest is Erc4337Test {
    address internal constant SENTINEL_OWNERS = address(1);

    function test_ExecutesUserOpWithReplacedLeanSphincsSignerAsSafeOwner() public {
        Key memory oldKey = _key("the old key");
        Key memory newKey = _key("the new key");
        address oldSigner = _createSigner(oldKey);
        address newSigner = _signerOf(newKey);
        ISafe safe = _deploySafe(_setupData(_owners(oldSigner), 1), 0);
        vm.deal(address(safe), 1 ether);

        bytes memory transactions = bytes.concat(
            _call(address(signerFactory), abi.encodeCall(signerFactory.createSigner, (newKey.publicSeed, newKey.root, _verifiers()))),
            _call(address(safe), abi.encodeCall(ISafe.swapOwner, (SENTINEL_OWNERS, oldSigner, newSigner)))
        );
        PackedUserOperation memory userOp = _batchUserOp(address(safe), "", transactions);
        _signUserOp(userOp, oldKey, oldSigner);
        assertTrue(_handleOp(userOp));

        assertGt(newSigner.code.length, 0);
        assertEq(safe.getOwners(), _owners(newSigner));

        // the old key does not sign for the Safe any more
        userOp = _userOp(address(safe), "", RECIPIENT, 0.5 ether, "");
        _signUserOp(userOp, oldKey, oldSigner);
        _expectRefused(userOp, "AA24 signature error");

        // and the new one does
        _signUserOp(userOp, newKey, newSigner);
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }

    /// With the shared signer, the owner of the Safe stays the same address: the Safe configures it with the new
    /// key, with a `DELEGATECALL`.
    function test_ExecutesUserOpWithReconfiguredSharedSigner() public {
        Key memory oldKey = _key("the old key");
        Key memory newKey = _key("the new key");
        ISafe safe = _deploySafe(_sharedSignerSetupData(oldKey), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(
            address(safe), "", address(sharedSigner), 0, abi.encodeCall(sharedSigner.configure, (_sharedSignerConfiguration(newKey))), 1
        );
        _signUserOp(userOp, oldKey, address(sharedSigner));
        assertTrue(_handleOp(userOp));

        assertEq(safe.getOwners(), _owners(address(sharedSigner)));
        assertEq(sharedSigner.getConfiguration(address(safe)).root, newKey.root);

        userOp = _userOp(address(safe), "", RECIPIENT, 0.5 ether, "");
        _signUserOp(userOp, oldKey, address(sharedSigner));
        _expectRefused(userOp, "AA24 signature error");

        _signUserOp(userOp, newKey, address(sharedSigner));
        assertTrue(_handleOp(userOp));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }
}
