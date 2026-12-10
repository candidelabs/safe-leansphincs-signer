// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Erc4337Test, PackedUserOperation} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: Create a Safe with a leanSPHINCS signer as owner.
 * 1. The user makes a leanSPHINCS key, and its signer is created (by anyone: it is permissionless).
 * 2. The user's first user operation creates the Safe, owned by the signer, and executes a transfer.
 */
contract CreateSafeWithLeanSphincsSignerAsOwnerTest is Erc4337Test {
    function test_ExecutesUserOpWithLeanSphincsSignerAsOwner() public {
        Key memory key = _key("user");

        // anyone creates the signer of the key
        vm.prank(makeAddr("anyone"));
        address signer = signerFactory.createSigner(key.publicSeed, key.root, _verifiers());
        assertEq(signer, _signerOf(key));

        // the Safe does not exist yet: its address is known, and funded
        bytes memory setupData = _setupData(_owners(signer), 1);
        address safe = _safeAddress(setupData, 0);
        vm.deal(safe, 1 ether);
        assertEq(safe.code.length, 0);

        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.5 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));

        assertGt(safe.code.length, 0);
        assertEq(RECIPIENT.balance, 0.5 ether);
        assertEq(ISafe(safe).getOwners(), _owners(signer));
        assertEq(ISafe(safe).getThreshold(), 1);
    }
}
