// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Erc4337Test, PackedUserOperation} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: Execute a user operation from a leanSPHINCS signer.
 * 1. The user has a Safe owned by the signer of a leanSPHINCS key.
 * 2. The user signs a user operation with the key.
 * 3. A bundler submits it to the EntryPoint, and the Safe pays for it.
 */
contract ExecuteUserOpFromLeanSphincsSignerTest is Erc4337Test {
    function test_ExecutesUserOpWithLeanSphincsSignerAsOwner() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0.5 ether, "");
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));

        assertEq(RECIPIENT.balance, 0.5 ether);
        // the Safe paid the bundler for the gas
        assertGt(BUNDLER.balance, 0);
        assertEq(address(safe).balance + entryPoint.balanceOf(address(safe)), 0.5 ether - BUNDLER.balance);
    }

    /// Several calls in one user operation, signed once.
    function test_ExecutesBatchOfCallsInOneUserOp() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);
        address other = makeAddr("another recipient");

        bytes memory transactions = bytes.concat(
            abi.encodePacked(uint8(0), RECIPIENT, uint256(0.1 ether), uint256(0)),
            abi.encodePacked(uint8(0), other, uint256(0.2 ether), uint256(0))
        );
        PackedUserOperation memory userOp = _batchUserOp(address(safe), "", transactions);
        _signUserOp(userOp, key, signer);
        assertTrue(_handleOp(userOp));

        assertEq(RECIPIENT.balance, 0.1 ether);
        assertEq(other.balance, 0.2 ether);
    }
}
