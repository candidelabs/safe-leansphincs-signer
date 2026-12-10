// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Erc4337Test, IVerifyingPaymaster, PackedUserOperation} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: Execute user operations with a paymaster.
 * 1. The user has a leanSPHINCS key, and a Safe owned with it that holds no ether (or no Safe yet).
 * 2. A paymaster agrees to pay for the user operation (here the VerifyingPaymaster sample of the EntryPoint v0.7,
 *    which pays for what its signer signs).
 * 3. The user signs the user operation, the paymaster's part included, with the key, and a bundler submits it.
 */
contract ExecuteWithPaymasterTest is Erc4337Test {
    IVerifyingPaymaster internal paymaster;
    uint256 internal paymasterKey;

    function setUp() public override {
        super.setUp();
        address paymasterSigner;
        (paymasterSigner, paymasterKey) = makeAddrAndKey("the signer of the paymaster");
        paymaster = IVerifyingPaymaster(_create(_erc4337Code("VerifyingPaymaster"), abi.encode(entryPoint, paymasterSigner)));
        entryPoint.depositTo{value: 10 ether}(address(paymaster));
    }

    /// The paymaster's part of a user operation: its address, its gas limits, the time limits and its signature.
    function _sponsor(PackedUserOperation memory userOp) internal view {
        bytes memory prefix = abi.encodePacked(address(paymaster), uint128(200_000), uint128(50_000), abi.encode(uint48(0), uint48(0)));
        userOp.paymasterAndData = abi.encodePacked(prefix, new bytes(65));
        bytes32 hash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", paymaster.getHash(userOp, 0, 0)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(paymasterKey, hash);
        userOp.paymasterAndData = abi.encodePacked(prefix, r, s, v);
    }

    function test_NewSafe_ExecutesUserOpAndDeploysSafeUsingPaymaster() public {
        Key memory key = _key("user");
        bytes memory setupData = _sharedSignerSetupData(key);
        address safe = _safeAddress(setupData, 0);
        uint256 deposit = entryPoint.balanceOf(address(paymaster));
        assertEq(safe.balance, 0);

        // the user operation: the Safe calls the recipient, with no value
        PackedUserOperation memory userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0, hex"c0ffee");
        _sponsor(userOp);
        _signUserOp(userOp, key, address(sharedSigner));

        vm.expectCall(RECIPIENT, hex"c0ffee");
        assertTrue(_handleOp(userOp));

        assertGt(safe.code.length, 0);
        assertEq(safe.balance, 0);
        assertEq(entryPoint.balanceOf(safe), 0);
        assertEq(deposit - entryPoint.balanceOf(address(paymaster)), BUNDLER.balance); // the paymaster paid
        assertGt(BUNDLER.balance, 0);
    }

    function test_ExistingSafe_ExecutesUserOpUsingPaymaster() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        uint256 deposit = entryPoint.balanceOf(address(paymaster));

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0, hex"c0ffee");
        _sponsor(userOp);
        _signUserOp(userOp, key, signer);

        vm.expectCall(RECIPIENT, hex"c0ffee");
        assertTrue(_handleOp(userOp));

        assertEq(address(safe).balance, 0);
        assertEq(deposit - entryPoint.balanceOf(address(paymaster)), BUNDLER.balance);
        assertGt(BUNDLER.balance, 0);
    }

    /// The user's signature covers the paymaster's part: another paymaster's cannot be put in its place.
    function test_ExistingSafe_RefusesUserOpWhosePaymasterPartChanged() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        PackedUserOperation memory userOp = _userOp(address(safe), "", RECIPIENT, 0, hex"c0ffee");
        _signUserOp(userOp, key, signer); // signed to be paid by the Safe
        _sponsor(userOp);
        _expectRefused(userOp, "AA24 signature error");
    }
}
