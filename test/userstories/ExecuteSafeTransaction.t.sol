// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {LeanSphincsLib} from "../../contracts/libraries/LeanSphincsLib.sol";
import {Erc4337Test} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";

/**
 * User story: Execute a Safe transaction (no ERC-4337).
 * 1. The user makes a leanSPHINCS key.
 * 2. A Safe is created, owned by the signer of the key, or by the shared signer configured with the key.
 * 3. The user signs a Safe transaction with the key, and anyone executes it.
 */
contract ExecuteSafeTransactionTest is Erc4337Test {
    function test_CreatesSafeAndExecutesTransaction() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);

        bytes32 hash = _transactionHash(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call);
        bytes memory signatures = _sign(key, signer, hash);

        vm.prank(makeAddr("a relayer"));
        assertTrue(_execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.5 ether);
        assertEq(safe.nonce(), 1);

        // the signature is of that transaction, at that nonce
        vm.expectRevert("GS024");
        _execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures);
    }

    function test_CreatesSafeAndExecutesTransactionWithSharedSigner() public {
        Key memory key = _key("user");
        ISafe safe = _deploySafe(_sharedSignerSetupData(key), 0);
        vm.deal(address(safe), 1 ether);

        bytes32 hash = _transactionHash(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call);
        bytes memory signatures = _sign(key, address(sharedSigner), hash);

        vm.prank(makeAddr("a relayer"));
        assertTrue(_execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }

    /// A Safe of two owners, a leanSPHINCS key and an ECDSA key, that both have to sign.
    function test_ExecutesTransactionOfTwoOfTwoSafeWithEcdsaOwner() public {
        Key memory key = _key("user");
        address signer = _createSigner(key);
        (address eoa, uint256 eoaKey) = makeAddrAndKey("an owner with an ECDSA key");
        ISafe safe = _deploySafe(_setupData(_owners(signer, eoa), 2), 0);
        vm.deal(address(safe), 1 ether);

        bytes32 hash = _transactionHash(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(eoaKey, hash);
        bytes memory signature = LeanSphincsSigner.sign(key.seed, hash, LeanSphincsLib.MESSAGE_DOMAIN);

        // The signatures are ordered by owner. The contract signature points to its bytes, after the two static parts.
        bytes memory ecdsa = abi.encodePacked(r, s, v);
        bytes memory contractPart = abi.encodePacked(uint256(uint160(signer)), uint256(2 * 65), uint8(0));
        bytes memory signatures =
            abi.encodePacked(signer < eoa ? contractPart : ecdsa, signer < eoa ? ecdsa : contractPart, signature.length, signature);

        // one of the two is not enough
        vm.expectRevert("GS020");
        _execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, ecdsa);

        assertTrue(_execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }
}
