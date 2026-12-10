// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {SafeLeanSphincsSignerProxy} from "../../contracts/SafeLeanSphincsSignerProxy.sol";
import {Erc4337Test} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: The address of the signer of a leanSPHINCS key is deterministic.
 * 1. The user makes a leanSPHINCS key, and computes the address of its signer, without any transaction.
 * 2. A Safe is created with that address as an owner: the signer does not exist yet.
 * 3. The signer is created later, by anyone, at that address; from then on the key signs for the Safe.
 */
contract DeterministicLeanSphincsSignerAddressTest is Erc4337Test {
    /// The address of a signer, as a wallet computes it: the CREATE2 address of the proxy, created by the factory with
    /// a zero salt.
    function _computeSignerAddress(Key memory key) internal view returns (address) {
        bytes memory initCode = abi.encodePacked(
            type(SafeLeanSphincsSignerProxy).creationCode,
            abi.encode(signerFactory.SINGLETON(), key.publicSeed, key.root, uint256(uint160(address(verifier))))
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(signerFactory), bytes32(0), keccak256(initCode))))));
    }

    function test_SafeIsOwnedByASignerCreatedLater() public {
        Key memory key = _key("user");
        address signer = _computeSignerAddress(key);
        assertEq(signer, signerFactory.getSigner(key.publicSeed, key.root, _verifiers()));
        assertEq(signer.code.length, 0);

        ISafe safe = _deploySafe(_setupData(_owners(signer), 1), 0);
        vm.deal(address(safe), 1 ether);
        bytes32 hash = _transactionHash(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call);
        bytes memory signatures = _sign(key, signer, hash);

        // the owner has no code yet: its signature cannot be checked
        vm.expectRevert();
        _execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures);

        vm.prank(makeAddr("anyone"));
        assertEq(signerFactory.createSigner(key.publicSeed, key.root, _verifiers()), signer);

        assertTrue(_execTransaction(safe, RECIPIENT, 0.5 ether, "", ISafe.Operation.Call, signatures));
        assertEq(RECIPIENT.balance, 0.5 ether);
    }

    /// The address is of the key and of the verifiers: of nothing else, and of nobody.
    function test_SignerAddressIsOfTheKeyAndTheVerifiers() public {
        Key memory key = _key("user");
        Key memory other = _key("another user");
        address signer = _signerOf(key);

        assertNotEq(signer, _signerOf(other));
        assertNotEq(signer, signerFactory.getSigner(key.publicSeed, key.root, _verifiers(address(0x0b0b), address(verifier))));

        vm.prank(makeAddr("anyone"));
        assertEq(signerFactory.createSigner(key.publicSeed, key.root, _verifiers()), signer);
        vm.prank(makeAddr("anyone else"));
        assertEq(signerFactory.createSigner(key.publicSeed, key.root, _verifiers()), signer);
    }
}
