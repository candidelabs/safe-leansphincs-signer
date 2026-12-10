// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Vm} from "forge-std/Vm.sol";

import {SafeLeanSphincsSharedSigner} from "../../contracts/4337/SafeLeanSphincsSharedSigner.sol";
import {Erc4337Test} from "../utils/Erc4337Test.sol";
import {ISafe} from "../utils/ISafe.sol";

/**
 * User story: The address of the Safe of a leanSPHINCS key.
 * 1. The user makes a leanSPHINCS key.
 * 2. The address of the Safe owned with it is computed from the public key, before any transaction, so that it can
 *    receive funds; and found again later from the public key alone.
 */
contract SafeAddressForLeanSphincsKeyTest is Erc4337Test {
    function test_ComputesSafeAddressOwnedByASignerOfTheFactory() public {
        Key memory key = _key("user");
        Key memory other = _key("another user");

        // from the public key: the address of the signer, then the one of the Safe it owns
        bytes memory setupData = _setupData(_owners(_signerOf(key)), 1);
        address safe = _safeAddress(setupData, 0);
        assertNotEq(safe, _safeAddress(_setupData(_owners(_signerOf(other)), 1), 0));
        assertNotEq(safe, _safeAddress(setupData, 1));

        _createSigner(key);
        assertEq(address(_deploySafe(setupData, 0)), safe);
        assertEq(ISafe(safe).getOwners(), _owners(_signerOf(key)));
    }

    /// The owner is the same address for every key: the key is in the `setup` of the Safe, and so in its address.
    function test_ComputesSafeAddressOwnedByTheSharedSigner() public {
        Key memory key = _key("user");
        Key memory other = _key("another user");

        bytes memory setupData = _sharedSignerSetupData(key);
        address safe = _safeAddress(setupData, 0);
        assertNotEq(safe, _safeAddress(_sharedSignerSetupData(other), 0));

        assertEq(address(_deploySafe(setupData, 0)), safe);
        assertEq(ISafe(safe).getOwners(), _owners(address(sharedSigner)));
        assertEq(sharedSigner.getConfiguration(safe).publicSeed, key.publicSeed);
    }

    /// The Safes configured with a key are those that emitted the event of the shared signer for the hash of the key:
    /// what an indexer, or `eth_getLogs` with that topic, finds.
    function test_SearchesForSafesOwnedByTheSharedSigner() public {
        Key memory key = _key("user");
        Key memory other = _key("another user");

        vm.recordLogs();
        address first = address(_deploySafe(_sharedSignerSetupData(key), 0));
        address ofOther = address(_deploySafe(_sharedSignerSetupData(other), 0));
        address second = address(_deploySafe(_sharedSignerSetupData(key), 1));
        Vm.Log[] memory logs = vm.getRecordedLogs();

        bytes32 publicKeyHash = keccak256(abi.encodePacked(key.publicSeed, key.root));
        address[] memory found = new address[](2);
        uint256 count;
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].topics[0] == SafeLeanSphincsSharedSigner.SafeLeanSphincsSharedSignerConfigured.selector
                    && logs[i].topics[1] == publicKeyHash
            ) {
                found[count++] = logs[i].emitter;
            }
        }

        assertEq(count, 2);
        assertEq(found[0], first);
        assertEq(found[1], second);
        assertNotEq(ofOther, first);
        // each one still has the shared signer as an owner, configured with the key
        for (uint256 i = 0; i < count; i++) {
            assertTrue(ISafe(found[i]).isOwner(address(sharedSigner)));
            assertEq(sharedSigner.getConfiguration(found[i]).root, key.root);
        }
    }
}
