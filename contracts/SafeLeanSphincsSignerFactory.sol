// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {ISafeSignerFactory} from "./interfaces/ISafeSignerFactory.sol";
import {LeanSphincsLib} from "./libraries/LeanSphincsLib.sol";
import {SafeLeanSphincsSignerProxy} from "./SafeLeanSphincsSignerProxy.sol";
import {SafeLeanSphincsSignerSingleton} from "./SafeLeanSphincsSignerSingleton.sol";

/**
 * @title Safe leanSPHINCS Signer Factory
 * @dev A factory contract for creating leanSPHINCS signers. Additionally, the factory supports
 * signature verification without deploying a signer proxies.
 * @custom:security-contact bounty@safe.global
 */
contract SafeLeanSphincsSignerFactory is ISafeSignerFactory {
    /**
     * @notice The {SafeLeanSphincsSignerSingleton} implementation to that is used for signature
     * verification by this contract and any proxies it deploys.
     */
    SafeLeanSphincsSignerSingleton public immutable SINGLETON;

    /**
     * @notice Creates a new leanSPHINCS Safe signer factory contract.
     * @dev The {SafeLeanSphincsSignerSingleton} singleton implementation is created with as part of
     * this constructor. This ensures that the singleton contract is known, and lets us make certain
     * assumptions about how it works.
     */
    constructor() {
        SINGLETON = new SafeLeanSphincsSignerSingleton();
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function getSigner(bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) public view override returns (address signer) {
        // the creation code of a proxy followed by its constructor arguments, as CREATE2 hashes it
        bytes32 codeHash = keccak256(
            bytes.concat(type(SafeLeanSphincsSignerProxy).creationCode, abi.encode(address(SINGLETON), publicSeed, root, verifiers))
        );
        signer = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), bytes32(0), codeHash)))));
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function createSigner(bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) external returns (address signer) {
        signer = getSigner(publicSeed, root, verifiers);

        if (_hasNoCode(signer)) {
            // The event comes before the creation, and not after an external call: if the creation fails, the
            // transaction reverts, and the event with it.
            emit Created(signer, publicSeed, root, verifiers);
            SafeLeanSphincsSignerProxy created =
                new SafeLeanSphincsSignerProxy{salt: bytes32(0)}(address(SINGLETON), publicSeed, root, verifiers);
            assert(address(created) == signer);
        }
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function isValidSignatureForSigner(
        bytes32 message,
        bytes calldata signature,
        bytes18 publicSeed,
        bytes18 root,
        LeanSphincsLib.Verifiers verifiers
    ) external view override returns (bytes4 magicValue) {
        address singleton = address(SINGLETON);
        bytes memory data =
            abi.encodePacked(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", message, signature), publicSeed, root, verifiers);

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // staticcall to the singleton contract with return size given as 32 bytes. The
            // singleton contract is known and immutable so it is safe to specify return size.
            if staticcall(gas(), singleton, add(data, 0x20), mload(data), 0, 32) {
                magicValue := mload(0)
            }
        }
    }

    /**
     * @dev Checks if the provided account has no code.
     * @param account The address of the account to check.
     * @return result True if the account has no code, false otherwise.
     */
    function _hasNoCode(address account) internal view returns (bool result) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            result := iszero(extcodesize(account))
        }
    }
}
