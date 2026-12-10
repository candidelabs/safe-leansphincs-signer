// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {LeanSphincsLib} from "../libraries/LeanSphincsLib.sol";

/**
 * @title Signer Factory for leanSPHINCS Signers
 * @dev Interface for a factory contract that can create ERC-1271 compatible signers, and verify
 * signatures for leanSPHINCS public keys.
 * @custom:security-contact bounty@safe.global
 */
interface ISafeSignerFactory {
    /**
     * @notice Emitted when a new signer is created.
     * @param signer The signer address.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param verifiers The leanSPHINCS verifiers to use.
     */
    event Created(address indexed signer, bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers);

    /**
     * @notice Gets the unique signer address for the specified data.
     * @dev The unique signer address must be unique for some given data. The signer is not
     * guaranteed to be created yet.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param verifiers The leanSPHINCS verifiers to use.
     * @return signer The signer address.
     */
    function getSigner(bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) external view returns (address signer);

    /**
     * @notice Create a new unique signer for the specified data.
     * @dev The unique signer address must be unique for some given data. This must not revert if
     * the unique owner already exists.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param verifiers The leanSPHINCS verifiers to use.
     * @return signer The signer address.
     */
    function createSigner(bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) external returns (address signer);

    /**
     * @notice Verifies a signature for the specified address without deploying it.
     * @dev This must be equivalent to first deploying the signer with the factory, and then
     * verifying the signature with it directly:
     * `factory.createSigner(signerData).isValidSignature(message, signature)`
     * @param message The signed message.
     * @param signature The signature bytes.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param verifiers The leanSPHINCS verifiers to use.
     * @return magicValue Returns the ERC-1271 magic value when the signature is valid. Reverting or
     * returning any other value implies an invalid signature.
     */
    function isValidSignatureForSigner(
        bytes32 message,
        bytes calldata signature,
        bytes18 publicSeed,
        bytes18 root,
        LeanSphincsLib.Verifiers verifiers
    ) external view returns (bytes4 magicValue);
}
