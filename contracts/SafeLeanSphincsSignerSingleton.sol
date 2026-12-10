// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {SignatureValidator} from "./base/SignatureValidator.sol";
import {LeanSphincsLib} from "./libraries/LeanSphincsLib.sol";

/**
 * @title Safe leanSPHINCS Signer Singleton
 * @dev A singleton contract that implements leanSPHINCS (post-quantum, hash-based) signature
 * verification. This singleton contract must be used with the specialized proxy
 * {SafeLeanSphincsSignerProxy}, as it encodes the signer configuration (public key halves and
 * leanSPHINCS verifiers to use) in calldata, which is required by this implementation.
 * @custom:security-contact bounty@safe.global
 */
contract SafeLeanSphincsSignerSingleton is SignatureValidator {
    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        (bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) = getConfiguration();
        success = LeanSphincsLib.verifySignature(verifiers, message, signature, publicSeed, root);
    }

    /**
     * @notice Returns the public seed, the hypertree root, and the leanSPHINCS verifiers used for
     * signature validation. The values are expected to appended to calldata by the caller. See the
     * {SafeLeanSphincsSignerProxy} contract implementation.
     * @return publicSeed The public seed `P`, the first half of the leanSPHINCS public key.
     * @return root The hypertree root, the second half of the leanSPHINCS public key.
     * @return verifiers The leanSPHINCS verifiers.
     */
    function getConfiguration() public pure returns (bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // The configuration is `abi.encodePacked(publicSeed, root, verifiers)`: 18 + 18 + 22
            // bytes. The key halves are left-aligned, so the bytes that follow them are masked.
            let mask := not(0xffffffffffffffffffffffffffff)
            publicSeed := and(calldataload(sub(calldatasize(), 58)), mask)
            root := and(calldataload(sub(calldatasize(), 40)), mask)
            verifiers := shr(80, calldataload(sub(calldatasize(), 22)))
        }
    }
}
