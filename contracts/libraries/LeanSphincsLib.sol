// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {ILeanSphincsVerifier} from "../interfaces/ILeanSphincsVerifier.sol";

/**
 * @title leanSPHINCS Signature Verification Library
 * @dev Library for verifying leanSPHINCS signatures over 32-byte message hashes, with a precompile
 * and a fallback verifier contract.
 * @custom:security-contact bounty@safe.global
 */
library LeanSphincsLib {
    /**
     * @notice The length in bytes of a leanSPHINCS signature.
     */
    uint256 internal constant SIGNATURE_LENGTH = 5646;

    /**
     * @notice The domain tag that completes a 32-byte message hash to the 36-byte message that
     * leanSPHINCS signs: `signedMessage = abi.encodePacked(message, MESSAGE_DOMAIN)`.
     * @dev leanSPHINCS messages are exactly 36 bytes, 4 more than an EVM word. Those 4 bytes are
     * fixed to a tag that is specific to this signer, so that a signature made for a Safe signer
     * is never a valid signature of the same key over a 36-byte message of another protocol.
     *
     * Value is derived from `bytes4(keccak256("SafeLeanSphincsSigner"))`.
     */
    bytes4 internal constant MESSAGE_DOMAIN = 0x2ee407d5;

    /**
     * @notice leanSPHINCS precompile and fallback verifiers.
     * @dev This is the packed `uint16(precompile) | uint160(fallback)` addresses to use for the
     * verifiers. This allows both a precompile and a fallback Solidity implementation of the
     * leanSPHINCS verification to be specified. For networks where a leanSPHINCS precompile is
     * planned to be enabled but not yet available, this allows for a verifier to seamlessly start
     * using the precompile once it becomes available. Either of the two may be zero, for none.
     */
    type Verifiers is uint176;

    /**
     * @notice Verifies a leanSPHINCS signature over a 32-byte message hash.
     * @param verifiers The leanSPHINCS verifiers to use.
     * @param message The signed 32-byte message hash.
     * @param signature The leanSPHINCS signature bytes.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @return success Whether the signature is valid.
     */
    function verifySignature(Verifiers verifiers, bytes32 message, bytes calldata signature, bytes18 publicSeed, bytes18 root)
        internal
        view
        returns (bool success)
    {
        // The verifiers would reject it anyway, but there is no need to pay for copying it.
        if (signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        // casting to 'uint160' is safe because the verifiers are 176 bits: 16 are left after the shift.
        // forge-lint: disable-next-line(unsafe-typecast)
        address precompileVerifier = address(uint160(uint256(Verifiers.unwrap(verifiers)) >> 160));
        // casting to 'uint160' is meant to truncate: the fallback verifier is the low 160 bits of the verifiers.
        // forge-lint: disable-next-line(unsafe-typecast)
        address fallbackVerifier = address(uint160(Verifiers.unwrap(verifiers)));
        if (precompileVerifier != address(0)) {
            success = _staticcallVerifier(precompileVerifier, precompileInput(message, signature, publicSeed, root));
        }

        // If the precompile verification was not successful, fallback to a configured Solidity
        // {ILeanSphincsVerifier} implementation. Note that this means that invalid signatures are potentially
        // checked twice, once with the precompile and once with the fallback verifier. This is intentional as there
        // is no reliable way to distinguish between the precompile being unavailable and the signature being
        // invalid, as in both cases the `STATICCALL` to the precompile contract will return empty bytes.
        if (!success && fallbackVerifier != address(0)) {
            success = _staticcallVerifier(
                fallbackVerifier,
                abi.encodeCall(
                    ILeanSphincsVerifier.verify, (bytes32(publicSeed), bytes32(root), message, bytes32(MESSAGE_DOMAIN), signature)
                )
            );
        }
    }

    /**
     * @notice The input of the leanSPHINCS precompile for a signature over a 32-byte message hash.
     * @dev NO leanSPHINCS PRECOMPILE IS SPECIFIED YET: THIS INTERFACE IS A PRESUMPTION, and the one
     * place that encodes it. It is the input of the `LEANSPHINCS_VERIFIER` of EIP-8141 (frame
     * transactions), `key || msg || signature`, presuming that the EIP is changed to the
     * parameters of the leanSPHINCS reference (ethereum/lean-sphincs), a 36-byte key, a 36-byte
     * message and a 5646-byte signature, in place of its draft's 32, 32 and 7740:
     *
     *     publicSeed (18 bytes) || root (18 bytes) || message (36 bytes) || signature (5646 bytes)
     *
     * 5718 bytes in all, without a function selector, where the 36-byte message is
     * `abi.encodePacked(message, MESSAGE_DOMAIN)`. Two more things are presumed, that the draft of
     * the EIP does not provide: that contracts can call the verifier (it is "claim-only" in the
     * draft, where a `STATICCALL` to it fails), and that it then returns the 32-byte word `1` for
     * a valid signature, and no data (or anything else) otherwise, which is also what a call to an
     * address without the precompile returns. If what is published differs, signers that name the
     * precompile keep working through their fallback verifier, but never use the precompile.
     * @param message The signed 32-byte message hash.
     * @param signature The leanSPHINCS signature bytes.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @return input The precompile input.
     */
    function precompileInput(bytes32 message, bytes calldata signature, bytes18 publicSeed, bytes18 root)
        internal
        pure
        returns (bytes memory input)
    {
        input = abi.encodePacked(publicSeed, root, message, MESSAGE_DOMAIN, signature);
    }

    /**
     * @dev Calls a verifier, and returns whether it accepts. This never reverts for a misbehaving
     * verifier: a verifier that reverts, has no code, or returns anything but the 32-byte word `1`
     * (an ABI-encoded `true`) does not accept.
     * @param verifier The precompile or the verifier contract.
     * @param input The calldata of the call.
     * @return success Whether the verifier accepts.
     */
    function _staticcallVerifier(address verifier, bytes memory input) private view returns (bool success) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // staticcall to the verifier with the return size given as 32 bytes. Note that an
            // account without code returns no data, so the return data size must be checked: the
            // scratch space is otherwise left as it was. Yul evaluates the arguments of a call
            // right to left, hence the separate statements.
            if staticcall(gas(), verifier, add(input, 0x20), mload(input), 0, 32) {
                success := and(eq(returndatasize(), 32), eq(mload(0), 1))
            }
        }
    }
}
