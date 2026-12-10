// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";

import {LeanSphincsLib} from "../../contracts/libraries/LeanSphincsLib.sol";
import {LeanSphincs} from "../../contracts/verifiers/LeanSphincs.sol";
import {MalformedVerifier, MockLeanSphincsPrecompile, RevertingVerifier} from "../SafeLeanSphincsSigner.t.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";

/// The functions of the library, as a contract.
contract TestLeanSphincsLib {
    function verifySignature(
        LeanSphincsLib.Verifiers verifiers,
        bytes32 message,
        bytes calldata signature,
        bytes18 publicSeed,
        bytes18 root
    ) external view returns (bool) {
        return LeanSphincsLib.verifySignature(verifiers, message, signature, publicSeed, root);
    }

    function precompileInput(bytes32 message, bytes calldata signature, bytes18 publicSeed, bytes18 root)
        external
        pure
        returns (bytes memory)
    {
        return LeanSphincsLib.precompileInput(message, signature, publicSeed, root);
    }
}

contract LeanSphincsLibTest is Test {
    address internal constant PRECOMPILE = address(0x0b0b);

    TestLeanSphincsLib internal lib = new TestLeanSphincsLib();
    LeanSphincs internal verifier = new LeanSphincs();

    bytes32 internal constant SEED = keccak256("a seed");
    bytes32 internal constant MESSAGE = keccak256("a message");
    bytes18 internal publicSeed;
    bytes18 internal root;
    bytes internal signature;

    function setUp() public {
        (publicSeed, root) = LeanSphincsSigner.publicKey(SEED);
        signature = LeanSphincsSigner.sign(SEED, MESSAGE, LeanSphincsLib.MESSAGE_DOMAIN);
    }

    function _verifiers(address precompile, address fallbackVerifier) internal pure returns (LeanSphincsLib.Verifiers) {
        return LeanSphincsLib.Verifiers.wrap((uint176(uint160(precompile)) << 160) | uint160(fallbackVerifier));
    }

    function _verify(address precompile, address fallbackVerifier, bytes32 message) internal view returns (bool) {
        return lib.verifySignature(_verifiers(precompile, fallbackVerifier), message, signature, publicSeed, root);
    }

    // ---------------------------------------------------------------- verifySignature

    function test_VerifySignature_ReturnsTrueOnValidSignature() public view {
        assertTrue(_verify(address(0), address(verifier), MESSAGE));
    }

    function test_VerifySignature_ReturnsFalseOnInvalidSignature() public view {
        assertFalse(_verify(address(0), address(verifier), ~MESSAGE));
        assertFalse(lib.verifySignature(_verifiers(address(0), address(verifier)), MESSAGE, signature, publicSeed, ~root));
        assertFalse(lib.verifySignature(_verifiers(address(0), address(verifier)), MESSAGE, signature, root, publicSeed));

        bytes memory tampered = signature;
        tampered[0] ^= 0x80;
        assertFalse(lib.verifySignature(_verifiers(address(0), address(verifier)), MESSAGE, tampered, publicSeed, root));
    }

    /// A signature of another length is refused before any verifier is called.
    function test_VerifySignature_DoesNotCallVerifiersForOtherLengths() public {
        vm.etch(PRECOMPILE, address(new MockLeanSphincsPrecompile(new LeanSphincs())).code);
        LeanSphincsLib.Verifiers verifiers = _verifiers(PRECOMPILE, address(verifier));

        vm.expectCall(PRECOMPILE, "", 0);
        vm.expectCall(address(verifier), "", 0);
        assertFalse(lib.verifySignature(verifiers, MESSAGE, bytes.concat(signature, hex"00"), publicSeed, root));
        assertFalse(lib.verifySignature(verifiers, MESSAGE, "", publicSeed, root));
        assertFalse(lib.verifySignature(verifiers, MESSAGE, new bytes(5645), publicSeed, root));
    }

    function test_VerifySignature_ReturnsFalseForMisbehavingVerifiers() public {
        address[6] memory misbehaving = [
            address(new RevertingVerifier()),
            address(new MalformedVerifier(32, 0)),
            address(new MalformedVerifier(32, 2)),
            address(new MalformedVerifier(31, 1)),
            address(new MalformedVerifier(64, 1)),
            makeAddr("an account without code")
        ];
        for (uint256 i = 0; i < misbehaving.length; i++) {
            assertFalse(_verify(address(0), misbehaving[i], MESSAGE));
        }
        // the control: one that answers `true` to everything is believed, the verifiers are trusted
        assertTrue(_verify(address(0), address(new MalformedVerifier(32, 1)), MESSAGE));
    }

    /// Every configuration of the verifiers: no precompile, one that does not exist yet, one that does; no fallback
    /// verifier, one that verifies, one that reverts. A valid signature is accepted if one of the two can accept it,
    /// an invalid one never is.
    function test_VerifySignature_HandlesAllVerifierConfigurations() public {
        address available = address(0x0b0c);
        vm.etch(available, address(new MockLeanSphincsPrecompile(new LeanSphincs())).code);
        address[3] memory precompiles = [address(0), PRECOMPILE, available];
        address[3] memory fallbacks = [address(0), address(verifier), address(new RevertingVerifier())];

        for (uint256 p = 0; p < precompiles.length; p++) {
            for (uint256 f = 0; f < fallbacks.length; f++) {
                bool expected = precompiles[p] == available || fallbacks[f] == address(verifier);
                assertEq(_verify(precompiles[p], fallbacks[f], MESSAGE), expected, "a valid signature");
                assertFalse(_verify(precompiles[p], fallbacks[f], ~MESSAGE), "an invalid signature");
            }
        }
    }

    function test_VerifySignature_FallsBackToVerifierWhenPrecompileFails() public {
        vm.etch(PRECOMPILE, address(new RevertingVerifier()).code);
        vm.expectCall(PRECOMPILE, "", 1);
        vm.expectCall(address(verifier), "", 1);
        assertTrue(_verify(PRECOMPILE, address(verifier), MESSAGE));
    }

    // ---------------------------------------------------------------- precompileInput

    function test_PrecompileInput_IsKeyThenMessageThenSignature() public view {
        bytes memory input = lib.precompileInput(MESSAGE, signature, publicSeed, root);
        assertEq(input.length, 18 + 18 + 36 + 5646);
        assertEq(input, abi.encodePacked(publicSeed, root, MESSAGE, bytes4(keccak256("SafeLeanSphincsSigner")), signature));
    }

    /// What the library sends to its two verifiers is the same signature of the same key and message.
    function test_PrecompileInput_IsWhatTheFallbackVerifierIsCalledWith() public {
        vm.expectCall(PRECOMPILE, lib.precompileInput(MESSAGE, signature, publicSeed, root), 1);
        vm.expectCall(
            address(verifier),
            abi.encodeCall(verifier.verify, (publicSeed, root, MESSAGE, bytes32(LeanSphincsLib.MESSAGE_DOMAIN), signature)),
            1
        );
        assertTrue(_verify(PRECOMPILE, address(verifier), MESSAGE));
    }
}
