// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";

import {ISafeSignerFactory} from "../contracts/interfaces/ISafeSignerFactory.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {LeanSphincsLib} from "../contracts/libraries/LeanSphincsLib.sol";
import {SafeLeanSphincsSignerFactory} from "../contracts/SafeLeanSphincsSignerFactory.sol";
import {SafeLeanSphincsSignerSingleton} from "../contracts/SafeLeanSphincsSignerSingleton.sol";
import {LeanSphincs} from "../contracts/verifiers/LeanSphincs.sol";
import {ISafe} from "./utils/ISafe.sol";

interface ISigner {
    function isValidSignature(bytes32 message, bytes calldata signature) external view returns (bytes4 magicValue);

    function isValidSignature(bytes memory data, bytes calldata signature) external view returns (bytes4 magicValue);

    function getConfiguration() external view returns (bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers);
}

contract RevertingVerifier {
    fallback() external {
        revert("nope");
    }
}

/// Accepts everything, but with a return value that is not a 32-byte `true`.
contract MalformedVerifier {
    uint256 internal immutable _SIZE;
    uint256 internal immutable _VALUE;

    constructor(uint256 size, uint256 value) {
        _SIZE = size;
        _VALUE = value;
    }

    fallback() external {
        uint256 size = _SIZE;
        uint256 value = _VALUE;
        assembly {
            mstore(0, value)
            mstore(32, value)
            return(0, size)
        }
    }
}

/// A stand-in for the presumed leanSPHINCS precompile (see LeanSphincsLib.precompileInput): the input is
/// `publicSeed || root || message || signature`, 18 + 18 + 36 + 5646 bytes without a selector, and the output the
/// word 1 for a valid signature and nothing otherwise.
contract MockLeanSphincsPrecompile {
    LeanSphincs internal immutable _VERIFIER;

    constructor(LeanSphincs verifier) {
        _VERIFIER = verifier;
    }

    fallback(bytes calldata input) external returns (bytes memory output) {
        if (input.length != 5718) {
            return "";
        }
        bool valid = _VERIFIER.verify(
            bytes32(bytes18(input[0:18])), bytes32(bytes18(input[18:36])), bytes32(input[36:68]), bytes32(bytes4(input[68:72])), input[72:]
        );
        if (valid) {
            output = abi.encode(uint256(1));
        }
    }
}

contract SafeLeanSphincsSignerTest is Test {
    /// Where the tests put the presumed precompile: no address is assigned to one yet.
    address internal constant PRECOMPILE = address(0x0b0b);

    /// The keys and signatures are made by `script/sign.py` with the seed 0x5a5a...5a (32 bytes).
    struct Fixture {
        bytes32 message;
        bytes18 publicSeed;
        bytes18 root;
        bytes signature;
    }

    /// The preimage of the message of `test/fixtures/message.json`.
    bytes internal constant MESSAGE_DATA = "Safe leanSPHINCS signer test message";

    LeanSphincs internal verifier;
    SafeLeanSphincsSignerFactory internal factory;
    Fixture internal fixture;
    ISigner internal signer;

    function setUp() public {
        verifier = new LeanSphincs();
        factory = new SafeLeanSphincsSignerFactory();
        fixture = _fixture("message");
        signer = ISigner(factory.createSigner(fixture.publicSeed, fixture.root, _fallbackOnly()));
    }

    function _fixture(string memory name) internal view returns (Fixture memory f) {
        string memory json = vm.readFile(string.concat("test/fixtures/", name, ".json"));
        f.message = vm.parseJsonBytes32(json, ".message");
        f.publicSeed = bytes18(vm.parseJsonBytes(json, ".publicSeed"));
        f.root = bytes18(vm.parseJsonBytes(json, ".root"));
        f.signature = vm.parseJsonBytes(json, ".signature");
    }

    /// The creation code of a contract of the official Safe 1.5.0 build (the npm package safe-global/safe-smart-account 1.5.0).
    function _safeCode(string memory name) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/fixtures/safe-1.5.0.json"), string.concat(".", name));
    }

    function _create(bytes memory code, bytes memory arguments) internal returns (address created) {
        code = bytes.concat(code, arguments);
        assembly ("memory-safe") {
            created := create(0, add(code, 0x20), mload(code))
        }
        require(created != address(0), "the creation failed");
    }

    function _verifiers(address precompile, address fallbackVerifier) internal pure returns (LeanSphincsLib.Verifiers) {
        require(uint160(precompile) <= type(uint16).max, "not a precompile address");
        return LeanSphincsLib.Verifiers.wrap((uint176(uint160(precompile)) << 160) | uint160(fallbackVerifier));
    }

    /// The reference verifier contract, and no precompile.
    function _fallbackOnly() internal view returns (LeanSphincsLib.Verifiers) {
        return _verifiers(address(0), address(verifier));
    }

    // ---------------------------------------------------------------- factory

    function test_Factory_DeploysSingleton() public view {
        assertGt(address(factory.SINGLETON()).code.length, 0);
    }

    function test_Factory_CreatesSignerAtPredictedAddress() public {
        bytes18 publicSeed = bytes18(keccak256("seed"));
        bytes18 root = bytes18(keccak256("root"));
        address predicted = factory.getSigner(publicSeed, root, _fallbackOnly());
        assertEq(predicted.code.length, 0);

        vm.expectEmit(address(factory));
        emit ISafeSignerFactory.Created(predicted, publicSeed, root, _fallbackOnly());
        address created = factory.createSigner(publicSeed, root, _fallbackOnly());

        assertEq(created, predicted);
        assertGt(created.code.length, 0);
    }

    function test_Factory_CreateSignerIsIdempotent() public {
        vm.recordLogs();
        address again = factory.createSigner(fixture.publicSeed, fixture.root, _fallbackOnly());
        assertEq(again, address(signer));
        assertEq(vm.getRecordedLogs().length, 0, "an existing signer is created again");
    }

    function test_Factory_SignerAddressDependsOnEveryField() public view {
        address a = factory.getSigner(fixture.publicSeed, fixture.root, _fallbackOnly());
        assertEq(a, address(signer));
        assertNotEq(a, factory.getSigner(fixture.root, fixture.root, _fallbackOnly()));
        assertNotEq(a, factory.getSigner(fixture.publicSeed, fixture.publicSeed, _fallbackOnly()));
        assertNotEq(a, factory.getSigner(fixture.publicSeed, fixture.root, _verifiers(address(0), address(1))));
        // the two halves of the key are not interchangeable
        assertNotEq(a, factory.getSigner(fixture.root, fixture.publicSeed, _fallbackOnly()));
    }

    function testFuzz_Factory_GetSignerMatchesCreateSigner(bytes18 publicSeed, bytes18 root, uint176 anyVerifiers) public {
        LeanSphincsLib.Verifiers verifiers = LeanSphincsLib.Verifiers.wrap(anyVerifiers);
        address predicted = factory.getSigner(publicSeed, root, verifiers);
        assertEq(factory.createSigner(publicSeed, root, verifiers), predicted);
    }

    function test_Factory_VerifiesWithoutDeployingSigner() public {
        SafeLeanSphincsSignerFactory other = new SafeLeanSphincsSignerFactory();
        assertEq(other.getSigner(fixture.publicSeed, fixture.root, _fallbackOnly()).code.length, 0);

        assertEq(
            other.isValidSignatureForSigner(fixture.message, fixture.signature, fixture.publicSeed, fixture.root, _fallbackOnly()),
            ERC1271.MAGIC_VALUE
        );
        assertEq(
            other.isValidSignatureForSigner(~fixture.message, fixture.signature, fixture.publicSeed, fixture.root, _fallbackOnly()),
            bytes4(0)
        );
        assertEq(
            other.isValidSignatureForSigner(fixture.message, fixture.signature, fixture.root, fixture.publicSeed, _fallbackOnly()),
            bytes4(0)
        );
        assertEq(
            other.isValidSignatureForSigner(
                fixture.message, fixture.signature, fixture.publicSeed, fixture.root, _verifiers(address(0), address(0xdead))
            ),
            bytes4(0)
        );
    }

    // ---------------------------------------------------------------- proxy and configuration

    function test_Proxy_ForwardsConfiguration() public view {
        (bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) = signer.getConfiguration();
        assertEq(publicSeed, fixture.publicSeed);
        assertEq(root, fixture.root);
        assertEq(LeanSphincsLib.Verifiers.unwrap(verifiers), uint176(uint160(address(verifier))));
    }

    function testFuzz_Proxy_ForwardsConfiguration(bytes18 publicSeed, bytes18 root, uint176 anyVerifiers, bytes calldata extra) public {
        address created = factory.createSigner(publicSeed, root, LeanSphincsLib.Verifiers.wrap(anyVerifiers));

        // whatever the length of the calldata the configuration is appended to
        (bool success, bytes memory result) = created.staticcall(abi.encodePacked(ISigner.getConfiguration.selector, extra));
        assertTrue(success);
        assertEq(result, abi.encode(publicSeed, root, anyVerifiers));
    }

    function test_Singleton_ReadsConfigurationFromCalldata() public view {
        uint176 verifiers = (uint176(uint160(PRECOMPILE)) << 160) | uint160(address(verifier));
        (bool success, bytes memory result) = address(factory.SINGLETON())
            .staticcall(
                abi.encodePacked(SafeLeanSphincsSignerSingleton.getConfiguration.selector, fixture.publicSeed, fixture.root, verifiers)
            );
        assertTrue(success);
        assertEq(result, abi.encode(fixture.publicSeed, fixture.root, verifiers));
    }

    function test_Proxy_BubblesReverts() public {
        (bool success,) = address(signer).call(abi.encodeWithSignature("doesNotExist()"));
        assertFalse(success);
    }

    // ---------------------------------------------------------------- ERC-1271

    function test_IsValidSignature() public view {
        assertEq(signer.isValidSignature(fixture.message, fixture.signature), ERC1271.MAGIC_VALUE);
    }

    function test_IsValidSignature_Legacy() public view {
        assertEq(keccak256(MESSAGE_DATA), fixture.message);
        assertEq(signer.isValidSignature(MESSAGE_DATA, fixture.signature), ERC1271.LEGACY_MAGIC_VALUE);
        assertEq(signer.isValidSignature(bytes.concat(MESSAGE_DATA, "!"), fixture.signature), bytes4(0));
    }

    function test_IsValidSignature_Gas() public {
        // the calldata is built first, and the accounts warmed, so that the call alone is measured
        bytes memory data = abi.encodeWithSignature("isValidSignature(bytes32,bytes)", fixture.message, fixture.signature);
        address target = address(signer);
        (bool success, bytes memory result) = target.staticcall(data);
        assertTrue(success);
        assertEq(bytes4(result), ERC1271.MAGIC_VALUE);

        uint256 used = gasleft();
        assembly ("memory-safe") {
            pop(staticcall(gas(), target, add(data, 0x20), mload(data), 0, 0))
        }
        used -= gasleft();
        emit log_named_uint("isValidSignature(bytes32,bytes) execution gas (warm)", used);
        emit log_named_uint("signature bytes", fixture.signature.length);
    }

    function testFuzz_IsValidSignature_RejectsOtherMessage(bytes32 message) public view {
        vm.assume(message != fixture.message);
        assertEq(signer.isValidSignature(message, fixture.signature), bytes4(0));
    }

    function testFuzz_IsValidSignature_RejectsTamperedSignature(uint256 position, uint8 bit) public view {
        bytes memory signature = fixture.signature;
        position = bound(position, 0, signature.length - 1);
        signature[position] ^= bytes1(uint8(1 << (bit % 8)));
        assertEq(signer.isValidSignature(fixture.message, signature), bytes4(0));
    }

    function test_IsValidSignature_RejectsOtherLengths() public view {
        bytes memory signature = fixture.signature;
        assertEq(signature.length, LeanSphincsLib.SIGNATURE_LENGTH);
        assertEq(signer.isValidSignature(fixture.message, bytes.concat(signature, hex"00")), bytes4(0));
        assertEq(signer.isValidSignature(fixture.message, ""), bytes4(0));
        assembly {
            mstore(signature, sub(mload(signature), 1))
        }
        assertEq(signer.isValidSignature(fixture.message, signature), bytes4(0));
    }

    function test_IsValidSignature_RejectsOtherKey() public {
        ISigner swapped = ISigner(factory.createSigner(fixture.root, fixture.publicSeed, _fallbackOnly()));
        assertEq(swapped.isValidSignature(fixture.message, fixture.signature), bytes4(0));

        ISigner other = ISigner(factory.createSigner(fixture.publicSeed, ~fixture.root, _fallbackOnly()));
        assertEq(other.isValidSignature(fixture.message, fixture.signature), bytes4(0));
    }

    /// The signer signs `message || MESSAGE_DOMAIN`: the signature is one of the reference verifier for that 36-byte
    /// message, and for no other tail.
    function test_SignedMessageIsDomainTagged() public view {
        bytes32 domain = bytes32(LeanSphincsLib.MESSAGE_DOMAIN);
        assertEq(LeanSphincsLib.MESSAGE_DOMAIN, bytes4(keccak256("SafeLeanSphincsSigner")));
        assertTrue(verifier.verify(fixture.publicSeed, fixture.root, fixture.message, domain, fixture.signature));
        assertFalse(verifier.verify(fixture.publicSeed, fixture.root, fixture.message, bytes32(0), fixture.signature));
    }

    // ---------------------------------------------------------------- misbehaving verifiers

    function _withVerifier(address anyVerifier) internal returns (bytes4) {
        ISigner other = ISigner(factory.createSigner(fixture.publicSeed, fixture.root, _verifiers(address(0), anyVerifier)));
        return other.isValidSignature(fixture.message, fixture.signature);
    }

    function test_Verifier_WithoutCodeIsRejected() public {
        assertEq(_withVerifier(address(0)), bytes4(0));
        assertEq(_withVerifier(makeAddr("an account without code")), bytes4(0));
        // a precompile that returns its input, which starts with a non-zero word
        assertEq(_withVerifier(address(4)), bytes4(0));
    }

    function test_Verifier_RevertingIsRejected() public {
        assertEq(_withVerifier(address(new RevertingVerifier())), bytes4(0));
    }

    function test_Verifier_MalformedResultIsRejected() public {
        assertEq(_withVerifier(address(new MalformedVerifier(32, 1))), ERC1271.MAGIC_VALUE, "the control verifier is rejected");
        assertEq(_withVerifier(address(new MalformedVerifier(32, 0))), bytes4(0));
        assertEq(_withVerifier(address(new MalformedVerifier(32, 2))), bytes4(0));
        assertEq(_withVerifier(address(new MalformedVerifier(32, type(uint256).max))), bytes4(0));
        assertEq(_withVerifier(address(new MalformedVerifier(31, 1))), bytes4(0));
        assertEq(_withVerifier(address(new MalformedVerifier(64, 1))), bytes4(0));
        assertEq(_withVerifier(address(new MalformedVerifier(0, 1))), bytes4(0));
    }

    // ---------------------------------------------------------------- precompile

    /// The stand-in verifies with a verifier of its own, so that a call to `verifier` is a use of the fallback.
    function _enablePrecompile() internal {
        vm.etch(PRECOMPILE, address(new MockLeanSphincsPrecompile(new LeanSphincs())).code);
    }

    function _isValid(LeanSphincsLib.Verifiers verifiers, bytes32 message) internal returns (bytes4) {
        return ISigner(factory.createSigner(fixture.publicSeed, fixture.root, verifiers)).isValidSignature(message, fixture.signature);
    }

    function _precompileInput() internal view returns (bytes memory) {
        return abi.encodePacked(fixture.publicSeed, fixture.root, fixture.message, LeanSphincsLib.MESSAGE_DOMAIN, fixture.signature);
    }

    // Note that `vm.expectCall` with a count counts the calls of the whole test.

    function test_Precompile_AloneVerifies() public {
        _enablePrecompile();
        assertEq(_precompileInput().length, 5718);

        vm.expectCall(PRECOMPILE, _precompileInput(), 1);
        assertEq(_isValid(_verifiers(PRECOMPILE, address(0)), fixture.message), ERC1271.MAGIC_VALUE);
    }

    function test_Precompile_AloneRejectsInvalidSignature() public {
        _enablePrecompile();
        assertEq(_isValid(_verifiers(PRECOMPILE, address(0)), ~fixture.message), bytes4(0));
    }

    function test_Precompile_FallbackIsNotCalledWhenPrecompileAccepts() public {
        _enablePrecompile();

        vm.expectCall(PRECOMPILE, _precompileInput(), 1);
        vm.expectCall(address(verifier), "", 0);
        assertEq(_isValid(_verifiers(PRECOMPILE, address(verifier)), fixture.message), ERC1271.MAGIC_VALUE);
    }

    function test_Precompile_FallsBackWhenUnavailable() public {
        assertEq(PRECOMPILE.code.length, 0);

        vm.expectCall(PRECOMPILE, _precompileInput(), 1);
        vm.expectCall(address(verifier), "", 1);
        assertEq(_isValid(_verifiers(PRECOMPILE, address(verifier)), fixture.message), ERC1271.MAGIC_VALUE);
    }

    function test_Precompile_UnavailableWithoutFallbackIsRejected() public {
        assertEq(PRECOMPILE.code.length, 0);
        assertEq(_isValid(_verifiers(PRECOMPILE, address(0)), fixture.message), bytes4(0));
    }

    /// A signer created before the precompile exists starts to use it when it does, at the same address.
    function test_Precompile_IsPickedUpByExistingSigner() public {
        ISigner created = ISigner(factory.createSigner(fixture.publicSeed, fixture.root, _verifiers(PRECOMPILE, address(verifier))));
        vm.expectCall(address(verifier), "", 1); // the first of the two verifications only
        assertEq(created.isValidSignature(fixture.message, fixture.signature), ERC1271.MAGIC_VALUE);

        _enablePrecompile();
        assertEq(created.isValidSignature(fixture.message, fixture.signature), ERC1271.MAGIC_VALUE);
    }

    /// An invalid signature is checked twice: an unavailable precompile and one that rejects look the same.
    function test_Precompile_InvalidSignatureIsRejectedByBoth() public {
        _enablePrecompile();
        vm.expectCall(PRECOMPILE, "", 1);
        vm.expectCall(address(verifier), "", 1);
        assertEq(_isValid(_verifiers(PRECOMPILE, address(verifier)), ~fixture.message), bytes4(0));
    }

    /// Something else at the precompile's address (here the identity precompile, which returns its input) does not
    /// accept, and the fallback verifier decides.
    function test_Precompile_OtherPrecompileIsNotTrusted() public {
        assertEq(_isValid(_verifiers(address(4), address(0)), fixture.message), bytes4(0));
        assertEq(_isValid(_verifiers(address(4), address(verifier)), fixture.message), ERC1271.MAGIC_VALUE);
        assertEq(_isValid(_verifiers(address(4), address(verifier)), ~fixture.message), bytes4(0));
    }

    function test_Precompile_VerifiesWithoutDeployingSigner() public {
        _enablePrecompile();
        LeanSphincsLib.Verifiers verifiers = _verifiers(PRECOMPILE, address(0));
        assertEq(factory.getSigner(fixture.publicSeed, fixture.root, verifiers).code.length, 0);
        assertEq(
            factory.isValidSignatureForSigner(fixture.message, fixture.signature, fixture.publicSeed, fixture.root, verifiers),
            ERC1271.MAGIC_VALUE
        );
    }

    // ---------------------------------------------------------------- Safe

    /// A Safe 1.5.0 owned by the leanSPHINCS signer alone executes a transaction signed with the key.
    function test_Safe_ExecutesTransactionSignedWithLeanSphincs() public {
        Fixture memory f = _fixture("safeTransaction");
        assertEq(f.publicSeed, fixture.publicSeed);
        assertEq(f.root, fixture.root);

        ISafe safe = ISafe(_create(_safeCode("SafeProxy"), abi.encode(_create(_safeCode("Safe"), ""))));
        address[] memory owners = new address[](1);
        owners[0] = address(signer);
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, payable(address(0)));
        vm.deal(address(safe), 1 ether);

        address recipient = address(0xbeef);
        bytes32 safeTxHash =
            safe.getTransactionHash(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce());
        if (safeTxHash != f.message) {
            emit log_named_bytes32("the Safe transaction hash to sign (script/sign.py)", safeTxHash);
            fail("test/fixtures/safeTransaction.json is stale: sign the hash above and write it there");
        }

        // A contract signature: the owner, the offset of the signature bytes, the type 0; then the bytes.
        bytes memory signatures =
            abi.encodePacked(uint256(uint160(address(signer))), uint256(65), uint8(0), f.signature.length, f.signature);

        // the wrong signature is refused by the Safe
        bytes memory wrong =
            abi.encodePacked(uint256(uint160(address(signer))), uint256(65), uint8(0), fixture.signature.length, fixture.signature);
        vm.expectRevert("GS024");
        safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), wrong);

        uint256 gas = gasleft();
        bool success =
            safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
        emit log_named_uint("Safe.execTransaction execution gas", gas - gasleft());

        assertTrue(success);
        assertEq(recipient.balance, 0.25 ether);
        assertEq(safe.nonce(), 1);

        // and not a second time
        vm.expectRevert("GS024");
        safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
    }
}
