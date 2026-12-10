// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {SafeLeanSphincsSharedSigner} from "../contracts/4337/SafeLeanSphincsSharedSigner.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {LeanSphincsLib} from "../contracts/libraries/LeanSphincsLib.sol";
import {LeanSphincs} from "../contracts/verifiers/LeanSphincs.sol";
import {ISafe} from "./utils/ISafe.sol";
import {SignerTest} from "./utils/SignerTest.sol";

/// An account that is not a Safe: what it answers to `getStorageAt`, or to anything else, is set by the test.
contract MockAccount {
    bytes internal _result;
    bool internal _reverts;

    function set(bytes memory result, bool reverts) external {
        _result = result;
        _reverts = reverts;
    }

    fallback() external {
        bytes memory result = _result;
        bool reverts = _reverts;
        assembly {
            if reverts { revert(add(result, 0x20), mload(result)) }
            return(add(result, 0x20), mload(result))
        }
    }
}

contract SafeLeanSphincsSharedSignerTest is SignerTest {
    /// keccak256("SafeLeanSphincsSharedSigner.signer") - 1
    uint256 internal constant SIGNER_MAPPING_SLOT = 0x405fceb0efc8d654575085cea4756678cea33f471a7f079e2ac6c87963c1a56b;

    LeanSphincs internal verifier;
    address internal safeSingleton;
    Fixture internal fixture;

    function setUp() public {
        // The order of the creations is the one of SafeLeanSphincsSignerTest, so that the Safe of
        // `test_Safe_...` has the address, and so the transaction hash, of test/fixtures/safeTransaction.json.
        verifier = new LeanSphincs();
        vm.setNonce(address(this), vm.getNonce(address(this)) + 1); // where that test creates its factory
        safeSingleton = _create(_safeCode("Safe"), "");
        fixture = _fixture("message");
    }

    function _signer(Fixture memory f) internal view returns (SafeLeanSphincsSharedSigner.Signer memory) {
        return
            SafeLeanSphincsSharedSigner.Signer({
                publicSeed: f.publicSeed, root: f.root, verifiers: _verifiers(address(0), address(verifier))
            });
    }

    /// A Safe whose `setup` configures the shared signer, with a `DELEGATECALL`, and makes it the only owner.
    function _safeOwnedBy(SafeLeanSphincsSharedSigner sharedSigner, SafeLeanSphincsSharedSigner.Signer memory signer)
        internal
        returns (ISafe safe)
    {
        safe = ISafe(_newSafeProxy());
        _setup(safe, sharedSigner, signer);
    }

    function _newSafeProxy() internal returns (address) {
        return _create(_safeCode("SafeProxy"), abi.encode(safeSingleton));
    }

    function _setup(ISafe safe, SafeLeanSphincsSharedSigner sharedSigner, SafeLeanSphincsSharedSigner.Signer memory signer) internal {
        address[] memory owners = new address[](1);
        owners[0] = address(sharedSigner);
        safe.setup(
            owners,
            1,
            address(sharedSigner),
            abi.encodeCall(sharedSigner.configure, (signer)),
            address(0),
            address(0),
            0,
            payable(address(0))
        );
    }

    function _assertEq(SafeLeanSphincsSharedSigner.Signer memory a, SafeLeanSphincsSharedSigner.Signer memory b) internal pure {
        assertEq(a.publicSeed, b.publicSeed);
        assertEq(a.root, b.root);
        assertEq(LeanSphincsLib.Verifiers.unwrap(a.verifiers), LeanSphincsLib.Verifiers.unwrap(b.verifiers));
    }

    function _assertNotConfigured(SafeLeanSphincsSharedSigner sharedSigner, address account) internal view {
        SafeLeanSphincsSharedSigner.Signer memory none;
        _assertEq(sharedSigner.getConfiguration(account), none);
    }

    // ---------------------------------------------------------------- getConfiguration

    function test_GetConfiguration_ReturnsConfigurationOfAccount() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        ISafe safe = _safeOwnedBy(sharedSigner, _signer(fixture));
        _assertEq(sharedSigner.getConfiguration(address(safe)), _signer(fixture));
    }

    function testFuzz_GetConfiguration_ReturnsWhatIsConfigured(bytes18 publicSeed, bytes18 root, uint176 verifiers) public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        SafeLeanSphincsSharedSigner.Signer memory signer =
            SafeLeanSphincsSharedSigner.Signer({publicSeed: publicSeed, root: root, verifiers: LeanSphincsLib.Verifiers.wrap(verifiers)});
        ISafe safe = _safeOwnedBy(sharedSigner, signer);
        _assertEq(sharedSigner.getConfiguration(address(safe)), signer);
    }

    function test_GetConfiguration_IsEmptyForAccountNotConfigured() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        SafeLeanSphincsSharedSigner other = new SafeLeanSphincsSharedSigner();
        ISafe safe = _safeOwnedBy(other, _signer(fixture));

        _assertNotConfigured(sharedSigner, address(safe));
        _assertNotConfigured(sharedSigner, makeAddr("an account without code"));
    }

    function test_GetConfiguration_IsEmptyIfReadingStorageReverts() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        MockAccount account = new MockAccount();
        account.set(abi.encode(abi.encode(fixture.publicSeed, fixture.root, uint256(1))), true);
        _assertNotConfigured(sharedSigner, address(account));
    }

    function test_GetConfiguration_IsEmptyForNonStandardEncoding() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        MockAccount account = new MockAccount();
        bytes memory words = abi.encode(fixture.publicSeed, fixture.root, uint256(uint160(address(verifier))));

        // the control: the encoding of the Safe
        account.set(abi.encode(words), false);
        _assertEq(sharedSigner.getConfiguration(address(account)), _signer(fixture));

        account.set(abi.encodePacked(uint256(0x40), uint256(0x60), words), false); // another offset
        _assertNotConfigured(sharedSigner, address(account));
        account.set(abi.encodePacked(uint256(0x20), uint256(0x40), words), false); // another length
        _assertNotConfigured(sharedSigner, address(account));
        account.set(abi.encodePacked(abi.encode(words), uint256(0)), false); // more data
        _assertNotConfigured(sharedSigner, address(account));
        account.set(words, false); // the words alone
        _assertNotConfigured(sharedSigner, address(account));
    }

    /// The account can write anything to its storage: what does not belong to a field is not returned.
    function test_GetConfiguration_KeepsOnlyTheBytesOfEachField() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        MockAccount account = new MockAccount();
        uint256 low = type(uint112).max;
        account.set(
            abi.encode(
                abi.encode(
                    bytes32(fixture.publicSeed) | bytes32(low),
                    bytes32(fixture.root) | bytes32(low),
                    uint256(uint160(address(verifier))) | (uint256(type(uint80).max) << 176)
                )
            ),
            false
        );

        (bool success, bytes memory result) =
            address(sharedSigner).staticcall(abi.encodeCall(sharedSigner.getConfiguration, (address(account))));
        assertTrue(success);
        assertEq(result, abi.encode(fixture.publicSeed, fixture.root, uint256(uint160(address(verifier)))));
    }

    function test_GetConfiguration_IsStoredInMappingKeyedBySharedSigner() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        uint256 slot = uint256(keccak256(abi.encode(address(sharedSigner), SIGNER_MAPPING_SLOT)));
        assertEq(sharedSigner.SIGNER_SLOT(), slot);
        assertEq(SIGNER_MAPPING_SLOT, uint256(keccak256("SafeLeanSphincsSharedSigner.signer")) - 1);

        ISafe safe = _safeOwnedBy(sharedSigner, _signer(fixture));
        assertEq(vm.load(address(safe), bytes32(slot)), bytes32(fixture.publicSeed));
        assertEq(vm.load(address(safe), bytes32(slot + 1)), bytes32(fixture.root));
        assertEq(vm.load(address(safe), bytes32(slot + 2)), bytes32(uint256(uint160(address(verifier)))));
    }

    function test_GetConfiguration_TwoSharedSignersCoexistInAnAccount() public {
        SafeLeanSphincsSharedSigner first = new SafeLeanSphincsSharedSigner();
        SafeLeanSphincsSharedSigner second = new SafeLeanSphincsSharedSigner();
        assertNotEq(first.SIGNER_SLOT(), second.SIGNER_SLOT());

        SafeLeanSphincsSharedSigner.Signer memory other = SafeLeanSphincsSharedSigner.Signer({
            publicSeed: bytes18(keccak256("seed")), root: bytes18(keccak256("root")), verifiers: _verifiers(address(0x0b0b), address(1))
        });
        ISafe safe = _safeOwnedBy(first, _signer(fixture));
        // the account configures the second one too: what the Safe does with a `DELEGATECALL`
        vm.prank(address(safe), true);
        (bool success,) = address(second).delegatecall(abi.encodeCall(second.configure, (other)));
        assertTrue(success);

        _assertEq(first.getConfiguration(address(safe)), _signer(fixture));
        _assertEq(second.getConfiguration(address(safe)), other);
    }

    // ---------------------------------------------------------------- configure

    function test_Configure_EmitsEventFromAccount() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        ISafe safe = ISafe(_newSafeProxy());

        vm.expectEmit(address(safe));
        emit SafeLeanSphincsSharedSigner.SafeLeanSphincsSharedSignerConfigured(
            keccak256(abi.encodePacked(fixture.publicSeed, fixture.root)),
            fixture.publicSeed,
            fixture.root,
            _verifiers(address(0), address(verifier))
        );
        _setup(safe, sharedSigner, _signer(fixture));
    }

    function test_Configure_RevertsIfNotDelegateCalled() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        vm.expectRevert(SafeLeanSphincsSharedSigner.NotDelegateCalled.selector);
        sharedSigner.configure(_signer(fixture));
    }

    // ---------------------------------------------------------------- isValidSignature

    function test_IsValidSignature_ForConfiguredAccount() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        ISafe safe = _safeOwnedBy(sharedSigner, _signer(fixture));

        vm.startPrank(address(safe));
        assertEq(sharedSigner.isValidSignature(fixture.message, fixture.signature), ERC1271.MAGIC_VALUE);
        assertEq(
            sharedSigner.isValidSignature(bytes("Safe leanSPHINCS signer test message"), fixture.signature), ERC1271.LEGACY_MAGIC_VALUE
        );
        vm.stopPrank();
    }

    function test_IsValidSignature_RejectsInvalidSignature() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        ISafe safe = _safeOwnedBy(sharedSigner, _signer(fixture));
        bytes memory tampered = fixture.signature;
        tampered[100] ^= 0x01;

        vm.startPrank(address(safe));
        assertEq(sharedSigner.isValidSignature(~fixture.message, fixture.signature), bytes4(0));
        assertEq(sharedSigner.isValidSignature(fixture.message, tampered), bytes4(0));
        assertEq(sharedSigner.isValidSignature(fixture.message, ""), bytes4(0));
        vm.stopPrank();
    }

    /// The configuration is the caller's: the signature of an account's key is of no use to another caller.
    function test_IsValidSignature_RejectsForAccountNotConfigured() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        ISafe safe = _safeOwnedBy(sharedSigner, _signer(fixture));
        SafeLeanSphincsSharedSigner other = new SafeLeanSphincsSharedSigner();

        assertEq(sharedSigner.isValidSignature(fixture.message, fixture.signature), bytes4(0)); // called by this contract
        vm.prank(makeAddr("an account without code"));
        assertEq(sharedSigner.isValidSignature(fixture.message, fixture.signature), bytes4(0));
        vm.prank(address(safe));
        assertEq(other.isValidSignature(fixture.message, fixture.signature), bytes4(0));
    }

    function test_IsValidSignature_RejectsForOtherKey() public {
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        SafeLeanSphincsSharedSigner.Signer memory signer = _signer(fixture);
        signer.root = ~signer.root;
        ISafe safe = _safeOwnedBy(sharedSigner, signer);

        vm.prank(address(safe));
        assertEq(sharedSigner.isValidSignature(fixture.message, fixture.signature), bytes4(0));
    }

    // ---------------------------------------------------------------- Safe

    /// A Safe 1.5.0 whose only owner is the shared signer, configured in its `setup` (so with no contract to create
    /// but the Safe itself), executes a transaction signed with the key.
    function test_Safe_ExecutesTransactionSignedWithLeanSphincs() public {
        Fixture memory f = _fixture("safeTransaction");
        ISafe safe = ISafe(_newSafeProxy());
        SafeLeanSphincsSharedSigner sharedSigner = new SafeLeanSphincsSharedSigner();
        _setup(safe, sharedSigner, _signer(f));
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
            abi.encodePacked(uint256(uint160(address(sharedSigner))), uint256(65), uint8(0), f.signature.length, f.signature);
        bytes memory wrong =
            abi.encodePacked(uint256(uint160(address(sharedSigner))), uint256(65), uint8(0), fixture.signature.length, fixture.signature);
        vm.expectRevert("GS024");
        safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), wrong);

        uint256 gas = gasleft();
        bool success =
            safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
        emit log_named_uint("Safe.execTransaction execution gas", gas - gasleft());

        assertTrue(success);
        assertEq(recipient.balance, 0.25 ether);
        assertEq(safe.nonce(), 1);
    }
}
