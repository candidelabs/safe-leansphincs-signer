// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {SafeLeanSphincsSharedSigner} from "../../contracts/4337/SafeLeanSphincsSharedSigner.sol";
import {LeanSphincsLib} from "../../contracts/libraries/LeanSphincsLib.sol";
import {SafeLeanSphincsSignerFactory} from "../../contracts/SafeLeanSphincsSignerFactory.sol";
import {LeanSphincs} from "../../contracts/verifiers/LeanSphincs.sol";
import {ISafe} from "./ISafe.sol";
import {LeanSphincsSigner} from "./LeanSphincsSigner.sol";
import {SignerTest} from "./SignerTest.sol";
import {Vm} from "forge-std/Vm.sol";

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IEntryPoint {
    event UserOperationEvent(
        bytes32 indexed userOpHash,
        address indexed sender,
        address indexed paymaster,
        uint256 nonce,
        bool success,
        uint256 actualGasCost,
        uint256 actualGasUsed
    );

    error FailedOp(uint256 opIndex, string reason);

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;

    function getNonce(address sender, uint192 key) external view returns (uint256 nonce);

    function depositTo(address account) external payable;

    function balanceOf(address account) external view returns (uint256);
}

interface ISafe4337Module {
    function getOperationHash(PackedUserOperation calldata userOp) external view returns (bytes32 operationHash);

    function executeUserOp(address to, uint256 value, bytes memory data, uint8 operation) external;
}

interface ISafeModuleSetup {
    function enableModules(address[] calldata modules) external;
}

interface ISafeProxyFactory {
    function proxyCreationCode() external pure returns (bytes memory);

    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce) external returns (address proxy);
}

interface IMultiSend {
    function multiSend(bytes memory transactions) external payable;
}

interface IVerifyingPaymaster {
    function getHash(PackedUserOperation calldata userOp, uint48 validUntil, uint48 validAfter) external view returns (bytes32);
}

/**
 * @dev What the ERC-4337 tests and the user stories share: the Safe 1.5.0 contracts, the EntryPoint v0.7 and the
 * Safe4337Module v0.3.0 (all from their official builds, see test/fixtures), the contracts of this project, and
 * leanSPHINCS keys that sign in the tests (test/utils/LeanSphincsSigner.sol).
 *
 * Note what these tests do not check: the validation rules of ERC-4337 (ERC-7562: the opcodes and the storage that
 * a bundler lets the validation of a user operation use). They run the operations through the EntryPoint only.
 */
abstract contract Erc4337Test is SignerTest {
    /// A leanSPHINCS key: the secret seed, and the public key.
    struct Key {
        bytes32 seed;
        bytes18 publicSeed;
        bytes18 root;
    }

    address payable internal constant BUNDLER = payable(address(0xb0d1e5));
    address internal constant RECIPIENT = address(0xbeef);

    address internal safeSingleton;
    ISafeProxyFactory internal proxyFactory;
    IMultiSend internal multiSend;
    IEntryPoint internal entryPoint;
    ISafe4337Module internal module;
    ISafeModuleSetup internal moduleSetup;

    LeanSphincs internal verifier;
    SafeLeanSphincsSignerFactory internal signerFactory;
    SafeLeanSphincsSharedSigner internal sharedSigner;

    /// The gas that the EntryPoint charged for the last user operation handled.
    uint256 internal lastUserOpGasUsed;

    function setUp() public virtual {
        _deployAll();
    }

    function _deployAll() internal {
        safeSingleton = _create(_safeCode("Safe"), "");
        proxyFactory = ISafeProxyFactory(_create(_safeCode("SafeProxyFactory"), ""));
        multiSend = IMultiSend(_create(_safeCode("MultiSend"), ""));
        entryPoint = IEntryPoint(_deployEntryPoint());
        module = ISafe4337Module(_create(_erc4337Code("Safe4337Module"), abi.encode(entryPoint)));
        moduleSetup = ISafeModuleSetup(_create(_erc4337Code("SafeModuleSetup"), ""));

        verifier = new LeanSphincs();
        signerFactory = new SafeLeanSphincsSignerFactory();
        sharedSigner = new SafeLeanSphincsSharedSigner();
    }

    function _deployEntryPoint() internal virtual returns (address) {
        return _create(_erc4337Code("EntryPoint"), "");
    }

    /// The creation code of a contract of the official builds of the EntryPoint v0.7 (the npm package
    /// account-abstraction/contracts 0.7.0) and of the Safe4337Module v0.3.0 (safe-global/safe-4337 0.3.0).
    function _erc4337Code(string memory name) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/fixtures/erc4337.json"), string.concat(".", name));
    }

    // ---------------------------------------------------------------- keys and signers

    function _key(string memory name) internal pure returns (Key memory key) {
        key.seed = keccak256(bytes(name));
        (key.publicSeed, key.root) = LeanSphincsSigner.publicKey(key.seed);
    }

    /// The reference verifier contract, and no precompile.
    function _verifiers() internal view returns (LeanSphincsLib.Verifiers) {
        return _verifiers(address(0), address(verifier));
    }

    /// The address of the signer of a key, created or not.
    function _signerOf(Key memory key) internal view returns (address) {
        return signerFactory.getSigner(key.publicSeed, key.root, _verifiers());
    }

    function _createSigner(Key memory key) internal returns (address) {
        return signerFactory.createSigner(key.publicSeed, key.root, _verifiers());
    }

    function _sharedSignerConfiguration(Key memory key) internal view returns (SafeLeanSphincsSharedSigner.Signer memory) {
        return SafeLeanSphincsSharedSigner.Signer({publicSeed: key.publicSeed, root: key.root, verifiers: _verifiers()});
    }

    /// The signature of a hash by a key, as the Safe expects it from the owner `signer`: a contract signature.
    function _sign(Key memory key, address signer, bytes32 hash) internal pure returns (bytes memory) {
        return _contractSignature(signer, LeanSphincsSigner.sign(key.seed, hash, LeanSphincsLib.MESSAGE_DOMAIN));
    }

    /// The owner, the offset of the signature bytes and the type 0; then the bytes.
    function _contractSignature(address signer, bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(signer)), uint256(65), uint8(0), signature.length, signature);
    }

    // ---------------------------------------------------------------- Safes

    function _owners(address owner) internal pure returns (address[] memory owners) {
        owners = new address[](1);
        owners[0] = owner;
    }

    function _owners(address first, address second) internal pure returns (address[] memory owners) {
        owners = new address[](2);
        owners[0] = first;
        owners[1] = second;
    }

    function _enableModule() internal view returns (bytes memory) {
        address[] memory modules = new address[](1);
        modules[0] = address(module);
        return abi.encodeCall(moduleSetup.enableModules, (modules));
    }

    /// One `DELEGATECALL` of a MultiSend.
    function _delegateCall(address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(1), to, uint256(0), data.length, data);
    }

    function _call(address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), to, uint256(0), data.length, data);
    }

    /// The `setup` of a Safe with the ERC-4337 module, enabled and as its fallback handler.
    function _setupData(address[] memory owners, uint256 threshold) internal view returns (bytes memory) {
        return abi.encodeCall(
            ISafe.setup, (owners, threshold, address(moduleSetup), _enableModule(), address(module), address(0), 0, payable(address(0)))
        );
    }

    /// The same for a Safe owned by the shared signer, which the `setup` configures with the key as well.
    function _sharedSignerSetupData(Key memory key) internal view returns (bytes memory) {
        bytes memory transactions = bytes.concat(
            _delegateCall(address(sharedSigner), abi.encodeCall(sharedSigner.configure, (_sharedSignerConfiguration(key)))),
            _delegateCall(address(moduleSetup), _enableModule())
        );
        return abi.encodeCall(
            ISafe.setup,
            (
                _owners(address(sharedSigner)),
                1,
                address(multiSend),
                abi.encodeCall(multiSend.multiSend, (transactions)),
                address(module),
                address(0),
                0,
                payable(address(0))
            )
        );
    }

    /// The address of the Safe that the proxy factory creates with a `setup` and a salt.
    function _safeAddress(bytes memory setupData, uint256 saltNonce) internal view returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(keccak256(setupData), saltNonce));
        bytes32 codeHash = keccak256(abi.encodePacked(proxyFactory.proxyCreationCode(), uint256(uint160(safeSingleton))));
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(proxyFactory), salt, codeHash)))));
    }

    /// The `initCode` of the user operation that creates that Safe.
    function _initCode(bytes memory setupData, uint256 saltNonce) internal view returns (bytes memory) {
        return
            abi.encodePacked(
                address(proxyFactory), abi.encodeCall(proxyFactory.createProxyWithNonce, (safeSingleton, setupData, saltNonce))
            );
    }

    function _deploySafe(bytes memory setupData, uint256 saltNonce) internal returns (ISafe safe) {
        safe = ISafe(proxyFactory.createProxyWithNonce(safeSingleton, setupData, saltNonce));
        assertEq(address(safe), _safeAddress(setupData, saltNonce));
    }

    // ---------------------------------------------------------------- Safe transactions

    function _transactionHash(ISafe safe, address to, uint256 value, bytes memory data, ISafe.Operation operation)
        internal
        view
        returns (bytes32)
    {
        return safe.getTransactionHash(to, value, data, operation, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function _execTransaction(ISafe safe, address to, uint256 value, bytes memory data, ISafe.Operation operation, bytes memory signatures)
        internal
        returns (bool)
    {
        return safe.execTransaction(to, value, data, operation, 0, 0, 0, address(0), payable(address(0)), signatures);
    }

    // ---------------------------------------------------------------- user operations

    /// A user operation of a Safe that calls `to`, not signed. The Safe pays for it.
    function _userOp(address safe, bytes memory initCode, address to, uint256 value, bytes memory data)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _userOp(safe, initCode, to, value, data, 0);
    }

    /// A user operation of a Safe that makes several calls, not signed: a `DELEGATECALL` to the MultiSend.
    function _batchUserOp(address safe, bytes memory initCode, bytes memory transactions)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _userOp(safe, initCode, address(multiSend), 0, abi.encodeCall(multiSend.multiSend, (transactions)), 1);
    }

    function _userOp(address safe, bytes memory initCode, address to, uint256 value, bytes memory data, uint8 operation)
        internal
        view
        returns (PackedUserOperation memory userOp)
    {
        userOp.sender = safe;
        userOp.nonce = entryPoint.getNonce(safe, 0);
        userOp.initCode = initCode;
        userOp.callData = abi.encodeCall(module.executeUserOp, (to, value, data, operation));
        // the verification: the creation of the Safe, if any, and a leanSPHINCS signature; then the call
        userOp.accountGasLimits = bytes32((uint256(2_000_000) << 128) | 500_000);
        userOp.preVerificationGas = 200_000;
        userOp.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        // no time limits yet, and no signatures
        userOp.signature = abi.encodePacked(uint48(0), uint48(0));
    }

    /// The hash that the owners of the Safe sign for a user operation.
    function _operationHash(PackedUserOperation memory userOp) internal view returns (bytes32) {
        return module.getOperationHash(userOp);
    }

    /// Signs a user operation with a leanSPHINCS key, whose signer is the owner `signer` of the Safe.
    function _signUserOp(PackedUserOperation memory userOp, Key memory key, address signer) internal view {
        userOp.signature = abi.encodePacked(uint48(0), uint48(0), _sign(key, signer, _operationHash(userOp)));
    }

    /// Submits a user operation as a bundler does, and returns whether its execution succeeded.
    function _handleOp(PackedUserOperation memory userOp) internal returns (bool success) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        vm.recordLogs();
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BUNDLER);
        return _userOpSucceeded(userOp.sender);
    }

    /// Whether the user operation of `sender`, in the logs recorded, succeeded.
    function _userOpSucceeded(address sender) internal returns (bool success) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                assertEq(address(uint160(uint256(logs[i].topics[2]))), sender);
                (, success,, lastUserOpGasUsed) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                return success;
            }
        }
        fail("no user operation was handled");
    }

    /// The submission of a user operation is refused by the EntryPoint for the reason given: it is not included.
    function _expectRefused(PackedUserOperation memory userOp, string memory reason) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
        vm.prank(BUNDLER, BUNDLER);
        entryPoint.handleOps(ops, BUNDLER);
    }
}
