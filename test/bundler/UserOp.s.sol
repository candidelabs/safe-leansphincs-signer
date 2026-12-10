// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {SafeLeanSphincsSharedSigner} from "../../contracts/4337/SafeLeanSphincsSharedSigner.sol";
import {SafeLeanSphincsSignerFactory} from "../../contracts/SafeLeanSphincsSignerFactory.sol";
import {LeanSphincs} from "../../contracts/verifiers/LeanSphincs.sol";
import {
    Erc4337Test,
    IEntryPoint,
    IMultiSend,
    ISafe4337Module,
    ISafeModuleSetup,
    ISafeProxyFactory,
    PackedUserOperation
} from "../utils/Erc4337Test.sol";

/**
 * Prepares a user operation of a scenario of the tests against a local bundler (see run.sh): sends the transactions
 * that come before it (the creation of a signer, the funding of the Safe), signs the operation with a leanSPHINCS
 * key, and writes it, as `eth_sendUserOperation` takes it, to build/bundler/userop.json.
 */
contract UserOp is Erc4337Test {
    /// A precompile address that nothing lives at, for the scenario of a signer that names a precompile to come.
    address internal constant ABSENT_PRECOMPILE = address(0x0b0b);

    /// What the user operations pay the bundler for their calldata, which a 5646-byte signature makes large: the
    /// bundler asks for some 210,000 for the smallest of them (it prices calldata at the floor of EIP-7623), and for
    /// more with the `initCode` of a Safe.
    uint256 internal constant PRE_VERIFICATION_GAS = 400_000;

    function run(string calldata scenario) external {
        string memory deployment = vm.readFile("build/bundler/deployment.json");
        safeSingleton = vm.parseJsonAddress(deployment, ".safeSingleton");
        proxyFactory = ISafeProxyFactory(vm.parseJsonAddress(deployment, ".proxyFactory"));
        multiSend = IMultiSend(vm.parseJsonAddress(deployment, ".multiSend"));
        entryPoint = IEntryPoint(vm.parseJsonAddress(deployment, ".entryPoint"));
        module = ISafe4337Module(vm.parseJsonAddress(deployment, ".module"));
        moduleSetup = ISafeModuleSetup(vm.parseJsonAddress(deployment, ".moduleSetup"));
        verifier = LeanSphincs(vm.parseJsonAddress(deployment, ".verifier"));
        signerFactory = SafeLeanSphincsSignerFactory(vm.parseJsonAddress(deployment, ".signerFactory"));
        sharedSigner = SafeLeanSphincsSharedSigner(vm.parseJsonAddress(deployment, ".sharedSigner"));

        bytes32 name = keccak256(bytes(scenario));
        PackedUserOperation memory userOp;
        if (name == keccak256("signer-new-safe")) {
            userOp = _signerNewSafe(false);
        } else if (name == keccak256("signer-existing-safe")) {
            userOp = _signerExistingSafe();
        } else if (name == keccak256("shared-signer-new-safe")) {
            userOp = _sharedSignerNewSafe();
        } else if (name == keccak256("signer-not-deployed")) {
            userOp = _signerNewSafe(true);
        } else if (name == keccak256("signer-absent-precompile")) {
            userOp = _signerAbsentPrecompile();
        } else {
            revert("unknown scenario");
        }
        _write(userOp);
    }

    function _fund(address safe) internal {
        vm.broadcast();
        (bool success,) = safe.call{value: 1 ether}("");
        require(success);
    }

    /// A Safe created by the user operation, owned by a signer of the factory that exists already, or (to be
    /// refused) that does not.
    function _signerNewSafe(bool signerNotDeployed) internal returns (PackedUserOperation memory userOp) {
        Key memory key = _key(signerNotDeployed ? "bundler: signer not deployed" : "bundler: signer");
        address signer = _signerOf(key);
        if (!signerNotDeployed) {
            vm.broadcast();
            signerFactory.createSigner(key.publicSeed, key.root, _verifiers());
        }
        bytes memory setupData = _setupData(_owners(signer), 1);
        address safe = _safeAddress(setupData, 0);
        _fund(safe);

        userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        userOp.preVerificationGas = PRE_VERIFICATION_GAS;
        _signUserOp(userOp, key, signer);
    }

    /// The second user operation of the Safe of `signer-new-safe`.
    function _signerExistingSafe() internal view returns (PackedUserOperation memory userOp) {
        Key memory key = _key("bundler: signer");
        address signer = _signerOf(key);
        address safe = _safeAddress(_setupData(_owners(signer), 1), 0);
        require(safe.code.length > 0, "run the scenario signer-new-safe first");

        userOp = _userOp(safe, "", RECIPIENT, 0.1 ether, "");
        userOp.preVerificationGas = PRE_VERIFICATION_GAS;
        _signUserOp(userOp, key, signer);
    }

    /// A Safe created by the user operation, owned by the shared signer: nothing exists before but the funds.
    function _sharedSignerNewSafe() internal returns (PackedUserOperation memory userOp) {
        Key memory key = _key("bundler: shared signer");
        bytes memory setupData = _sharedSignerSetupData(key);
        address safe = _safeAddress(setupData, 0);
        _fund(safe);

        userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        userOp.preVerificationGas = PRE_VERIFICATION_GAS;
        _signUserOp(userOp, key, address(sharedSigner));
    }

    /// A Safe owned by a signer that names a precompile that does not exist, and the fallback verifier.
    function _signerAbsentPrecompile() internal returns (PackedUserOperation memory userOp) {
        Key memory key = _key("bundler: absent precompile");
        vm.broadcast();
        address signer = signerFactory.createSigner(key.publicSeed, key.root, _verifiers(ABSENT_PRECOMPILE, address(verifier)));
        bytes memory setupData = _setupData(_owners(signer), 1);
        address safe = _safeAddress(setupData, 0);
        _fund(safe);

        userOp = _userOp(safe, _initCode(setupData, 0), RECIPIENT, 0.1 ether, "");
        userOp.preVerificationGas = PRE_VERIFICATION_GAS;
        _signUserOp(userOp, key, signer);
    }

    // ---------------------------------------------------------------- the user operation, as the RPC takes it

    function _write(PackedUserOperation memory userOp) internal {
        string memory json = string.concat(
            '{"sender":"',
            vm.toString(userOp.sender),
            '","nonce":"',
            _quantity(userOp.nonce),
            '","callData":"',
            vm.toString(userOp.callData),
            '","verificationGasLimit":"',
            _quantity(uint256(userOp.accountGasLimits) >> 128),
            '","callGasLimit":"',
            _quantity(uint128(uint256(userOp.accountGasLimits)))
        );
        json = string.concat(
            json,
            '","preVerificationGas":"',
            _quantity(userOp.preVerificationGas),
            '","maxPriorityFeePerGas":"',
            _quantity(uint256(userOp.gasFees) >> 128),
            '","maxFeePerGas":"',
            _quantity(uint128(uint256(userOp.gasFees))),
            '","signature":"',
            vm.toString(userOp.signature),
            '"'
        );
        if (userOp.initCode.length > 0) {
            bytes memory initCode = userOp.initCode;
            bytes memory factoryData = new bytes(initCode.length - 20);
            for (uint256 i = 0; i < factoryData.length; i++) {
                factoryData[i] = initCode[20 + i];
            }
            // the factory is the first 20 bytes of the `initCode`, which is longer
            // forge-lint: disable-next-line(unsafe-typecast)
            address factory = address(bytes20(initCode));
            json = string.concat(json, ',"factory":"', vm.toString(factory), '","factoryData":"', vm.toString(factoryData), '"');
        }
        vm.writeFile("build/bundler/userop.json", string.concat(json, "}\n"));
        vm.writeFile("build/bundler/safe.txt", vm.toString(userOp.sender));
    }

    /// A quantity of the JSON-RPC: hexadecimal, with no leading zero.
    function _quantity(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0x0";
        bytes memory digits = "0123456789abcdef";
        uint256 length;
        for (uint256 v = value; v != 0; v >>= 4) {
            length++;
        }
        bytes memory text = new bytes(2 + length);
        text[0] = "0";
        text[1] = "x";
        for (uint256 i = 0; i < length; i++) {
            text[1 + length - i] = digits[value & 15];
            value >>= 4;
        }
        return string(text);
    }
}
