// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

import {Script} from "forge-std/Script.sol";

import {SafeLeanSphincsSignerFactory} from "../contracts/SafeLeanSphincsSignerFactory.sol";
import {LeanSphincs} from "../contracts/verifiers/LeanSphincs.sol";

/**
 * @title Deployment of the leanSPHINCS Verifier and the Signer Factory
 * @dev Both are deployed with CREATE2 and a zero salt through Foundry's default deterministic
 * deployer, so their addresses are the same on every chain; the factory deploys the singleton.
 *
 * `forge script script/Deploy.s.sol --rpc-url <url> --broadcast`
 */
contract Deploy is Script {
    function run() external returns (LeanSphincs verifier, SafeLeanSphincsSignerFactory factory) {
        vm.startBroadcast();
        verifier = new LeanSphincs{salt: bytes32(0)}();
        factory = new SafeLeanSphincsSignerFactory{salt: bytes32(0)}();
        vm.stopBroadcast();
    }
}
