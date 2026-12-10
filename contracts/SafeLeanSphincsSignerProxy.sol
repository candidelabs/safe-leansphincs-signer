// SPDX-License-Identifier: LGPL-3.0-only
/* solhint-disable no-complex-fallback */
pragma solidity ^0.8.20;

import {LeanSphincsLib} from "./libraries/LeanSphincsLib.sol";

/**
 * @title Safe leanSPHINCS Signer Proxy
 * @dev A specialized proxy to a {SafeLeanSphincsSignerSingleton} signature validator implementation
 * for Safe accounts. Using a proxy pattern for the signature validator greatly reduces deployment
 * gas costs.
 * @custom:security-contact bounty@safe.global
 */
contract SafeLeanSphincsSignerProxy {
    /**
     * @notice The {SafeLeanSphincsSignerSingleton} implementation to proxy to.
     */
    address internal immutable _SINGLETON;

    /**
     * @notice The public seed `P`, the first half of the leanSPHINCS public key.
     */
    bytes18 internal immutable _PUBLIC_SEED;

    /**
     * @notice The hypertree root, the second half of the leanSPHINCS public key.
     */
    bytes18 internal immutable _ROOT;

    /**
     * @notice The leanSPHINCS verifiers used for signature verification.
     */
    LeanSphincsLib.Verifiers internal immutable _VERIFIERS;

    /**
     * @notice Creates a new leanSPHINCS Safe Signer Proxy.
     * @param singleton The {SafeLeanSphincsSignerSingleton} implementation to proxy to.
     * @param publicSeed The public seed `P`, the first half of the leanSPHINCS public key.
     * @param root The hypertree root, the second half of the leanSPHINCS public key.
     * @param verifiers The leanSPHINCS verifiers used for signature verification.
     */
    constructor(address singleton, bytes18 publicSeed, bytes18 root, LeanSphincsLib.Verifiers verifiers) {
        // The factory passes the singleton that it created. The check is in the constructor only: it adds nothing
        // to the code of a signer.
        require(singleton != address(0), "singleton is the zero address");
        _SINGLETON = singleton;
        _PUBLIC_SEED = publicSeed;
        _ROOT = root;
        _VERIFIERS = verifiers;
    }

    /**
     * @dev Fallback function forwards all transactions and returns all received return data.
     */
    fallback() external payable {
        address singleton = _SINGLETON;
        bytes18 publicSeed = _PUBLIC_SEED;
        bytes18 root = _ROOT;
        LeanSphincsLib.Verifiers verifiers = _VERIFIERS;

        // Note that we **intentionally** do not mark this assembly block as "memory-safe" even if it
        // is, as doing so causes the optimizer to behave sub-optimally. The proxy is compiled in
        // its own compilation unit anyway, so it does not affect optimizations to the rest of the
        // contracts (in particular, {SafeLeanSphincsSignerFactory}).
        // solhint-disable-next-line no-inline-assembly
        assembly {
            // Forward the call to the singleton implementation. We append the configuration to the
            // calldata instead of having the singleton implementation read it from storage. This is
            // both more gas efficient and required for ERC-4337 compatibility. The fields are
            // packed, and each one is left-aligned in the word that is written (the verifiers shifted
            // to be), so writing them in order makes each write overwrite only the padding of the
            // one before it. This computes `data` to be
            // `abi.encodePacked(msg.data, publicSeed, root, verifiers)`.
            let ptr := mload(0x40)
            calldatacopy(ptr, 0x00, calldatasize())
            mstore(add(ptr, calldatasize()), publicSeed)
            mstore(add(ptr, add(calldatasize(), 0x12)), root)
            mstore(add(ptr, add(calldatasize(), 0x24)), shl(80, verifiers))

            let success := delegatecall(gas(), singleton, ptr, add(calldatasize(), 0x3a), 0, 0)
            returndatacopy(ptr, 0x00, returndatasize())
            if success {
                return(ptr, returndatasize())
            }
            revert(ptr, returndatasize())
        }
    }
}
