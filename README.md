# Safe leanSPHINCS Signer

A post-quantum owner for [Safe](https://github.com/safe-global/safe-smart-account) accounts: an ERC-1271 signer
contract that verifies [leanSPHINCS](https://github.com/ethereum/lean-sphincs) signatures (stateless, hash-based,
Keccak-256 only). It follows the design of the Safe
[passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey), with the WebAuthn / P-256
verification replaced by the leanSPHINCS reference EVM verifier.

> [!WARNING]
> Not audited. leanSPHINCS itself is under audit upstream and may still change; a change of the scheme means a new
> verifier, and so new signer addresses. Do not use in production.

## Contracts

| Contract                                                                    | Passkey counterpart           | Role                                                                                                                         |
| --------------------------------------------------------------------------- | ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| [`SafeLeanSphincsSignerFactory`](contracts/SafeLeanSphincsSignerFactory.sol) | `SafeWebAuthnSignerFactory`   | Creates signers at deterministic (CREATE2) addresses, and verifies signatures for a signer that is not deployed yet.          |
| [`SafeLeanSphincsSignerProxy`](contracts/SafeLeanSphincsSignerProxy.sol)     | `SafeWebAuthnSignerProxy`     | The signer: a 236-byte proxy that holds the configuration as immutables and appends it to the calldata it forwards.           |
| [`SafeLeanSphincsSignerSingleton`](contracts/SafeLeanSphincsSignerSingleton.sol) | `SafeWebAuthnSignerSingleton` | The implementation behind every proxy: ERC-1271 `isValidSignature` (both the `bytes32` and the legacy `bytes` versions).   |
| [`SafeLeanSphincsSharedSigner`](contracts/4337/SafeLeanSphincsSharedSigner.sol) | `SafeWebAuthnSharedSigner` | One signer for every Safe, configured in the Safe's own storage: for a Safe created by its first ERC-4337 user operation. |
| [`LeanSphincsLib`](contracts/libraries/LeanSphincsLib.sol)                   | `WebAuthn` / `P256`           | Calls the precompile, then the fallback verifier; one that reverts, has no code or returns anything but `1` does not accept.  |
| [`LeanSphincs`](contracts/verifiers/LeanSphincs.sol)                         | the fallback P-256 verifier   | The upstream reference verifier, **unchanged** (see below): the fallback verifier.                                           |

`base/SignatureValidator.sol` and `libraries/ERC1271.sol` are the passkey module's files, unchanged.

A signer is configured by `(publicSeed, root, verifiers)`: the two 18-byte halves of the 36-byte leanSPHINCS public
key (`P` and `root` upstream) and the verifiers to use. As with the passkey module's `P256.Verifiers`, `verifiers` is
the packed `uint16(precompile) | uint160(fallback)` (a `uint176`), and it is part of the signer's address. No contract
has storage, so the signers can be used in ERC-4337 validation.

```solidity
uint176 verifiers = (uint176(precompile) << 160) | uint160(address(leanSphincs));   // either may be 0, for none
address signer = factory.createSigner(publicSeed, root, LeanSphincsLib.Verifiers.wrap(verifiers));
// then make `signer` an owner of the Safe
```

To sign for the Safe, the owner's signature is a Safe *contract signature* (`v = 0`) whose data is the raw 5646-byte
leanSPHINCS signature.

### ERC-4337: the Safe created by its first user operation

A user operation may create one contract during its validation, the account itself. A Safe whose first user
operation has to be signed by a leanSPHINCS owner can therefore not have a signer of the factory as that owner, unless
the signer exists already (anyone can create it beforehand, `createSigner` is permissionless).

`SafeLeanSphincsSharedSigner` is the passkey module's answer, ported: a single contract, deployed once, that is the
owner of every such Safe and reads the key of the Safe that calls it from that Safe's storage, which validation may
read. The Safe writes the key in its `setup`, with a `DELEGATECALL` to `configure`:

```solidity
address[] memory owners = new address[](1);
owners[0] = address(sharedSigner);
safe.setup(owners, 1, address(sharedSigner), abi.encodeCall(sharedSigner.configure, (signer)), ...);
// with an ERC-4337 module to enable as well: `to` is MultiSend, and `configure` one of its DELEGATECALLs
```

- The configuration takes three storage slots of the Safe, at `SIGNER_SLOT`: `publicSeed`, `root` and `verifiers`.
- A shared signer stands for one key in a Safe. More leanSPHINCS owners are signers of the factory, or other
  instances of the shared signer (each has its own slots).
- `configure` can be called again, by a Safe transaction that `DELEGATECALL`s it, to rotate the key: a key must not
  sign more than its limit (below).
- It is tested through the EntryPoint v0.7 with the Safe4337Module v0.3.0, and against the Voltaire bundler, which
  accepts the user operation that creates a Safe 1.5.0 owned by it (`test/bundler/run.sh`).

### The precompile (presumed)

A signature is first checked with the precompile, if one is configured, and then, if the precompile does not accept,
with the fallback verifier contract, if one is configured. A signer that names both verifies today through the
fallback and starts to use the precompile, at the same address, on the day the chain enables it. An invalid signature
is checked by both: an absent precompile and one that rejects look the same.

> [!WARNING]
> **A signer that names a precompile that does not exist yet is refused by ERC-4337 bundlers**, fallback verifier
> or not: its validation calls an address without code, which the validation rules forbid (ERC-7562, OP-041). The
> Voltaire bundler answers `illegal call to undeployed contract` (`test/bundler/run.sh` checks it). Such a signer works in Safe transactions, and through the EntryPoint itself,
> but not through a bundler that enforces the rules, until the precompile exists or bundlers know its address as
> one. For use with ERC-4337 today, configure the fallback verifier alone.

> [!IMPORTANT]
> **No leanSPHINCS precompile is specified yet: its interface here is a presumption**, written in one place,
> `LeanSphincsLib.precompileInput`. It is the `LEANSPHINCS_VERIFIER` of
> [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) (frame transactions), whose input is `key || msg || signature`,
> presuming that the EIP is the one that changes to match this scheme:
>
> | Presumed of EIP-8141                  | Its draft today                                   | Here                                                     |
> | ------------------------------------- | ------------------------------------------------- | -------------------------------------------------------- |
> | the parameters of ethereum/lean-sphincs | key 32 bytes, message 32, signature 7740          | key 36 (`publicSeed \|\| root`), message 36, signature 5646 |
> | a 36-byte message ([lean-sphincs#63](https://github.com/ethereum/lean-sphincs/issues/63)) | a 32-byte signature hash | `hash \|\| MESSAGE_DOMAIN`                                 |
> | contracts can call the verifier       | "claim-only": a `STATICCALL` to it fails          | a `STATICCALL` with the 5718-byte input, no selector      |
> | it returns the 32-byte word `1` if valid | no return data is specified                    | anything else, or nothing, does not accept               |
>
> No precompile address is presumed: it is a parameter of each signer (the draft's `0x81a3` is a provisional devnet
> assignment). If what is published differs, a signer that names the precompile keeps working through its fallback
> verifier but never uses the precompile, and `precompileInput` has to change (which gives a new singleton, factory
> and signer addresses). **A signer with a precompile and no fallback verifier is unusable until the precompile
> exists with exactly this interface**, and a precompile address is only safe to name if nothing else can come to
> live there on the chains the signer is used on.

### What is signed

leanSPHINCS signs messages of exactly 36 bytes, 4 more than the hash a Safe asks its owners to sign. The signer
verifies the signature over

```
hash (32 bytes) || MESSAGE_DOMAIN (4 bytes)        MESSAGE_DOMAIN = bytes4(keccak256("SafeLeanSphincsSigner")) = 0x2ee407d5
```

so a signature made for a Safe signer is not a valid signature of the same key over a 36-byte message of another
protocol. The Safe's hash already commits to the chain and to the Safe.

> [!NOTE]
> **The message is a 256-bit hash, not a 288-bit one.** leanSPHINCS takes 36-byte messages so that the message can
> be a 288-bit hash of what is signed, whose collision resistance (144 bits) matches the scheme's 143-bit security
> ([ethereum/lean-sphincs#63](https://github.com/ethereum/lean-sphincs/issues/63)). ERC-1271 hands a signer only the
> Safe's 32-byte Keccak-256 hash, and the 4 bytes added here are a constant, so they add no collision resistance: an
> attacker who can choose what the key signs is bounded by the collisions of that hash, 128 bits, as for every other
> owner of a Safe. Forging a signature for a hash the key has not signed remains at the scheme's level. Closing the
> gap would take a 36-byte hash from the account itself, which neither the Safe nor ERC-1271 provides.

### Limits of a key

A leanSPHINCS key is stateless but must not sign more than 340,000 messages (the *standard* profile) or 32,610,000
(the *automated* profile, with slower key generation and signing); the profile changes the public key. See the
[upstream parameters](https://github.com/ethereum/lean-sphincs#parameters).

## Gas

Measured by `test/GasBenchmarking.t.sol` (`forge test --match-contract GasBenchmarking -vv`), warm accounts,
execution only:

| Call                                                                     | Gas     |
| ------------------------------------------------------------------------ | ------- |
| `LeanSphincs.verify` (upstream bound)                                    | ≤ 82,988 |
| `isValidSignature(bytes32,bytes)` on a signer proxy, fallback verifier   | 85,866  |
| the same on the shared signer                                            | 87,018  |
| `createSigner`                                                           | 98,104  |
| `Safe.execTransaction` (Safe 1.5.0, one leanSPHINCS owner, ETH transfer) | 174,935 |

The calldata of the 5646-byte signature costs far more than its verification: about 90,000 gas at 16 gas a byte,
and more under a calldata floor price.

## The verifier

`contracts/verifiers/LeanSphincs.sol` is `evm/src/LeanSphincs.sol` of
[ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) at commit
`514b9d765aa0231e5d645fab014c06ebc7451e11`, byte for byte (SHA-256
`b81c98d5bfe1ce778a52485ce62ae4b9b3b777c2780b799d34b3892286e5fa32`, the `verifier_sha256` of upstream's `evm/gas.json`).
`foundry.toml` uses upstream's compiler settings (solc 0.8.39, IR pipeline, 1,000,000 optimizer runs, Cancun), so it
builds to the bytecode upstream measures. It is generated code under `MIT OR Apache-2.0`: do not edit it, replace it.

## Development

Requires [Foundry](https://getfoundry.sh).

```sh
git submodule update --init   # forge-std
forge test -vv
```

### Deployment

`script/Deploy.s.sol` deploys the verifier, the signer factory (which creates the singleton) and the shared signer,
each with CREATE2 through the deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), so
that their addresses are the same on every chain. A contract that is already at its address on the chain is skipped:
the script can be run again. The values it takes are described in [`.env.example`](.env.example):

```sh
cp .env.example .env    # and fill it in
source .env
forge script script/Deploy.s.sol --rpc-url $RPC_URL                                          # a dry run: the addresses
forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast \
    --verify --etherscan-api-key $ETHERSCAN_API_KEY
```

With the zero salt and this build (the compiler settings of `foundry.toml`):

| Contract                         | Address                                      |
| -------------------------------- | -------------------------------------------- |
| `LeanSphincs`                    | `0x315d9f3663Cd6780e12e0bB9E833A389BF3a29Ec` |
| `SafeLeanSphincsSignerFactory`   | `0xbF3bf2383a2bdc855fC8D46aFA67A43f18AC8291` |
| `SafeLeanSphincsSignerSingleton` | `0xeA8b7f69A35FD9FbBC4f5daBe9bF52198313a6ab` |
| `SafeLeanSphincsSharedSigner`    | `0xBB849d3140AA6e922a8982454244fC3dC92557da` |

The addresses change with any change of the contracts or of the compiler settings: the dry run prints the current ones.

### Tests

The suite follows the one of the passkey module, in Foundry:

| Tests                                             | What                                                                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `test/SafeLeanSphincsSigner.t.sol`                | The factory, the signer proxy, both ERC-1271 entry points, misbehaving verifiers, the presumed precompile.   |
| `test/SafeLeanSphincsSharedSigner.t.sol`          | The shared signer: its configuration in the Safe's storage, `configure`, verification.                       |
| `test/libraries/LeanSphincsLib.t.sol`             | The library: every configuration of the verifiers, the input of the precompile.                              |
| `test/4337/Safe4337Module.t.sol`                  | User operations of new and existing Safes, through the EntryPoint, for both kinds of signer.                 |
| `test/userstories/*.t.sol`                        | Creating a key, creating a Safe, Safe transactions, user operations, a paymaster, rotating the owner, the deterministic addresses of signers and Safes, offchain verification. |
| `test/GasBenchmarking.t.sol`                      | The gas of creating a signer, of verifying, of a Safe transaction and of user operations.                    |
| `test/LeanSphincsSigner.t.sol`                    | The signer of the tests itself, against the reference verifier.                                              |

**The tests sign in Solidity.** `test/utils/LeanSphincsSigner.sol` is a leanSPHINCS signer that runs in the test
EVM, the counterpart of the passkey module's WebAuthn shim, so that a test signs whatever hash it comes to (some 45
million gas a signature, which is nothing but a measure of the work: some 80 ms, and no chain is involved). Its
signatures are leanSPHINCS signatures, accepted by the reference verifier; its keys are not the reference signer's
for the same seed (it derives its secrets with Keccak-256 and keeps 2^5 leaves of the top tree). It is for tests only.

**The other contracts are official builds.** The Safe 1.5.0 contracts, the EntryPoint v0.7, the Safe4337Module
v0.3.0 and the `VerifyingPaymaster` sample are deployed from the creation code of their npm packages
(`test/fixtures/safe-1.5.0.json` from `@safe-global/safe-smart-account@1.5.0`, `test/fixtures/erc4337.json` from
`@account-abstraction/contracts@0.7.0` and `@safe-global/safe-4337@0.3.0`), so the tests do not depend on how those
sources compile with this project's compiler settings.

### Tests against a local bundler

The Foundry tests run user operations through the EntryPoint, which does not check the validation rules that
bundlers enforce (ERC-7562: the opcodes and the storage that the validation of a user operation may use). As the
passkey module does with a local bundler, `test/bundler/run.sh` checks those, with the
[Voltaire](https://github.com/candidelabs/voltaire) bundler (v3.1.3, not in its `--unsafe` mode) on a local geth
chain, both in Docker:

```sh
test/bundler/run.sh     # needs Docker, Foundry, curl and python3
```

It deploys the contracts, has `test/bundler/UserOp.s.sol` sign each user operation (with the signer of the tests),
sends it to the bundler with `eth_sendUserOperation`, and waits for its receipt:

| Scenario                   | User operation                                                                        | Bundler  |
| -------------------------- | ------------------------------------------------------------------------------------- | -------- |
| `signer-new-safe`          | creates a Safe owned by a signer of the factory that exists already                   | includes |
| `signer-existing-safe`     | the next operation of that Safe                                                        | includes |
| `shared-signer-new-safe`   | creates a Safe owned by the shared signer, nothing existing before                     | includes |
| `signer-not-deployed`      | creates a Safe owned by a signer of the factory that does not exist                    | refuses  |
| `signer-absent-precompile` | creates a Safe owned by a signer that names a precompile that does not exist           | refuses  |

The bundler prices the calldata of a user operation at the floor of EIP-7623, which a 5646-byte signature makes the
larger part of its cost: it asks for a `preVerificationGas` of at least 210,102 for the smallest of these operations
(the scenarios set 400,000). The chain is `ethereum/client-go:stable`, whatever geth is current, not a pinned
version; the image of the bundler is built for `linux/amd64`.

### Signing

`script/sign.py` signs a 32-byte hash for a signer with upstream's Python reference signer (`script/sphincs.py`,
unchanged). It is for tests: it is not constant time and takes the secret seed on the command line.

```sh
pip install pycryptodome      # optional: seconds instead of minutes
python3 script/sign.py --seed 0x<32 bytes>                        # the public key: publicSeed and root
python3 script/sign.py --seed 0x<32 bytes> --hash 0x<32 bytes>    # and a signature of the hash
```

Two fixtures in `test/fixtures` are made with it, with the seed `0x5a…5a`, so that some tests verify signatures of
the reference signer: `message.json` signs `keccak256("Safe leanSPHINCS signer test message")` and
`safeTransaction.json` the hash of a Safe transaction (the test prints the hash to sign if the fixture is stale).

## Not included

Relative to the passkey module: no Hardhat / TypeScript tooling (the tests are Foundry's, and a shell script for the
local bundler).

## Acknowledgements

- **[lean-sphincs](https://github.com/ethereum/lean-sphincs)**, of the Ethereum Foundation: the leanSPHINCS scheme and its Solidity verifier.
- **The [Safe passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey)**, of Safe: the signer proxy, singleton, factory and shared signer that these contracts follow.

## License

The signer contracts derive from the Safe passkey module and are `LGPL-3.0-only`. The verifier and the reference
signer are upstream's, `MIT OR Apache-2.0`.
