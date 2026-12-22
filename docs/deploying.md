# Deploying on Starknet

How to put these contracts on Starknet Sepolia or mainnet. There are two parts, and you can do
either one alone:

1. **The registry** holds the certificate and circuit roots that zkPassport publishes. Someone has
   to keep it up to date.
2. **The credentials contracts** check passport proofs against a registry and issue credentials.

> The contracts are not audited. Do not protect anything of value with them yet.

## Who you have to trust

A registry decides which passports and which proof circuits are genuine. Whoever can write to it can
make a fake passport pass, so anyone relying on a credential trusts these accounts:

| Role | On | Can do |
| --- | --- | --- |
| Admin | registry | Change the registry's settings, its oracle and its guardian, point at another registry, pause and unpause |
| Oracle | registry | Publish and revoke roots, change how long a root stays valid |
| Guardian | registry | Pause, nothing else. Optional: `0x0` for none |
| Admin | credentials | Pause new credentials, change the domain, and choose the evaluator for new policies. On the evaluator: add verifiers, change the registry and the OPRF key |
| Policy owner | one policy | Whatever the policy allowed when it was created |

Use different accounts for them. The admins are best as multisigs. The oracle signs from a scheduled
job, so its key is the most exposed. An admin address cannot be recovered if it is wrong; the script
refuses one where nothing is deployed.

**Using someone else's registry** is fine if you trust its admin and oracle.
[`check-registry.mjs`](#4-check-it) shows who they are and whether the roots match zkPassport's.

## Before you start

- **Tools:** Node 20 or newer, and [Scarb and Starknet Foundry](https://foundry-rs.github.io/starknet-foundry/getting-started/installation.html)
  at the versions in `.tool-versions`.
- **An account** known to `sncast`, with STRK for fees. It pays for everything and needs no role. If you
  have none, [create one](#creating-an-account) first.
- **A Starknet node** and **an Ethereum node.** Starknet mainnet goes with Ethereum mainnet, Starknet
  Sepolia with Ethereum Sepolia. Declaring the verifier sends a request of several megabytes, which
  some public nodes refuse. On Sepolia these free ones worked for us:
  `https://api.zan.top/public/starknet-sepolia/rpc/v0_10` and
  `https://ethereum-sepolia-rpc.publicnode.com`.

```sh
git clone https://github.com/Provable-Games/zkpassport-starknet && cd zkpassport-starknet
export STARKNET_RPC_URL=…
export ETHEREUM_RPC_URL=…
export SNCAST_ACCOUNT=…   # the account's name in sncast
export SNCAST_ADDRESS=…   # its address
```

What it cost on Sepolia on 2026-12-22, at 18.8 gwei-fri per unit of L2 gas:

| Step | STRK |
| --- | --- |
| Declare the two registry classes | 20.2 |
| Declare the four credentials classes | 164.6 |
| Deploy and connect everything | under 1 |
| Publish one root | about 0.14 |

A class is declared once per network. If someone has already declared the same build, the script uses
theirs and you pay nothing for it. `sncast` asks for up to half more than its estimate, so hold more
than these amounts.

On Sepolia our build is already declared, so with an unchanged checkout the whole setup costs under
1 STRK.

### Creating an account

On Starknet an account is itself a contract, so you create its key, send STRK to its address, and then
deploy it. For Sepolia:

1. Create it. The class is OpenZeppelin's `AccountUpgradeable` (v3), already declared on Sepolia and
   mainnet. `sncast`'s default is an older class, from which checking a proof costs about four times
   as much.

   ```sh
   sncast account create --name my-deployer --network sepolia --type open-zeppelin \
     --class-hash 0x01d1777db36cdd06dd62cfde77b1b6ae06412af95d57a13dc40ac77b8a702381
   ```

   It prints the account's address.

2. Get test STRK for that address from the [Starknet faucet](https://faucet.starknet.io). It gives 100
   STRK a day, which is plenty here, or 3,000 if you connect GitHub (checked on 2026-12-22). You need
   that only to declare changed contracts.

3. Deploy the account, and check what it holds (in fri: 1 STRK is 10^18):

   ```sh
   sncast account deploy --name my-deployer --network sepolia
   sncast --account my-deployer get balance --network sepolia
   ```

Then set `SNCAST_ACCOUNT=my-deployer` and `SNCAST_ADDRESS` to its address. For a first try you can use
that address for every role in the config.

`sncast` keeps the key unencrypted in `~/.starknet_accounts/starknet_open_zeppelin_accounts.json`. That
is fine for Sepolia. For mainnet the steps are the same with `--network mainnet` and real STRK, but use
a [keystore or a Ledger](https://foundry-rs.github.io/starknet-foundry/starknet/account.html) for the
key, and give the admin roles to other accounts.

## 1. Write a config

Copy `scripts/deploy/config.example.json` and fill it in. For a registry alone:

```json
{
  "network": "sepolia",
  "registry": { "admin": "0x…", "oracle": "0x…", "guardian": "0x…" }
}
```

To use a registry that exists, replace `registry` with `"rootRegistry": "0x…"`.

The `credentials` section:

| Key | Meaning |
| --- | --- |
| `admin` | Admin of the credentials contract and the evaluator |
| `domain` | The domain your site requests proofs from. A proof made for another domain is refused |
| `devMode` | `true` accepts zkPassport's mock passports. For tests only: the script refuses it on mainnet. It cannot be changed later |
| `uniqueIdentifierType` | `1`, salted, as zkPassport uses on its other chains. `0`, unsalted, is what their mock passports have. It cannot be changed later |
| `oprfPkHash` | Hash of the key behind salted identifiers. The example has zkPassport's (`DEFAULT_OPRF_PUB_KEY_HASH` in `@zkpassport/utils`); check it is still current |

The `policy` section creates a first policy, owned by the account that signs. Leave it out if another
account should own it; that account can call `create_policy` itself.

| Key | Meaning |
| --- | --- |
| `salt` | Any number. With the owner's address it makes the policy's id |
| `minAge` | `0` for no minimum |
| `verificationMethods` | `[1]` accepts a passport or ID card chip, the only method checked today |
| `credentialDays` | How long a credential lasts, up to ten years |
| `metadataUrl` | Where the policy is described |
| `enforceUniqueness` | One wallet per passport. Cannot be changed later |
| `ownerIssuable`, `ownerBannable`, `ownerEditable` | Whether the owner can issue without a proof, ban wallets, or change the policy. Cannot be changed later |

## 2. Deploy

```sh
node scripts/deploy/deploy.mjs my-config.json my-deployment.json
```

The script copies zkPassport's registry settings (tree height, validation mode and validity window)
from Ethereum. It saves each address to `my-deployment.json` as it goes. If it stops, run the same
command again and it carries on. Keep that file: the other scripts read it.

Two calls, `add_registry` and `set_verifier`, belong to the admins. If the signing account is not the
admin, the script prints them for the admin to send. Run it again afterwards to confirm that nothing
is left.

## 3. Publish the roots

As the oracle (`SNCAST_ACCOUNT` set to the oracle's account):

```sh
node scripts/deploy/sync-roots.mjs my-deployment.json
```

This starts an empty registry from zkPassport's latest roots. After that it copies whatever they have
published or revoked since. It sends nothing when there is nothing new.

**Keep it running.** Until a new root is copied, proofs that use it are refused, and a root revoked on
Ethereum is still accepted here. Run this at least once a day.

### From your own job

If you already publish roots to other chains, add one call per new root to `certificateRegistry` or
`circuitRegistry`:

```
update_root(new_root: u256, current_root: u256, timestamp: u64, leaves: u64, cid: u256)
```

The arguments are those of `updateRoot` on Ethereum.

- `current_root` must be the registry's latest root, or `0` for the first. This stops two jobs from
  writing over each other.
- `timestamp` is when the root became valid, in seconds. It must be later than the previous root's.
- A `u256` is sent as two felts, the low 128 bits first.
- `update_root_with_metadata` takes three more `u256` values. `batch_update_roots` writes several
  past roots at once.
- `set_revocation_status(root, revoked)` revokes a root.

## 4. Check it

```sh
node scripts/deploy/check-registry.mjs my-deployment.json
```

It compares the settings, the latest roots, and the dates and revocation of every root held with
zkPassport's registry on Ethereum, and shows who the admins and oracles are. It only reads, so it
needs no account. It exits with an error when something differs, so it also works as a scheduled
monitor. To check someone else's registry, give it a file with just `network` and `rootRegistry`.

## 5. Issue a credential

A player's proof has to be wrapped before the contract can check it; `services/prover` does that and
its README has the request format. Anyone can then submit the result with
`issue(policy_id, proof_data)`.

Submit from an account whose class was built with Sierra 1.7 or newer, like the one above. The same
call costs about 223M L2 gas (4.2 STRK) from one of those and 865M (16.3 STRK) from an older one; the
[README](../README.md) explains why. A refused proof still costs gas, so simulate the call first.

On Sepolia, `services/prover/scripts/sdk-e2e/README.md` describes a full test with zkPassport's mock
passport. zkPassport's app cannot make proofs for Starknet until
[its SDK supports the chain](https://github.com/zkpassport/zkpassport-packages/pull/596).

## Before mainnet

- Have the contracts audited.
- Do the whole thing on Sepolia first, with the same roles.
- Set `devMode` to `false`, `uniqueIdentifierType` to `1`, and check `oprfPkHash`.
- Run the sync and the check on a schedule, with an alert when either fails.
- A verifier handles one circuit: `outer_count_5`, which is an age check plus the wallet. When
  zkPassport releases new circuits, generate a new verifier (see Regenerating in the README) and have
  the admin call `set_verifier`.
