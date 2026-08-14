# Hydra

```
⠄⠄⣴⣶⣤⡤⠦⣤⣀⣤⠆⠄⠄⠄⠄⠄⣈⣭⣭⣿⣶⣿⣦⣼⣆⠄⠄⠄⠄⠄⠄⠄⠄
⠄⠄⠄⠉⠻⢿⣿⠿⣿⣿⣶⣦⠤⠄⡠⢾⣿⣿⡿⠋⠉⠉⠻⣿⣿⡛⣦⠄⠄⠄⠄⠄⠄
⠄⠄⠄⠄⠄⠈⠄⠄⠄⠈⢿⣿⣟⠦⠄⣾⣿⣿⣷⠄⠄⠄⠄⠻⠿⢿⣿⣧⣄⠄⠄⠄⠄
⠄⠄⠄⠄⠄⠄⠄⠄⠄⠄⣸⣿⣿⢧⠄⢻⠻⣿⣿⣷⣄⣀⠄⠢⣀⡀⠈⠙⠿⠄⠄⠄⠄
⠄⠄⢀⠄⠄⠄⠄⠄⠄⢠⣿⣿⣿⠈⠄⠄⠡⠌⣻⣿⣿⣿⣿⣿⣿⣿⣛⣳⣤⣀⣀⠄⠄
⠄⠄⢠⣧⣶⣥⡤⢄⠄⣸⣿⣿⠘⠄⠄⢀⣴⣿⣿⡿⠛⣿⣿⣧⠈⢿⠿⠟⠛⠻⠿⠄⠄
⠄⣰⣿⣿⠛⠻⣿⣿⡦⢹⣿⣷⠄⠄⠄⢊⣿⣿⡏⠄⠄⢸⣿⣿⡇⠄⢀⣠⣄⣾⠄⠄⠄
⣠⣿⠿⠛⠄⢀⣿⣿⣷⠘⢿⣿⣦⡀⠄⢸⢿⣿⣿⣄⠄⣸⣿⣿⡇⣪⣿⡿⠿⣿⣷⡄⠄
⠙⠃⠄⠄⠄⣼⣿⡟⠌⠄⠈⠻⣿⣿⣦⣌⡇⠻⣿⣿⣷⣿⣿⣿⠐⣿⣿⡇⠄⠛⠻⢷⣄
⠄⠄⠄⠄⠄⢻⣿⣿⣄⠄⠄⠄⠈⠻⣿⣿⣿⣷⣿⣿⣿⣿⣿⡟⠄⠫⢿⣿⡆⠄⠄⠄⠁
⠄⠄⠄⠄⠄⠄⠻⣿⣿⣿⣿⣶⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⡟⢀⣀⣤⣾⡿⠃⠄⠄⠄⠄
```

Cryptographic primitives for threshold-signed distributed systems.

Source: [github.com/sovereign-maxi/hydra](https://github.com/sovereign-maxi/hydra)

## Installation

Add `hydra` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:hydra, path: "../hydra"}
  ]
end
```

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                               hydra                             │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │   Session    │  │ThresholdSign │  │     DKG.Protocol     │   │
│  │ (FROST sigs) │  │(ROAST signing│  │  (polynomial math)   │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
│                                                                 │
│  Rust NIFs (via Hydra.NIF):                                     │
│  ┌──────────────┐  ┌──────────────┐                             │
│  │    Frost     │  │    MuSig2    │                             │
│  │ (threshold)  │  │  (2-party)   │                             │
│  └──────────────┘  └──────────────┘                             │
│                                                                 │
│  ┌──────────────┐                                               │
│  │    PubSub    │  Registry-based events                        │
│  └──────────────┘                                               │
│                                                                 │
│  Behaviours (host app implements):                              │
│  ┌──────────────┐  ┌──────────────┐                             │
│  │    Store     │  │  Transport   │                             │
│  │(persistence) │  │  (network)   │                             │
│  └──────────────┘  └──────────────┘                             │
└─────────────────────────────────────────────────────────────────┘
```

## Modules

| Module | Purpose |
|--------|---------|
| `Hydra.DKG.Protocol` | FROST DKG polynomial math: polynomial generation, commitment computation, share evaluation, key aggregation. Used by offline keygen, not at runtime. |
| `Hydra.DKG.Math` | secp256k1 scalar field arithmetic, curve constants, and pure Elixir EC point operations |
| `Hydra.ThresholdSigner` | FROST two-round threshold signing GenServer with ROAST robustness |
| `Hydra.Frost` | Rust NIF bindings for EC operations: point_mul, point_add, lagrange_coefficient, scalar ops, FROST keygen/sign/aggregate/verify |
| `Hydra.MuSig2` | BIP-327 MuSig2 two-party Schnorr multisignature for Taproot key-path spends |
| `Hydra.Session` | FROST/ROAST signing session state machine |
| `Hydra.Events` | Event structs for signing session lifecycle |
| `Hydra.PubSub` | Registry-based event publish/subscribe |
| `Hydra.Supervisor` | `rest_for_one` supervisor for ThresholdSigner and PubSub |
| `Hydra.Store` | Persistence behaviour (host app implements) |
| `Hydra.Transport` | Network transport behaviour (host app implements) |

## Usage

### DKG Protocol

Pure functions for FROST Distributed Key Generation (used by offline keygen scripts, not at runtime):

```elixir
alias Hydra.DKG.Protocol

# Generate secret polynomial
polynomial = Protocol.generate_polynomial(2)  # degree 2

# Compute Pedersen commitments
commitments = Protocol.compute_commitments(polynomial)

# Evaluate shares for each signer
share_1 = Protocol.evaluate_at(polynomial, 1)
share_2 = Protocol.evaluate_at(polynomial, 2)

# Verify received shares against commitments
true = Protocol.verify_share(share_1, 1, commitments)

# Aggregate shares from all signers
aggregated = Protocol.aggregate_shares([share_from_g1, share_from_g2])

# Compute federation public key
federation_key = Protocol.compute_federation_key(first_commitments)
```

### FROST Threshold Signing

Real FROST two-round threshold signing producing BIP-340 Taproot-compatible
Schnorr signatures, via the audited ZF FROST Rust library.

```elixir
alias Hydra.Frost

# Generate 2-of-3 key packages (trusted dealer; production uses offline DKG)
{:ok, {group_pubkey, key_packages, pubkey_package}} = Frost.frost_keygen(3, 2)

# Each signer gets their key package
[{1, kp1}, {2, kp2}, {3, kp3}] = key_packages

# Round 1: signers 1 and 2 generate nonces
{:ok, {nonces1, commitments1}} = Frost.frost_round1_commit(kp1)
{:ok, {nonces2, commitments2}} = Frost.frost_round1_commit(kp2)

commitments_list = [{1, commitments1}, {2, commitments2}]

# Round 2: each signer produces a partial signature
message = "transaction data"
{:ok, partial1} = Frost.frost_round2_sign(kp1, nonces1, message, commitments_list)
{:ok, partial2} = Frost.frost_round2_sign(kp2, nonces2, message, commitments_list)

# Aggregate into a 64-byte BIP-340 Schnorr signature
{:ok, signature} = Frost.frost_aggregate(
  message,
  commitments_list,
  [{1, partial1}, {2, partial2}],
  pubkey_package
)

# Verify; indistinguishable from a single-sig Taproot key-path spend
:ok = Frost.frost_verify_signature(message, signature, pubkey_package)
```

Via the `ThresholdSigner` GenServer (production usage):

```elixir
# Load FROST keys into the signer
ThresholdSigner.set_frost_keys(my_key_package, pubkey_package, my_index)

# Sign; handles nonce exchange, partial collection, and aggregation
{:ok, signature} = ThresholdSigner.sign("message to sign")
```

### MuSig2 Two-Party Signing

BIP-327 MuSig2 cooperative Schnorr multisignature for Taproot key-path spends.
Two parties aggregate keys and co-sign a message, producing a signature
indistinguishable from a single-key Taproot spend.

```elixir
alias Hydra.MuSig2

# Key aggregation: combine two compressed pubkeys into x-only aggregate
{:ok, aggregate_pubkey} = MuSig2.aggregate_pubkeys(our_pubkey, their_pubkey)

# One-shot (when counterparty nonce is already available):
{:ok, {our_pub_nonce, partial_sig}} =
  MuSig2.create_and_sign(
    our_pubkey, their_pubkey, our_seckey,
    0,                    # our index
    1,                    # counterparty index
    their_pub_nonce,      # 66-byte counterparty nonce
    tx_hash,              # 32-byte message
    nonce_seed            # 32-byte random seed
  )

# Two-step (interactive nonce exchange):
# Round 1: generate and send our public nonce
{:ok, our_pub_nonce} =
  MuSig2.create_nonce(our_pubkey, their_pubkey, our_seckey, 0, tx_hash, nonce_seed)

# ... exchange nonces with counterparty ...

# Round 2: sign with counterparty's nonce (same inputs reproduce same nonce)
{:ok, partial_sig} =
  MuSig2.partial_sign(
    our_pubkey, their_pubkey, our_seckey,
    0, 1, their_pub_nonce, tx_hash, nonce_seed
  )
```

### Signing Sessions

```elixir
alias Hydra.Session

# Create a FROST signing session
session = Session.new("session-1", "message-to-sign", 2, "coordinator-1")
session.phase  # :collecting_nonces

# Collect nonce commitments (threshold transitions to next phase)
session = Session.add_nonce(session, "signer-1", nonce_commitment_1)
session = Session.add_nonce(session, "signer-2", nonce_commitment_2)
session.phase  # :collecting_partials

# Collect partial signatures
session = Session.add_partial(session, "signer-1", partial_sig_1)
session = Session.add_partial(session, "signer-2", partial_sig_2)
session.phase  # :complete

# Timeout and ROAST retry
Session.timed_out?(session)   # false (30s default)
Session.retriable?(session)   # true (max 3 retries)
retried = Session.retry(session, "new-coordinator")
```

### PubSub

Registry-based event publish/subscribe:

```elixir
alias Hydra.PubSub

# Subscribe to topics
PubSub.subscribe(Hydra.PubSub, :signing)

# Publish events
PubSub.publish(Hydra.PubSub, :signing, event)

# Events arrive as messages in handle_info:
def handle_info({Hydra.PubSub, :signing, event}, state) do
  # Handle signing event
end
```

## Behaviours

### Store

The host app implements persistence:

```elixir
defmodule MyApp.HydraStore do
  @behaviour Hydra.Store

  @impl Hydra.Store
  def store_key_share(signer_id, encrypted_share), do: ...
  def load_key_share(signer_id), do: ...
  def delete_key_share(signer_id), do: ...
end
```

### Transport

The host app implements network communication:

```elixir
defmodule MyApp.HydraTransport do
  @behaviour Hydra.Transport

  @impl Hydra.Transport
  def send_message(signer_id, message_type, payload), do: ...
  def broadcast(message_type, payload), do: ...
  def connected_peers, do: ...
end
```

## Architecture

Hydra provides cryptographic primitives only; no orchestration, no networking:

* **DKG math**: FROST polynomial generation, Feldman VSS, share evaluation and aggregation (offline keygen only)
* **FROST/ROAST**: two-round threshold signing with robustness via coordinator rotation
* **MuSig2**: BIP-327 two-party Schnorr multisignature for Taproot key-path spends
* **Rust NIF**: secp256k1 crypto via the audited ZF FROST library and `musig2` crate, BIP-340 Taproot-compatible signatures
* **Behaviours for injection**: Store and Transport are implemented by the host app
* **Config via opts**: no `Application.get_env`, all configuration passed as arguments
* **Registry PubSub**: uses Elixir `Registry` (not Phoenix.PubSub) for event delivery

## Development

### Pre-commit Hook

```bash
# Enable pre-commit hooks (format, credo, tests, dialyzer)
git config core.hooksPath hooks
```

### Testing

```bash
# Run all tests
mix test

# Run unit tests only
mix test test/unit/

# Run with coverage
mix coveralls

# Check code style
mix credo --strict
```

## Dependencies

```elixir
defp deps do
  [
    {:jason, "~> 1.4"},
    {:rustler, "~> 0.37"}
  ]
end
```

### Rust Toolchain

The FROST NIF requires a Rust toolchain (1.70+). The native crate at `native/hydra/`
compiles automatically via Rustler during `mix compile`.

Rust dependencies (compiled into the NIF, not runtime):

* `frost-secp256k1-tr-unofficial`: audited ZF FROST library with BIP-340/Taproot support
* `musig2`: BIP-327 MuSig2 two-party Schnorr multisignature
* `secp256k1`: Bitcoin's secp256k1 EC operations (libsecp256k1 bindings)
* `zeroize`: secure memory clearing for key material
* `subtle`: constant-time comparison primitives

## License

MIT. See [LICENSE](LICENSE).
