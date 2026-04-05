defmodule Federation do
  @moduledoc """
  Cryptographic primitives for threshold-signed distributed systems.

  This package provides:

  - **ThresholdSigner** - FROST two-round threshold signing with ROAST robustness
  - **Session** - FROST/ROAST signing session state machine
  - **Frost** - Rust NIF for EC point operations, Lagrange coefficients, and signing
  - **MuSig2** - BIP-327 two-party Schnorr multisig
  - **DKG.Protocol** - Pure FROST DKG polynomial and commitment math (used by offline keygen)
  - **DKG.Math** - Secp256k1 scalar field arithmetic
  - **Events** - Event structs for signing lifecycle
  - **PubSub** - Registry-based event publish/subscribe
  - **Store** - Persistence behaviour (host app implements)
  - **Transport** - Network transport behaviour (host app implements)
  - **Supervisor** - `rest_for_one` supervisor for signing processes

  ## Usage

      Hydra.Supervisor.start_link(
        signer_id: my_id,
        n: 3,
        t: 2,
        transport: MyApp.Transport,
        store: MyApp.Store
      )

      Hydra.PubSub.subscribe(Hydra.PubSub, :signing)
  """
end
