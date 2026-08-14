defmodule Hydra.MuSig2 do
  # credo:disable-for-this-file Credo.Check.Refactor.FunctionArity

  @moduledoc """
  BIP-327 MuSig2 cooperative signing.

  Two-party Schnorr multisignature for Taproot key-path spends.
  Delegates to Hydra.NIF for all NIF calls.

  ## Discrete Steps

  For protocols that exchange nonces before signing (e.g. interactive
  cooperative claims), use the two-step flow:

    1. `create_nonce/6`: generate and send our public nonce
    2. `partial_sign/8`: once the counterparty nonce arrives, produce a partial signature

  Both calls use the same deterministic inputs so the nonce is recreated
  internally; no secret nonce state needs to be persisted between steps.

  **CRITICAL: `nonce_seed` must be fresh, random, and unique per signing
  session.** The nonce is deterministic given the inputs — reusing a
  `(nonce_seed, message)` pair across two sessions with different
  counterparty nonces is the classic two-signatures-one-nonce private
  key extraction. Generate the seed with `:crypto.strong_rand_bytes/1`
  at session start and never reuse it.

  ## One-Shot

  When the counterparty nonce is already available, `create_and_sign/8`
  combines both steps in a single call.
  """

  # --- Discrete Steps ---

  @doc """
  Generate a MuSig2 public nonce for round 1.

  Returns `{:ok, pub_nonce}` where `pub_nonce` is 66 bytes.
  The caller must remember all inputs to pass identical values to `partial_sign/8`.
  """
  @spec create_nonce(binary(), binary(), binary(), non_neg_integer(), binary(), binary()) ::
          {:ok, binary()} | {:error, atom()}
  def create_nonce(pubkey_a, pubkey_b, seckey, our_index, message, nonce_seed) do
    Hydra.NIF.musig2_create_nonce(pubkey_a, pubkey_b, seckey, our_index, message, nonce_seed)
  end

  @doc """
  Produce a MuSig2 partial signature given the counterparty's public nonce.

  Recreates the same deterministic nonce from identical inputs, then signs.
  Returns `{:ok, partial_sig}` where `partial_sig` is 32 bytes.
  """
  @spec partial_sign(
          binary(),
          binary(),
          binary(),
          non_neg_integer(),
          non_neg_integer(),
          binary(),
          binary(),
          binary()
        ) :: {:ok, binary()} | {:error, atom()}
  def partial_sign(pk_a, pk_b, sk, our_idx, cp_idx, cp_nonce, msg, seed) do
    Hydra.NIF.musig2_partial_sign(pk_a, pk_b, sk, our_idx, cp_idx, cp_nonce, msg, seed)
  end

  # --- One-Shot ---

  @doc """
  Create a MuSig2 signing session and produce a partial signature in one call.

  Returns `{:ok, {our_pub_nonce, partial_signature}}` where
  `our_pub_nonce` is 66 bytes and `partial_signature` is 32 bytes.
  """
  @spec create_and_sign(
          binary(),
          binary(),
          binary(),
          non_neg_integer(),
          non_neg_integer(),
          binary(),
          binary(),
          binary()
        ) :: {:ok, {binary(), binary()}} | {:error, atom()}
  def create_and_sign(pk_a, pk_b, sk, our_idx, cp_idx, cp_nonce, msg, seed) do
    Hydra.NIF.musig2_create_and_sign(pk_a, pk_b, sk, our_idx, cp_idx, cp_nonce, msg, seed)
  end

  # --- Key Aggregation ---

  @doc """
  Aggregate two compressed public keys into a MuSig2 x-only public key (32 bytes).
  """
  @spec aggregate_pubkeys(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def aggregate_pubkeys(pubkey_a, pubkey_b) do
    Hydra.NIF.musig2_aggregate_pubkeys(pubkey_a, pubkey_b)
  end

  # --- Threshold Signing ---

  @doc """
  Decompose a MuSig2 session for threshold signing.

  Implements BIP-327 key aggregation, nonce generation, nonce aggregation,
  and challenge computation. The secret key never enters this function:
  the coordinator holds the ephemeral nonce scalar, and the federation
  computes `challenge * secret_key` via threshold scalar multiplication.

  `signer_pubkey` (33 bytes, compressed) is mixed into nonce derivation
  per BIP-327 to bind the nonce to the signer's identity.

  Returns `{:ok, {pub_nonce, nonce_scalar, effective_challenge}}` where all
  values are binaries (66, 32, 32 bytes respectively).

  The final partial signature is: `s = nonce_scalar + scalar_mul_mod(effective_challenge, secret_key)`.
  """
  @spec prepare_threshold_sign(
          binary(),
          binary(),
          non_neg_integer(),
          binary(),
          binary(),
          binary(),
          binary()
        ) :: {:ok, {binary(), binary(), binary()}} | {:error, atom()}
  def prepare_threshold_sign(pk_a, pk_b, our_index, cp_nonce, message, seed, signer_pk) do
    Hydra.NIF.musig2_prepare_threshold_sign(
      pk_a,
      pk_b,
      our_index,
      cp_nonce,
      message,
      seed,
      signer_pk
    )
  end
end
