defmodule Hydra.Frost do
  @moduledoc """
  FROST threshold signing and DKG operations.

  secp256k1 Taproot-compatible (BIP-340) threshold signatures via Rustler NIF.
  Includes DKG utility functions (EC point arithmetic, Feldman VSS, share
  aggregation, Lagrange coefficients) and two-round threshold signing
  (nonce commitment, partial signing, signature aggregation, verification).

  Delegates to Hydra.NIF for all NIF calls.
  """

  # --- DKG Utility Functions ---

  @doc """
  Multiply the secp256k1 generator point G by a 32-byte scalar.

  Returns `{:ok, compressed_point}` where `compressed_point` is 33 bytes.
  """
  @spec scalar_mult_generator(binary()) :: {:ok, binary()} | {:error, atom()}
  def scalar_mult_generator(scalar)
      when is_binary(scalar) and byte_size(scalar) == 32,
      do: Hydra.NIF.scalar_mult_generator(scalar)

  def scalar_mult_generator(_scalar), do: {:error, :invalid_scalar_size}

  @doc """
  Add two compressed EC points (33 bytes each).

  Returns `{:ok, compressed_sum}` where `compressed_sum` is 33 bytes.
  """
  @spec point_add(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def point_add(point_a, point_b)
      when is_binary(point_a) and byte_size(point_a) == 33 and
             is_binary(point_b) and byte_size(point_b) == 33,
      do: Hydra.NIF.point_add(point_a, point_b)

  def point_add(_point_a, _point_b), do: {:error, :invalid_point_size}

  @doc """
  Multiply a compressed EC point (33 bytes) by a scalar (32 bytes).

  Returns `{:ok, compressed_result}` where `compressed_result` is 33 bytes.
  """
  @spec ec_point_mul(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def ec_point_mul(point, scalar)
      when is_binary(point) and byte_size(point) == 33 and
             is_binary(scalar) and byte_size(scalar) == 32,
      do: Hydra.NIF.ec_point_mul(point, scalar)

  def ec_point_mul(_point, _scalar), do: {:error, :invalid_input}

  @doc """
  Compute the group public key from a list of first commitment points.

  Each commitment is a 33-byte compressed point (the a0 coefficient
  commitment from each signer's polynomial).

  Returns `{:ok, group_pubkey}` where `group_pubkey` is 33 bytes.
  """
  @spec dkg_compute_group_pubkey([binary()]) :: {:ok, binary()} | {:error, atom()}
  def dkg_compute_group_pubkey(commitments) when is_list(commitments),
    do: Hydra.NIF.dkg_compute_group_pubkey(commitments)

  def dkg_compute_group_pubkey(_commitments), do: {:error, :invalid_input}

  @doc """
  Verify a Feldman VSS share against the commitment polynomial.

  Checks that `G * share == product(C_i ^ (index ^ i))` for i in 0..t-1.

  ## Arguments

    * `share`: 32-byte secret share scalar
    * `index`: signer index (1-indexed, positive integer)
    * `commitments`: list of 33-byte compressed commitment points

  Returns `:ok` if valid, `{:error, reason}` otherwise.
  """
  @spec dkg_verify_share(binary(), pos_integer(), [binary()]) :: :ok | {:error, atom()}
  def dkg_verify_share(share, index, commitments)
      when is_binary(share) and byte_size(share) == 32 and
             is_integer(index) and index > 0 and
             is_list(commitments),
      do: Hydra.NIF.dkg_verify_share(share, index, commitments)

  def dkg_verify_share(_share, _index, _commitments), do: {:error, :invalid_input}

  @doc """
  Add secret shares modulo the secp256k1 curve order.

  Takes a list of 32-byte share scalars.
  Returns `{:ok, aggregated_share}` where `aggregated_share` is 32 bytes.
  """
  @spec dkg_aggregate_shares([binary()]) :: {:ok, binary()} | {:error, atom()}
  def dkg_aggregate_shares(shares) when is_list(shares),
    do: Hydra.NIF.dkg_aggregate_shares(shares)

  def dkg_aggregate_shares(_shares), do: {:error, :invalid_input}

  @doc """
  Compute the Lagrange coefficient for a signer in the scalar field.

  L_i(0) = product(x_j / (x_j - x_i)) for j != i, all mod curve order.

  ## Arguments

    * `signer_index`: the signer's index (1-indexed)
    * `all_indices`: list of all participant indices

  Returns `{:ok, coefficient}` where `coefficient` is 32 bytes.
  """
  @spec lagrange_coefficient(pos_integer(), [pos_integer()]) ::
          {:ok, binary()} | {:error, atom()}
  def lagrange_coefficient(signer_index, all_indices)
      when is_integer(signer_index) and signer_index > 0 and
             is_list(all_indices),
      do: Hydra.NIF.lagrange_coefficient(signer_index, all_indices)

  def lagrange_coefficient(_signer_index, _all_indices), do: {:error, :invalid_input}

  @doc "Multiplies two scalars modulo the secp256k1 curve order."
  @spec scalar_mul_mod(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def scalar_mul_mod(a, b)
      when is_binary(a) and byte_size(a) == 32 and
             is_binary(b) and byte_size(b) == 32,
      do: Hydra.NIF.scalar_mul_mod(a, b)

  def scalar_mul_mod(_a, _b), do: {:error, :invalid_scalar_size}

  @doc "Adds two scalars modulo the secp256k1 curve order."
  @spec scalar_add_mod(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  def scalar_add_mod(a, b)
      when is_binary(a) and byte_size(a) == 32 and
             is_binary(b) and byte_size(b) == 32,
      do: Hydra.NIF.scalar_add_mod(a, b)

  def scalar_add_mod(_a, _b), do: {:error, :invalid_scalar_size}

  # --- FROST Key Generation ---

  @doc """
  Run trusted-dealer key generation for FROST.

  Generates key packages for `n` participants with threshold `t`.

  Returns `{:ok, {group_pubkey, key_packages, pubkey_package}}` where:

    * `group_pubkey`: compressed 33-byte group verifying key
    * `key_packages`: list of `{index, key_package_bytes}` tuples
    * `pubkey_package`: opaque binary for aggregation/verification
  """
  @spec frost_keygen(pos_integer(), pos_integer()) ::
          {:ok, {binary(), [{pos_integer(), binary()}], binary()}} | {:error, atom()}
  def frost_keygen(n, t)
      when is_integer(n) and n >= 2 and
             is_integer(t) and t >= 2 and t <= n,
      do: Hydra.NIF.frost_keygen(n, t)

  def frost_keygen(_n, _t), do: {:error, :invalid_parameters}

  @doc """
  Finalize a FROST DKG ceremony for one signer.

  Turns the signer's aggregated secret share (sum of the shares every
  participant dealt to this index) plus every participant's Feldman
  commitment polynomial into the same artifacts `frost_keygen/2`
  produces under a trusted dealer — a serialized KeyPackage for this
  signer alone, the shared PublicKeyPackage, and the group pubkey —
  without any process ever holding more than one share.

  ## Arguments

    * `signer_index`: this signer's 1-indexed identifier
    * `secret_share`: 32-byte aggregated share scalar
    * `commitment_polynomials`: every participant's commitment vector,
      ordered by participant index (element `k` holds participant
      `k + 1`'s commitments; each a list of 33-byte compressed points)
    * `min_signers`: the ceremony threshold `t`

  Fails closed with `{:error, :share_commitment_mismatch}` when the
  aggregated share does not open against the commitment-derived
  verifying share (a dealer dealt a bad share).

  Returns `{:ok, {key_package, pubkey_package, group_pubkey}}`.
  """
  @spec frost_dkg_finalize(pos_integer(), binary(), [[binary()]], pos_integer()) ::
          {:ok, {binary(), binary(), binary()}} | {:error, atom()}
  def frost_dkg_finalize(signer_index, secret_share, commitment_polynomials, min_signers)
      when is_integer(signer_index) and signer_index > 0 and
             is_binary(secret_share) and byte_size(secret_share) == 32 and
             is_list(commitment_polynomials) and
             is_integer(min_signers) and min_signers >= 2,
      do:
        Hydra.NIF.frost_dkg_finalize(
          signer_index,
          secret_share,
          commitment_polynomials,
          min_signers
        )

  def frost_dkg_finalize(_signer_index, _secret_share, _commitment_polynomials, _min_signers),
    do: {:error, :invalid_input}

  # --- FROST Signing ---

  @doc """
  Generate FROST Round 1 nonces and commitments.

  Takes a serialized key package from `frost_keygen/2`.

  Returns `{:ok, {nonces_secret, commitments_public}}` where:

    * `nonces_secret`: opaque binary (keep secret, needed for Round 2)
    * `commitments_public`: opaque binary (broadcast to all signers)
  """
  @spec frost_round1_commit(binary()) :: {:ok, {binary(), binary()}} | {:error, atom()}
  def frost_round1_commit(key_package) when is_binary(key_package),
    do: Hydra.NIF.frost_round1_commit(key_package)

  def frost_round1_commit(_key_package), do: {:error, :invalid_input}

  @doc """
  Generate a FROST Round 2 partial signature.

  ## Arguments

    * `key_package`: serialized KeyPackage
    * `nonces_secret`: opaque nonces from Round 1
    * `message`: the message being signed
    * `commitments_list`: list of `{index, commitments_bytes}` from all t signers

  Returns `{:ok, partial_sig_bytes}`.
  """
  @spec frost_round2_sign(binary(), binary(), binary(), [{pos_integer(), binary()}]) ::
          {:ok, binary()} | {:error, atom()}
  def frost_round2_sign(key_package, nonces_secret, message, commitments_list)
      when is_binary(key_package) and is_binary(nonces_secret) and
             is_binary(message) and is_list(commitments_list),
      do: Hydra.NIF.frost_round2_sign(key_package, nonces_secret, message, commitments_list)

  def frost_round2_sign(_key_package, _nonces, _message, _commitments), do: {:error, :invalid_input}

  @doc """
  Aggregate partial signatures into a final BIP-340 Schnorr signature.

  ## Arguments

    * `message`: the message that was signed
    * `commitments_list`: list of `{index, commitments_bytes}` from all signers
    * `partial_sigs_list`: list of `{index, partial_sig_bytes}` from t signers
    * `pubkey_package`: serialized PublicKeyPackage from `frost_keygen/2`

  Returns `{:ok, signature_64}`: a 64-byte BIP-340 Schnorr signature.
  """
  @spec frost_aggregate(
          binary(),
          [{pos_integer(), binary()}],
          [{pos_integer(), binary()}],
          binary()
        ) ::
          {:ok, binary()} | {:error, atom()}
  def frost_aggregate(message, commitments_list, partial_sigs_list, pubkey_package)
      when is_binary(message) and is_list(commitments_list) and
             is_list(partial_sigs_list) and is_binary(pubkey_package),
      do: Hydra.NIF.frost_aggregate(message, commitments_list, partial_sigs_list, pubkey_package)

  def frost_aggregate(_message, _commitments, _partials, _pubkey_package),
    do: {:error, :invalid_input}

  @doc """
  Generate a FROST Round 2 partial signature with a BIP-341 Taproot tweak.

  Same as `frost_round2_sign/4` but applies the BIP-341 key tweak specified
  by `merkle_root`.

  ## Arguments

    * `key_package`: serialized KeyPackage
    * `nonces_secret`: opaque nonces from Round 1
    * `message`: the sighash being signed
    * `commitments_list`: list of `{index, commitments_bytes}` from all t signers
    * `merkle_root`: 32-byte tapscript merkle root, or empty binary for
      key-path-only spends

  Returns `{:ok, partial_sig_bytes}`.
  """
  @spec frost_round2_sign_tweaked(
          binary(),
          binary(),
          binary(),
          [{pos_integer(), binary()}],
          binary()
        ) ::
          {:ok, binary()} | {:error, atom()}
  def frost_round2_sign_tweaked(key_package, nonces_secret, message, commitments_list, merkle_root)
      when is_binary(key_package) and is_binary(nonces_secret) and
             is_binary(message) and is_list(commitments_list) and is_binary(merkle_root),
      do:
        Hydra.NIF.frost_round2_sign_tweaked(
          key_package,
          nonces_secret,
          message,
          commitments_list,
          merkle_root
        )

  def frost_round2_sign_tweaked(_kp, _nonces, _msg, _commitments, _merkle_root),
    do: {:error, :invalid_input}

  @doc """
  Aggregate partial signatures into a final BIP-340 Schnorr signature with a
  BIP-341 Taproot tweak.

  Same as `frost_aggregate/4` but applies the BIP-341 key tweak specified by
  `merkle_root`. The resulting signature verifies against the tweaked
  (taproot output) public key.

  ## Arguments

    * `message`: the sighash that was signed
    * `commitments_list`: list of `{index, commitments_bytes}` from all signers
    * `partial_sigs_list`: list of `{index, partial_sig_bytes}` from t signers
    * `pubkey_package`: serialized PublicKeyPackage from `frost_keygen/2`
    * `merkle_root`: 32-byte tapscript merkle root, or empty binary for
      key-path-only spends

  Returns `{:ok, signature_64}`.
  """
  @spec frost_aggregate_tweaked(
          binary(),
          [{pos_integer(), binary()}],
          [{pos_integer(), binary()}],
          binary(),
          binary()
        ) ::
          {:ok, binary()} | {:error, atom()}
  def frost_aggregate_tweaked(
        message,
        commitments_list,
        partial_sigs_list,
        pubkey_package,
        merkle_root
      )
      when is_binary(message) and is_list(commitments_list) and
             is_list(partial_sigs_list) and is_binary(pubkey_package) and
             is_binary(merkle_root),
      do:
        Hydra.NIF.frost_aggregate_tweaked(
          message,
          commitments_list,
          partial_sigs_list,
          pubkey_package,
          merkle_root
        )

  def frost_aggregate_tweaked(_message, _commitments, _partials, _pubkey_package, _merkle_root),
    do: {:error, :invalid_input}

  @doc """
  Verify a BIP-340 Schnorr signature against the group public key.

  ## Arguments

    * `message`: the signed message
    * `signature`: 64-byte BIP-340 Schnorr signature
    * `pubkey_package`: serialized PublicKeyPackage from `frost_keygen/2`

  Returns `:ok` if valid, `{:error, reason}` otherwise.
  """
  @spec frost_verify_signature(binary(), binary(), binary()) :: :ok | {:error, atom()}
  def frost_verify_signature(message, signature, pubkey_package)
      when is_binary(message) and is_binary(signature) and byte_size(signature) == 64 and
             is_binary(pubkey_package),
      do: Hydra.NIF.frost_verify_signature(message, signature, pubkey_package)

  def frost_verify_signature(_message, _signature, _pubkey_package), do: {:error, :invalid_input}

  # --- Runtime Check ---

  @doc """
  Verify that the NIF loaded successfully.

  Raises if the NIF is not available.
  """
  @spec ensure_loaded!() :: :ok
  def ensure_loaded! do
    scalar = :crypto.strong_rand_bytes(32)

    case scalar_mult_generator(scalar) do
      {:ok, point} when byte_size(point) == 33 -> :ok
      _other -> raise "Hydra.Frost NIF not loaded"
    end
  rescue
    e -> reraise "Hydra.Frost NIF not loaded: #{inspect(e)}", __STACKTRACE__
  end
end
