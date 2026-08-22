defmodule Hydra.NIF do
  @moduledoc false

  # credo:disable-for-this-file Credo.Check.Readability.Specs
  # credo:disable-for-this-file Credo.Check.Refactor.FunctionArity

  # Internal NIF loader. All Rust NIF functions are registered here.
  # Public access goes through Hydra.Frost and Hydra.MuSig2.

  use Rustler,
    otp_app: :hydra,
    crate: "hydra"

  # --- FROST DKG ---

  def scalar_mult_generator(_scalar), do: :erlang.nif_error(:nif_not_loaded)
  def point_add(_point_a, _point_b), do: :erlang.nif_error(:nif_not_loaded)
  def ec_point_mul(_point, _scalar), do: :erlang.nif_error(:nif_not_loaded)
  def dkg_compute_group_pubkey(_commitments), do: :erlang.nif_error(:nif_not_loaded)
  def dkg_verify_share(_share, _index, _commitments), do: :erlang.nif_error(:nif_not_loaded)
  def dkg_aggregate_shares(_shares), do: :erlang.nif_error(:nif_not_loaded)
  def lagrange_coefficient(_signer_index, _all_indices), do: :erlang.nif_error(:nif_not_loaded)
  def scalar_mul_mod(_scalar_a, _scalar_b), do: :erlang.nif_error(:nif_not_loaded)
  def scalar_add_mod(_scalar_a, _scalar_b), do: :erlang.nif_error(:nif_not_loaded)

  # --- FROST Signing ---

  def frost_keygen(_n, _t), do: :erlang.nif_error(:nif_not_loaded)

  def frost_dkg_finalize(_signer_index, _secret_share, _commitment_polynomials, _min_signers),
    do: :erlang.nif_error(:nif_not_loaded)

  def frost_round1_commit(_key_package), do: :erlang.nif_error(:nif_not_loaded)

  def frost_round2_sign(_key_package, _nonces, _message, _commitments_list),
    do: :erlang.nif_error(:nif_not_loaded)

  def frost_aggregate(_message, _commitments_list, _partial_sigs_list, _pubkey_package),
    do: :erlang.nif_error(:nif_not_loaded)

  def frost_round2_sign_tweaked(
        _key_package,
        _nonces,
        _message,
        _commitments_list,
        _merkle_root
      ),
      do: :erlang.nif_error(:nif_not_loaded)

  def frost_aggregate_tweaked(
        _message,
        _commitments_list,
        _partial_sigs_list,
        _pubkey_package,
        _merkle_root
      ),
      do: :erlang.nif_error(:nif_not_loaded)

  def frost_verify_signature(_message, _signature, _pubkey_package),
    do: :erlang.nif_error(:nif_not_loaded)

  # --- MuSig2 ---

  def musig2_create_and_sign(_pk_a, _pk_b, _sk, _our_idx, _cp_idx, _cp_nonce, _msg, _seed),
    do: :erlang.nif_error(:nif_not_loaded)

  def musig2_create_nonce(_pk_a, _pk_b, _sk, _our_idx, _msg, _seed),
    do: :erlang.nif_error(:nif_not_loaded)

  def musig2_partial_sign(_pk_a, _pk_b, _sk, _our_idx, _cp_idx, _cp_nonce, _msg, _seed),
    do: :erlang.nif_error(:nif_not_loaded)

  def musig2_aggregate_pubkeys(_pk_a, _pk_b), do: :erlang.nif_error(:nif_not_loaded)

  def musig2_prepare_threshold_sign(_pk_a, _pk_b, _our_idx, _cp_nonce, _msg, _seed, _signer_pk),
    do: :erlang.nif_error(:nif_not_loaded)
end
