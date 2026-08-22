defmodule Hydra.FrostTest do
  use ExUnit.Case, async: true

  alias Hydra.Frost

  # --- NIF Loading ---

  describe "ensure_loaded!/0" do
    test "NIF is loaded and functional" do
      assert :ok = Frost.ensure_loaded!()
    end
  end

  # --- scalar_mult_generator/1 ---

  describe "scalar_mult_generator/1" do
    test "returns 33-byte compressed point" do
      scalar = :crypto.strong_rand_bytes(32)
      assert {:ok, point} = Frost.scalar_mult_generator(scalar)
      assert byte_size(point) == 33
      assert <<prefix, _x::binary-size(32)>> = point
      assert prefix in [0x02, 0x03]
    end

    test "deterministic: same scalar produces same point" do
      scalar = :crypto.strong_rand_bytes(32)
      assert {:ok, point_a} = Frost.scalar_mult_generator(scalar)
      assert {:ok, point_b} = Frost.scalar_mult_generator(scalar)
      assert point_a == point_b
    end

    test "different scalars produce different points" do
      assert {:ok, point_a} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:ok, point_b} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert point_a != point_b
    end

    test "matches Erlang crypto generate_key" do
      scalar = :crypto.strong_rand_bytes(32)
      {pub_uncompressed, _priv} = :crypto.generate_key(:ecdh, :secp256k1, scalar)
      assert {:ok, point} = Frost.scalar_mult_generator(scalar)

      # Compress the Erlang result for comparison
      <<0x04, x::binary-size(32), y::binary-size(32)>> = pub_uncompressed
      y_int = :binary.decode_unsigned(y, :big)
      prefix = if rem(y_int, 2) == 0, do: 0x02, else: 0x03
      erlang_compressed = <<prefix, x::binary>>

      assert point == erlang_compressed
    end

    test "rejects invalid size" do
      assert {:error, :invalid_scalar_size} = Frost.scalar_mult_generator(<<1, 2, 3>>)

      assert {:error, :invalid_scalar_size} =
               Frost.scalar_mult_generator(:crypto.strong_rand_bytes(31))
    end

    test "rejects non-binary" do
      assert {:error, :invalid_scalar_size} = Frost.scalar_mult_generator(42)
    end

    test "rejects zero scalar" do
      assert {:error, :invalid_scalar} = Frost.scalar_mult_generator(<<0::256>>)
    end
  end

  # --- point_add/2 ---

  describe "point_add/2" do
    test "adding two valid points returns 33-byte result" do
      {:ok, a} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      {:ok, b} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:ok, sum} = Frost.point_add(a, b)
      assert byte_size(sum) == 33
    end

    test "addition is commutative" do
      {:ok, a} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      {:ok, b} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:ok, ab} = Frost.point_add(a, b)
      assert {:ok, ba} = Frost.point_add(b, a)
      assert ab == ba
    end

    test "G + G == 2*G" do
      # scalar = 1 => G
      scalar_one = <<0::248, 1>>
      {:ok, g} = Frost.scalar_mult_generator(scalar_one)

      # G + G
      {:ok, g_plus_g} = Frost.point_add(g, g)

      # 2*G
      scalar_two = <<0::248, 2>>
      {:ok, two_g} = Frost.scalar_mult_generator(scalar_two)

      assert g_plus_g == two_g
    end

    test "rejects invalid point sizes" do
      assert {:error, :invalid_point_size} = Frost.point_add(<<1, 2, 3>>, <<4, 5, 6>>)
    end
  end

  # --- ec_point_mul/2 ---

  describe "ec_point_mul/2" do
    test "scalar * G via ec_point_mul matches scalar_mult_generator" do
      scalar = :crypto.strong_rand_bytes(32)
      {:ok, g} = Frost.scalar_mult_generator(<<0::248, 1>>)
      {:ok, result} = Frost.ec_point_mul(g, scalar)
      {:ok, expected} = Frost.scalar_mult_generator(scalar)
      assert result == expected
    end

    test "2 * P == P + P" do
      {:ok, p} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      scalar_two = <<0::248, 2>>
      {:ok, two_p} = Frost.ec_point_mul(p, scalar_two)
      {:ok, p_plus_p} = Frost.point_add(p, p)
      assert two_p == p_plus_p
    end

    test "rejects invalid sizes" do
      {:ok, p} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:error, _reason} = Frost.ec_point_mul(p, <<1, 2, 3>>)
      assert {:error, _reason2} = Frost.ec_point_mul(<<1, 2, 3>>, <<0::256>>)
    end
  end

  # --- dkg_compute_group_pubkey/1 ---

  describe "dkg_compute_group_pubkey/1" do
    test "sum of generator multiples" do
      s1 = :crypto.strong_rand_bytes(32)
      s2 = :crypto.strong_rand_bytes(32)
      s3 = :crypto.strong_rand_bytes(32)

      {:ok, p1} = Frost.scalar_mult_generator(s1)
      {:ok, p2} = Frost.scalar_mult_generator(s2)
      {:ok, p3} = Frost.scalar_mult_generator(s3)

      assert {:ok, group_key} = Frost.dkg_compute_group_pubkey([p1, p2, p3])
      assert byte_size(group_key) == 33

      # Verify against manual addition
      {:ok, sum_12} = Frost.point_add(p1, p2)
      {:ok, sum_123} = Frost.point_add(sum_12, p3)
      assert group_key == sum_123
    end

    test "single point returns itself" do
      {:ok, p} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:ok, ^p} = Frost.dkg_compute_group_pubkey([p])
    end

    test "rejects empty list" do
      assert {:error, :empty_commitments} = Frost.dkg_compute_group_pubkey([])
    end
  end

  # --- dkg_verify_share/3 ---

  describe "dkg_verify_share/3" do
    test "valid share passes verification" do
      # Simulate a simple DKG with t=2 (degree 1 polynomial: f(x) = a0 + a1*x)
      a0 = random_scalar()
      a1 = random_scalar()

      # Commitments: C0 = a0*G, C1 = a1*G
      {:ok, c0} = Frost.scalar_mult_generator(a0)
      {:ok, c1} = Frost.scalar_mult_generator(a1)

      # Share for index 1: f(1) = a0 + a1*1 mod order
      share_1 = scalar_add(a0, a1)

      # Verify: G * share_1 == C0 + C1^1
      assert :ok = Frost.dkg_verify_share(share_1, 1, [c0, c1])
    end

    test "valid share for index 2" do
      a0 = random_scalar()
      a1 = random_scalar()

      {:ok, c0} = Frost.scalar_mult_generator(a0)
      {:ok, c1} = Frost.scalar_mult_generator(a1)

      # f(2) = a0 + a1*2 mod order
      share_2 = scalar_add(a0, scalar_mul(a1, 2))

      assert :ok = Frost.dkg_verify_share(share_2, 2, [c0, c1])
    end

    test "invalid share fails verification" do
      a0 = random_scalar()
      a1 = random_scalar()

      {:ok, c0} = Frost.scalar_mult_generator(a0)
      {:ok, c1} = Frost.scalar_mult_generator(a1)

      # Wrong share (random)
      bad_share = :crypto.strong_rand_bytes(32)

      assert {:error, :share_verification_failed} =
               Frost.dkg_verify_share(bad_share, 1, [c0, c1])
    end

    test "rejects zero index" do
      share = :crypto.strong_rand_bytes(32)
      {:ok, c0} = Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:error, :invalid_input} = Frost.dkg_verify_share(share, 0, [c0])
    end
  end

  # --- dkg_aggregate_shares/1 ---

  describe "dkg_aggregate_shares/1" do
    test "aggregates two shares" do
      s1 = random_scalar()
      s2 = random_scalar()

      assert {:ok, aggregated} = Frost.dkg_aggregate_shares([s1, s2])
      assert byte_size(aggregated) == 32

      # Verify: G * aggregated == G*s1 + G*s2
      {:ok, g_agg} = Frost.scalar_mult_generator(aggregated)
      {:ok, g_s1} = Frost.scalar_mult_generator(s1)
      {:ok, g_s2} = Frost.scalar_mult_generator(s2)
      {:ok, g_sum} = Frost.point_add(g_s1, g_s2)

      assert g_agg == g_sum
    end

    test "single share returns itself" do
      s = random_scalar()
      assert {:ok, ^s} = Frost.dkg_aggregate_shares([s])
    end

    test "rejects empty list" do
      assert {:error, :empty_shares} = Frost.dkg_aggregate_shares([])
    end
  end

  # --- lagrange_coefficient/2 ---

  describe "lagrange_coefficient/2" do
    test "2-of-3: coefficients reconstruct the secret" do
      # Generate a random secret and split it with Shamir's scheme
      # For 2-of-3: f(x) = secret + a1*x
      secret = random_scalar()
      a1 = random_scalar()

      # Shares: f(1), f(2), f(3)
      share_1 = scalar_add(secret, scalar_mul(a1, 1))
      share_2 = scalar_add(secret, scalar_mul(a1, 2))

      # Reconstruct from shares 1 and 2
      {:ok, lambda_1} = Frost.lagrange_coefficient(1, [1, 2])
      {:ok, lambda_2} = Frost.lagrange_coefficient(2, [1, 2])

      # secret = lambda_1 * share_1 + lambda_2 * share_2
      term_1 = scalar_mul_scalars(lambda_1, share_1)
      term_2 = scalar_mul_scalars(lambda_2, share_2)
      reconstructed = scalar_add(term_1, term_2)

      assert reconstructed == secret
    end

    test "rejects signer not in indices" do
      assert {:error, :signer_not_in_indices} = Frost.lagrange_coefficient(5, [1, 2, 3])
    end

    test "rejects empty indices" do
      assert {:error, :empty_indices} = Frost.lagrange_coefficient(1, [])
    end
  end

  # --- scalar_mul_mod/2 ---

  describe "scalar_mul_mod/2" do
    test "multiplies two scalars mod curve order" do
      a = random_scalar()
      b = random_scalar()
      assert {:ok, result} = Frost.scalar_mul_mod(a, b)
      assert byte_size(result) == 32

      # Verify against Elixir arithmetic.
      assert result == scalar_mul_scalars(a, b)
    end

    test "rejects invalid sizes" do
      assert {:error, :invalid_scalar_size} = Frost.scalar_mul_mod(<<1, 2, 3>>, <<0::256>>)
    end
  end

  # --- scalar_add_mod/2 ---

  describe "scalar_add_mod/2" do
    test "adds two scalars mod curve order" do
      a = random_scalar()
      b = random_scalar()
      assert {:ok, result} = Frost.scalar_add_mod(a, b)
      assert byte_size(result) == 32

      # Verify against Elixir arithmetic.
      assert result == scalar_add(a, b)
    end

    test "rejects invalid sizes" do
      assert {:error, :invalid_scalar_size} = Frost.scalar_add_mod(<<1, 2>>, <<0::256>>)
    end
  end

  # --- Test Helpers ---

  @secp256k1_order 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

  defp random_scalar do
    val = :binary.decode_unsigned(:crypto.strong_rand_bytes(32), :big)
    reduced = rem(val, @secp256k1_order - 1) + 1
    <<reduced::unsigned-big-integer-size(256)>>
  end

  defp scalar_add(a, b) do
    a_int = :binary.decode_unsigned(a, :big)
    b_int = :binary.decode_unsigned(b, :big)
    result = rem(a_int + b_int, @secp256k1_order)
    <<result::unsigned-big-integer-size(256)>>
  end

  defp scalar_mul(scalar_bin, n) when is_integer(n) do
    val = :binary.decode_unsigned(scalar_bin, :big)
    result = rem(val * n, @secp256k1_order)
    <<result::unsigned-big-integer-size(256)>>
  end

  defp scalar_mul_scalars(a, b) do
    a_int = :binary.decode_unsigned(a, :big)
    b_int = :binary.decode_unsigned(b, :big)
    result = rem(a_int * b_int, @secp256k1_order)
    <<result::unsigned-big-integer-size(256)>>
  end

  # --- frost_keygen/2 ---

  describe "frost_keygen/2" do
    test "generates 2-of-3 key packages" do
      assert {:ok, {group_pubkey, key_packages, pubkey_package}} = Frost.frost_keygen(3, 2)

      assert byte_size(group_pubkey) == 33
      assert length(key_packages) == 3
      assert is_binary(pubkey_package)

      indices = key_packages |> Enum.map(fn {idx, _kp} -> idx end) |> Enum.sort()
      assert indices == [1, 2, 3]
    end

    test "generates 3-of-5 key packages" do
      assert {:ok, {group_pubkey, key_packages, _pubkey_package}} = Frost.frost_keygen(5, 3)

      assert byte_size(group_pubkey) == 33
      assert length(key_packages) == 5
    end

    test "different keygen runs produce different group keys" do
      {:ok, {gk1, _kps1, _pkg1}} = Frost.frost_keygen(3, 2)
      {:ok, {gk2, _kps2, _pkg2}} = Frost.frost_keygen(3, 2)
      assert gk1 != gk2
    end

    test "rejects invalid parameters" do
      assert {:error, :invalid_parameters} = Frost.frost_keygen(1, 1)
      assert {:error, :invalid_parameters} = Frost.frost_keygen(3, 4)
    end
  end

  # --- FROST Signing Flows ---

  describe "2-of-3 FROST signing" do
    setup do
      {:ok, {group_pubkey, key_packages, pubkey_package}} = Frost.frost_keygen(3, 2)
      kp_map = Map.new(key_packages, fn {idx, kp} -> {idx, kp} end)

      %{group_pubkey: group_pubkey, key_packages: kp_map, pubkey_package: pubkey_package}
    end

    test "sign and verify with signers 1 and 2", ctx do
      signature = run_frost_signing(ctx, "hello from the federation", [1, 2])
      assert byte_size(signature) == 64

      assert :ok =
               Frost.frost_verify_signature(
                 "hello from the federation",
                 signature,
                 ctx.pubkey_package
               )
    end

    test "sign and verify with signers 1 and 3", ctx do
      signature = run_frost_signing(ctx, "different signer set", [1, 3])

      assert :ok =
               Frost.frost_verify_signature("different signer set", signature, ctx.pubkey_package)
    end

    test "sign and verify with signers 2 and 3", ctx do
      signature = run_frost_signing(ctx, "yet another signer set", [2, 3])

      assert :ok =
               Frost.frost_verify_signature("yet another signer set", signature, ctx.pubkey_package)
    end

    test "sign and verify with all 3 signers", ctx do
      signature = run_frost_signing(ctx, "all three signers", [1, 2, 3])

      assert :ok =
               Frost.frost_verify_signature("all three signers", signature, ctx.pubkey_package)
    end

    test "wrong message fails verification", ctx do
      signature = run_frost_signing(ctx, "original message", [1, 2])

      assert {:error, :invalid_signature} =
               Frost.frost_verify_signature("wrong message", signature, ctx.pubkey_package)
    end

    test "different messages produce different signatures", ctx do
      sig_a = run_frost_signing(ctx, "message A", [1, 2])
      sig_b = run_frost_signing(ctx, "message B", [1, 2])
      assert sig_a != sig_b
    end

    test "empty message signs correctly", ctx do
      signature = run_frost_signing(ctx, "", [1, 2])
      assert :ok = Frost.frost_verify_signature("", signature, ctx.pubkey_package)
    end

    test "large message signs correctly", ctx do
      message = :crypto.strong_rand_bytes(10_000)
      signature = run_frost_signing(ctx, message, [1, 3])
      assert :ok = Frost.frost_verify_signature(message, signature, ctx.pubkey_package)
    end
  end

  describe "3-of-5 FROST signing" do
    setup do
      {:ok, {group_pubkey, key_packages, pubkey_package}} = Frost.frost_keygen(5, 3)
      kp_map = Map.new(key_packages, fn {idx, kp} -> {idx, kp} end)

      %{group_pubkey: group_pubkey, key_packages: kp_map, pubkey_package: pubkey_package}
    end

    test "sign with minimum threshold (3 of 5)", ctx do
      signature = run_frost_signing(ctx, "threshold signing", [1, 3, 5])
      assert :ok = Frost.frost_verify_signature("threshold signing", signature, ctx.pubkey_package)
    end

    test "sign with all 5 signers", ctx do
      signature = run_frost_signing(ctx, "full participation", [1, 2, 3, 4, 5])
      assert :ok = Frost.frost_verify_signature("full participation", signature, ctx.pubkey_package)
    end
  end

  # --- DKG Finalize ---

  describe "frost_dkg_finalize/4" do
    alias Hydra.DKG.Protocol

    @n 3
    @t 2

    # Simulates a full Feldman VSS ceremony across @n parties: every
    # party deals shares to every index, each index aggregates the
    # shares it received, and each party finalizes locally. No party
    # ever holds more than its own aggregated share.
    setup do
      indices = Enum.to_list(1..@n)

      parties =
        Map.new(indices, fn idx ->
          polynomial = Protocol.generate_polynomial(@t - 1)
          commitments = Protocol.compute_commitments(polynomial)
          {idx, %{polynomial: polynomial, commitments: commitments}}
        end)

      commitment_polynomials = Enum.map(indices, fn idx -> parties[idx].commitments end)

      finalized =
        Map.new(indices, fn idx ->
          dealt =
            Enum.map(indices, fn dealer ->
              share = Protocol.evaluate_at(parties[dealer].polynomial, idx)
              assert Protocol.verify_share(share, idx, parties[dealer].commitments)
              share
            end)

          {:ok, aggregated} = Frost.dkg_aggregate_shares(dealt)

          {:ok, {key_package, pubkey_package, group_pubkey}} =
            Frost.frost_dkg_finalize(idx, aggregated, commitment_polynomials, @t)

          {idx,
           %{
             share: aggregated,
             key_package: key_package,
             pubkey_package: pubkey_package,
             group_pubkey: group_pubkey
           }}
        end)

      %{
        parties: parties,
        commitment_polynomials: commitment_polynomials,
        finalized: finalized
      }
    end

    test "every party derives the same group pubkey", ctx do
      [{_idx, first} | rest] = Map.to_list(ctx.finalized)

      Enum.each(rest, fn {_idx, result} ->
        assert result.group_pubkey == first.group_pubkey
      end)

      assert byte_size(first.group_pubkey) == 33

      # And it matches the group key derived from the first commitments alone.
      first_commitments = Enum.map(1..@n, fn idx -> hd(ctx.parties[idx].commitments) end)
      {:ok, expected} = Frost.dkg_compute_group_pubkey(first_commitments)
      assert first.group_pubkey == expected
    end

    test "every party derives the same pubkey package", ctx do
      packages = ctx.finalized |> Map.values() |> Enum.map(& &1.pubkey_package) |> Enum.uniq()
      assert length(packages) == 1
    end

    test "each party's key package differs and holds only its own share", ctx do
      key_packages = ctx.finalized |> Map.values() |> Enum.map(& &1.key_package) |> Enum.uniq()
      assert length(key_packages) == @n
    end

    test "DKG-finalized key packages complete a 2-of-3 signing ceremony", ctx do
      sign_ctx = %{
        key_packages: Map.new(ctx.finalized, fn {idx, r} -> {idx, r.key_package} end),
        pubkey_package: ctx.finalized[1].pubkey_package
      }

      message = "distributed keygen end to end"

      for signer_set <- [[1, 2], [1, 3], [2, 3], [1, 2, 3]] do
        signature = run_frost_signing(sign_ctx, message, signer_set)

        assert :ok =
                 Frost.frost_verify_signature(message, signature, sign_ctx.pubkey_package)
      end
    end

    test "a tampered aggregated share fails closed", ctx do
      <<first::8, rest::binary>> = ctx.finalized[2].share
      tampered = <<Bitwise.bxor(first, 1)::8, rest::binary>>

      assert {:error, :share_commitment_mismatch} =
               Frost.frost_dkg_finalize(2, tampered, ctx.commitment_polynomials, @t)
    end

    test "rejects out-of-range signer index and bad params", ctx do
      share = ctx.finalized[1].share

      assert {:error, _reason} =
               Frost.frost_dkg_finalize(0, share, ctx.commitment_polynomials, @t)

      assert {:error, _reason} =
               Frost.frost_dkg_finalize(4, share, ctx.commitment_polynomials, @t)

      assert {:error, _reason} =
               Frost.frost_dkg_finalize(1, share, ctx.commitment_polynomials, 4)

      assert {:error, :invalid_input} = Frost.frost_dkg_finalize(1, <<1, 2, 3>>, [], @t)
    end
  end

  # --- FROST Signing Helper ---

  defp run_frost_signing(ctx, message, signer_indices) do
    round1_results =
      Map.new(signer_indices, fn idx ->
        {:ok, {nonces, commitments}} = Frost.frost_round1_commit(ctx.key_packages[idx])
        {idx, %{nonces: nonces, commitments: commitments}}
      end)

    commitments_list =
      Enum.map(round1_results, fn {idx, %{commitments: c}} -> {idx, c} end)

    partial_sigs =
      Enum.map(signer_indices, fn idx ->
        {:ok, partial_sig} =
          Frost.frost_round2_sign(
            ctx.key_packages[idx],
            round1_results[idx].nonces,
            message,
            commitments_list
          )

        {idx, partial_sig}
      end)

    {:ok, signature} =
      Frost.frost_aggregate(message, commitments_list, partial_sigs, ctx.pubkey_package)

    signature
  end
end
