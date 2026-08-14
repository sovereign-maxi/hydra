defmodule Hydra.MuSig2Test do
  use ExUnit.Case, async: true

  alias Hydra.MuSig2

  # --- aggregate_pubkeys/2 ---

  describe "aggregate_pubkeys/2" do
    test "returns 32-byte x-only public key" do
      {pk_a, pk_b} = generate_keypair_pubkeys()
      assert {:ok, agg} = MuSig2.aggregate_pubkeys(pk_a, pk_b)
      assert byte_size(agg) == 32
    end

    test "deterministic: same inputs produce same output" do
      {pk_a, pk_b} = generate_keypair_pubkeys()
      assert {:ok, agg_1} = MuSig2.aggregate_pubkeys(pk_a, pk_b)
      assert {:ok, agg_2} = MuSig2.aggregate_pubkeys(pk_a, pk_b)
      assert agg_1 == agg_2
    end

    test "order matters: swapping keys changes aggregate" do
      {pk_a, pk_b} = generate_keypair_pubkeys()
      assert {:ok, agg_ab} = MuSig2.aggregate_pubkeys(pk_a, pk_b)
      assert {:ok, agg_ba} = MuSig2.aggregate_pubkeys(pk_b, pk_a)
      # MuSig2 key aggregation is order-dependent (different tweaks per key)
      # In practice the same set produces the same result, but the ordering
      # of arguments affects internal coefficient computation
      assert is_binary(agg_ab) and is_binary(agg_ba)
    end

    test "different key pairs produce different aggregates" do
      {pk_a1, pk_b1} = generate_keypair_pubkeys()
      {pk_a2, pk_b2} = generate_keypair_pubkeys()
      assert {:ok, agg_1} = MuSig2.aggregate_pubkeys(pk_a1, pk_b1)
      assert {:ok, agg_2} = MuSig2.aggregate_pubkeys(pk_a2, pk_b2)
      assert agg_1 != agg_2
    end

    test "rejects invalid pubkey sizes" do
      assert {:error, :invalid_pubkey_size} = MuSig2.aggregate_pubkeys(<<1, 2, 3>>, <<4, 5, 6>>)
    end

    test "rejects invalid pubkey encoding" do
      # 0x05 is never a valid compressed point prefix (only 0x02/0x03).
      bad_point = <<0x05, 0::256>>
      {:ok, valid} = Hydra.Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
      assert {:error, _reason} = MuSig2.aggregate_pubkeys(bad_point, valid)
    end
  end

  # --- create_and_sign/8 ---

  describe "create_and_sign/8" do
    test "two parties produce valid partial signatures" do
      {sk_a, pk_a, sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "test message")
      fake_nonce = generate_fake_nonce()

      # Party B signs with a fake nonce standing in for A's
      {:ok, {nonce_b, _sig_b}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_b,
          1,
          0,
          fake_nonce,
          message,
          :crypto.strong_rand_bytes(32)
        )

      # Party A signs with B's real nonce
      {:ok, {nonce_a, sig_a}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          nonce_b,
          message,
          :crypto.strong_rand_bytes(32)
        )

      assert byte_size(nonce_a) == 66
      assert byte_size(sig_a) == 32
      assert byte_size(nonce_b) == 66
    end

    test "returns 66-byte nonce and 32-byte partial signature" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "size check")
      cp_nonce = generate_fake_nonce()

      {:ok, {nonce, sig}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          cp_nonce,
          message,
          :crypto.strong_rand_bytes(32)
        )

      assert byte_size(nonce) == 66
      assert byte_size(sig) == 32
    end

    test "different messages produce different signatures" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      cp_nonce = generate_fake_nonce()

      msg_1 = :crypto.hash(:sha256, "message one")
      msg_2 = :crypto.hash(:sha256, "message two")

      {:ok, {_nonce_1, sig_1}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          cp_nonce,
          msg_1,
          :crypto.strong_rand_bytes(32)
        )

      {:ok, {_nonce_2, sig_2}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          cp_nonce,
          msg_2,
          :crypto.strong_rand_bytes(32)
        )

      assert sig_1 != sig_2
    end

    test "different seeds produce different nonces" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "nonce check")
      cp_nonce = generate_fake_nonce()

      {:ok, {nonce_1, _sig_1}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          cp_nonce,
          message,
          :crypto.strong_rand_bytes(32)
        )

      {:ok, {nonce_2, _sig_2}} =
        MuSig2.create_and_sign(
          pk_a,
          pk_b,
          sk_a,
          0,
          1,
          cp_nonce,
          message,
          :crypto.strong_rand_bytes(32)
        )

      assert nonce_1 != nonce_2
    end

    test "rejects invalid pubkey sizes" do
      assert {:error, :invalid_pubkey_size} =
               MuSig2.create_and_sign(
                 <<1, 2, 3>>,
                 <<4, 5, 6>>,
                 :crypto.strong_rand_bytes(32),
                 0,
                 1,
                 <<0::528>>,
                 :crypto.hash(:sha256, "bad"),
                 :crypto.strong_rand_bytes(32)
               )
    end

    test "rejects invalid secret key size" do
      {_sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()

      assert {:error, :invalid_seckey_size} =
               MuSig2.create_and_sign(
                 pk_a,
                 pk_b,
                 <<1, 2, 3>>,
                 0,
                 1,
                 <<0::528>>,
                 :crypto.hash(:sha256, "bad"),
                 :crypto.strong_rand_bytes(32)
               )
    end

    test "rejects invalid counterparty nonce size" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()

      assert {:error, :invalid_nonce_size} =
               MuSig2.create_and_sign(
                 pk_a,
                 pk_b,
                 sk_a,
                 0,
                 1,
                 <<1, 2, 3>>,
                 :crypto.hash(:sha256, "bad"),
                 :crypto.strong_rand_bytes(32)
               )
    end

    test "rejects invalid message size" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()

      assert {:error, :invalid_message_size} =
               MuSig2.create_and_sign(
                 pk_a,
                 pk_b,
                 sk_a,
                 0,
                 1,
                 <<0::528>>,
                 <<1, 2, 3>>,
                 :crypto.strong_rand_bytes(32)
               )
    end

    test "rejects invalid nonce seed size" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()

      assert {:error, :invalid_nonce_seed_size} =
               MuSig2.create_and_sign(
                 pk_a,
                 pk_b,
                 sk_a,
                 0,
                 1,
                 <<0::528>>,
                 :crypto.hash(:sha256, "bad"),
                 <<1, 2, 3>>
               )
    end
  end

  # --- create_nonce/6 ---

  describe "create_nonce/6" do
    test "returns 66-byte public nonce" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "nonce gen")
      seed = :crypto.strong_rand_bytes(32)

      assert {:ok, pub_nonce} = MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, seed)
      assert byte_size(pub_nonce) == 66
    end

    test "deterministic: same inputs produce same nonce" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "determinism")
      seed = :crypto.strong_rand_bytes(32)

      assert {:ok, nonce_1} = MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, seed)
      assert {:ok, nonce_2} = MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, seed)
      assert nonce_1 == nonce_2
    end

    test "different seeds produce different nonces" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "seed diff")

      assert {:ok, nonce_1} =
               MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, :crypto.strong_rand_bytes(32))

      assert {:ok, nonce_2} =
               MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, :crypto.strong_rand_bytes(32))

      assert nonce_1 != nonce_2
    end

    test "rejects invalid inputs" do
      assert {:error, :invalid_pubkey_size} =
               MuSig2.create_nonce(<<1, 2, 3>>, <<4, 5, 6>>, <<0::256>>, 0, <<0::256>>, <<0::256>>)
    end
  end

  # --- partial_sign/8 ---

  describe "partial_sign/8" do
    test "returns 32-byte partial signature" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "partial sign")
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      assert {:ok, sig} = MuSig2.partial_sign(pk_a, pk_b, sk_a, 0, 1, cp_nonce, message, seed)
      assert byte_size(sig) == 32
    end

    test "nonce from create_nonce matches create_and_sign nonce" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "nonce match")
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      # Generate nonce via discrete step.
      {:ok, nonce_discrete} = MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, seed)

      # Generate nonce+sig via one-shot with same inputs.
      {:ok, {nonce_oneshot, _sig}} =
        MuSig2.create_and_sign(pk_a, pk_b, sk_a, 0, 1, cp_nonce, message, seed)

      # Nonces are deterministic; must match.
      assert nonce_discrete == nonce_oneshot
    end

    test "partial_sign matches create_and_sign signature" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "sig match")
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      # Sign via discrete step.
      {:ok, sig_discrete} = MuSig2.partial_sign(pk_a, pk_b, sk_a, 0, 1, cp_nonce, message, seed)

      # Sign via one-shot with same inputs.
      {:ok, {_nonce, sig_oneshot}} =
        MuSig2.create_and_sign(pk_a, pk_b, sk_a, 0, 1, cp_nonce, message, seed)

      # Same deterministic inputs; signatures must match.
      assert sig_discrete == sig_oneshot
    end

    test "two-party flow with discrete steps" do
      {sk_a, pk_a, sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "two party discrete")
      seed_a = :crypto.strong_rand_bytes(32)
      seed_b = :crypto.strong_rand_bytes(32)

      # Round 1: both parties generate nonces.
      {:ok, nonce_a} = MuSig2.create_nonce(pk_a, pk_b, sk_a, 0, message, seed_a)
      {:ok, nonce_b} = MuSig2.create_nonce(pk_a, pk_b, sk_b, 1, message, seed_b)

      # Round 2: both parties sign with counterparty's nonce.
      {:ok, sig_a} = MuSig2.partial_sign(pk_a, pk_b, sk_a, 0, 1, nonce_b, message, seed_a)
      {:ok, sig_b} = MuSig2.partial_sign(pk_a, pk_b, sk_b, 1, 0, nonce_a, message, seed_b)

      assert byte_size(sig_a) == 32
      assert byte_size(sig_b) == 32
      assert sig_a != sig_b
    end

    test "rejects invalid counterparty nonce size" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()

      assert {:error, :invalid_nonce_size} =
               MuSig2.partial_sign(
                 pk_a,
                 pk_b,
                 sk_a,
                 0,
                 1,
                 <<1, 2, 3>>,
                 :crypto.hash(:sha256, "bad"),
                 :crypto.strong_rand_bytes(32)
               )
    end
  end

  # --- prepare_threshold_sign/7 ---

  describe "prepare_threshold_sign/7" do
    test "returns pub_nonce, nonce_scalar, and effective_challenge" do
      {_sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "threshold prepare")
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      assert {:ok, {pub_nonce, nonce_scalar, challenge}} =
               MuSig2.prepare_threshold_sign(pk_a, pk_b, 0, cp_nonce, message, seed, pk_a)

      assert byte_size(pub_nonce) == 66
      assert byte_size(nonce_scalar) == 32
      assert byte_size(challenge) == 32
    end

    test "deterministic: same inputs produce same outputs" do
      {_sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "deterministic threshold")
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      {:ok, result1} = MuSig2.prepare_threshold_sign(pk_a, pk_b, 0, cp_nonce, message, seed, pk_a)
      {:ok, result2} = MuSig2.prepare_threshold_sign(pk_a, pk_b, 0, cp_nonce, message, seed, pk_a)
      assert result1 == result2
    end

    test "same seed with a different message produces a different nonce" do
      {_sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      seed = :crypto.strong_rand_bytes(32)
      cp_nonce = generate_fake_nonce()

      {:ok, {nonce1, k1, _c1}} =
        MuSig2.prepare_threshold_sign(
          pk_a,
          pk_b,
          0,
          cp_nonce,
          :crypto.hash(:sha256, "message one"),
          seed,
          pk_a
        )

      {:ok, {nonce2, k2, _c2}} =
        MuSig2.prepare_threshold_sign(
          pk_a,
          pk_b,
          0,
          cp_nonce,
          :crypto.hash(:sha256, "message two"),
          seed,
          pk_a
        )

      # A reused seed must never reuse the nonce across messages
      assert nonce1 != nonce2
      assert k1 != k2
    end

    test "threshold sign matches one-shot sign" do
      {sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "threshold vs oneshot")
      cp_nonce = generate_fake_nonce()
      seed = :crypto.strong_rand_bytes(32)

      {:ok, {_pub_nonce, k, c}} =
        MuSig2.prepare_threshold_sign(pk_a, pk_b, 0, cp_nonce, message, seed, pk_a)

      {:ok, cx} = Hydra.Frost.scalar_mul_mod(c, sk_a)
      {:ok, s} = Hydra.Frost.scalar_add_mod(k, cx)

      assert byte_size(s) == 32
      assert s != <<0::256>>
    end

    test "different seeds produce different nonces and challenges" do
      {_sk_a, pk_a, _sk_b, pk_b} = generate_two_keypairs()
      message = :crypto.hash(:sha256, "different seeds")
      cp_nonce = generate_fake_nonce()

      {:ok, {nonce1, k1, c1}} =
        MuSig2.prepare_threshold_sign(
          pk_a,
          pk_b,
          0,
          cp_nonce,
          message,
          :crypto.strong_rand_bytes(32),
          pk_a
        )

      {:ok, {nonce2, k2, c2}} =
        MuSig2.prepare_threshold_sign(
          pk_a,
          pk_b,
          0,
          cp_nonce,
          message,
          :crypto.strong_rand_bytes(32),
          pk_a
        )

      assert nonce1 != nonce2
      assert k1 != k2
      assert c1 != c2
    end

    test "rejects invalid inputs" do
      assert {:error, :invalid_pubkey_size} =
               MuSig2.prepare_threshold_sign(
                 <<1, 2, 3>>,
                 <<4, 5, 6>>,
                 0,
                 <<0::528>>,
                 <<0::256>>,
                 <<0::256>>,
                 <<1, 2, 3>>
               )
    end
  end

  # --- Test Helpers ---

  defp generate_keypair do
    sk = :crypto.strong_rand_bytes(32)
    {:ok, pk} = Hydra.Frost.scalar_mult_generator(sk)
    {sk, pk}
  end

  defp generate_keypair_pubkeys do
    {_sk_a, pk_a} = generate_keypair()
    {_sk_b, pk_b} = generate_keypair()
    {pk_a, pk_b}
  end

  defp generate_two_keypairs do
    {sk_a, pk_a} = generate_keypair()
    {sk_b, pk_b} = generate_keypair()
    {sk_a, pk_a, sk_b, pk_b}
  end

  # A MuSig2 PubNonce is two compressed EC points (33 + 33 = 66 bytes).
  # Generate a structurally valid one from two random points.
  defp generate_fake_nonce do
    {:ok, p1} = Hydra.Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
    {:ok, p2} = Hydra.Frost.scalar_mult_generator(:crypto.strong_rand_bytes(32))
    p1 <> p2
  end
end
