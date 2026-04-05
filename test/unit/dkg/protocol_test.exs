defmodule Hydra.DKG.ProtocolTest do
  use ExUnit.Case, async: true

  alias Hydra.DKG.Protocol

  describe "generate_polynomial/1" do
    test "generates polynomial of correct degree" do
      poly = Protocol.generate_polynomial(2)
      # degree 2 has 3 coefficients (degree+1)
      assert length(poly) == 3
    end

    test "all coefficients are 32-byte binaries" do
      poly = Protocol.generate_polynomial(3)

      Enum.each(poly, fn coeff ->
        assert byte_size(coeff) == 32
      end)
    end

    test "coefficients are random" do
      poly1 = Protocol.generate_polynomial(1)
      poly2 = Protocol.generate_polynomial(1)
      # Extremely unlikely to be equal
      refute poly1 == poly2
    end
  end

  describe "compute_commitments/1" do
    test "produces one commitment per coefficient" do
      poly = Protocol.generate_polynomial(2)
      commitments = Protocol.compute_commitments(poly)
      assert length(commitments) == 3
    end

    test "commitments are 33-byte compressed EC points" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)

      Enum.each(commitments, fn commitment ->
        assert byte_size(commitment) == 33
        <<prefix, _rest::binary-size(32)>> = commitment
        assert prefix in [0x02, 0x03]
      end)
    end
  end

  describe "evaluate_at/2" do
    test "evaluates polynomial at given index" do
      poly = Protocol.generate_polynomial(1)
      share = Protocol.evaluate_at(poly, 1)
      assert byte_size(share) == 32
    end

    test "produces different shares for different indices" do
      poly = Protocol.generate_polynomial(2)
      share1 = Protocol.evaluate_at(poly, 1)
      share2 = Protocol.evaluate_at(poly, 2)
      assert share1 != share2
    end

    test "is deterministic" do
      poly = Protocol.generate_polynomial(1)
      assert Protocol.evaluate_at(poly, 3) == Protocol.evaluate_at(poly, 3)
    end
  end

  describe "verify_share/3" do
    test "verifies valid share" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)
      share = Protocol.evaluate_at(poly, 1)

      assert Protocol.verify_share(share, 1, commitments)
    end

    test "rejects invalid share size" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)

      refute Protocol.verify_share("short", 1, commitments)
    end

    test "rejects zero index" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)
      share = Protocol.evaluate_at(poly, 1)

      refute Protocol.verify_share(share, 0, commitments)
    end

    test "rejects empty commitments" do
      share = :crypto.strong_rand_bytes(32)
      refute Protocol.verify_share(share, 1, [])
    end

    test "rejects non-binary share" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)

      refute Protocol.verify_share(42, 1, commitments)
    end
  end

  describe "compute_federation_key/1" do
    test "produces a 33-byte compressed EC point from valid commitments" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)
      first_commitments = [hd(commitments)]

      key = Protocol.compute_federation_key(first_commitments)
      assert byte_size(key) == 33
      <<prefix, _rest::binary-size(32)>> = key
      assert prefix in [0x02, 0x03]
    end

    test "is deterministic" do
      poly = Protocol.generate_polynomial(1)
      commitments = Protocol.compute_commitments(poly)
      first = [hd(commitments)]

      assert Protocol.compute_federation_key(first) == Protocol.compute_federation_key(first)
    end

    test "raises for non-EC-point inputs" do
      assert_raise ArgumentError, ~r/valid 33-byte compressed EC points/, fn ->
        Protocol.compute_federation_key(["not_a_point"])
      end
    end
  end

  describe "aggregate_shares/1" do
    test "aggregates shares into 32-byte result" do
      poly1 = Protocol.generate_polynomial(1)
      poly2 = Protocol.generate_polynomial(1)

      share1 = Protocol.evaluate_at(poly1, 1)
      share2 = Protocol.evaluate_at(poly2, 1)

      aggregated = Protocol.aggregate_shares([share1, share2])
      assert byte_size(aggregated) == 32
    end

    test "single share aggregates to itself" do
      poly = Protocol.generate_polynomial(1)
      share = Protocol.evaluate_at(poly, 1)

      assert Protocol.aggregate_shares([share]) == share
    end
  end
end
