defmodule Hydra.DKG.MathTest do
  use ExUnit.Case, async: true

  alias Hydra.DKG.Math

  describe "order/0" do
    test "returns the secp256k1 curve order" do
      order = Math.order()
      assert is_integer(order)
      assert order > 0
      # Known secp256k1 order value
      assert order == 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    end
  end

  describe "mod_add/3" do
    test "adds two numbers modulo m" do
      assert Math.mod_add(3, 4, 5) == 2
      assert Math.mod_add(0, 0, 7) == 0
    end

    test "handles values at the modulus boundary" do
      m = Math.order()
      assert Math.mod_add(m - 1, 1, m) == 0
      assert Math.mod_add(m - 1, 2, m) == 1
    end
  end

  describe "mod_mul/3" do
    test "multiplies two numbers modulo m" do
      assert Math.mod_mul(3, 4, 5) == 2
      assert Math.mod_mul(7, 8, 10) == 6
    end

    test "handles zero" do
      assert Math.mod_mul(0, 100, 7) == 0
      assert Math.mod_mul(100, 0, 7) == 0
    end
  end

  describe "mod_pow/3" do
    test "computes base^0 = 1" do
      assert Math.mod_pow(42, 0, 7) == 1
    end

    test "computes base^1 = base mod m" do
      assert Math.mod_pow(10, 1, 7) == 3
    end

    test "computes modular exponentiation" do
      # 2^10 = 1024, 1024 mod 1000 = 24
      assert Math.mod_pow(2, 10, 1000) == 24
    end

    test "handles large exponents via :crypto.mod_pow" do
      m = Math.order()
      # Fermat's little theorem: a^(p-1) = 1 mod p for prime p
      # secp256k1 order is prime, so a^(order-1) mod order = 1 for any a in [1, order-1]
      assert Math.mod_pow(42, m - 1, m) == 1
    end
  end

  describe "generate_field_element/0" do
    test "returns a 32-byte binary" do
      elem = Math.generate_field_element()
      assert byte_size(elem) == 32
    end

    test "returns non-zero values" do
      elem = Math.generate_field_element()
      assert :binary.decode_unsigned(elem, :big) > 0
    end

    test "returns values less than the curve order" do
      elem = Math.generate_field_element()
      assert :binary.decode_unsigned(elem, :big) < Math.order()
    end

    test "generates different values on successive calls" do
      a = Math.generate_field_element()
      b = Math.generate_field_element()
      refute a == b
    end
  end

  describe "scalar_mult_generator/1" do
    test "returns a 33-byte compressed EC point" do
      scalar = Math.generate_field_element()
      point = Math.scalar_mult_generator(scalar)
      assert byte_size(point) == 33
      <<prefix, _rest::binary-size(32)>> = point
      assert prefix in [0x02, 0x03]
    end

    test "is deterministic" do
      scalar = Math.generate_field_element()
      assert Math.scalar_mult_generator(scalar) == Math.scalar_mult_generator(scalar)
    end

    test "different scalars produce different points" do
      a = Math.generate_field_element()
      b = Math.generate_field_element()
      refute Math.scalar_mult_generator(a) == Math.scalar_mult_generator(b)
    end
  end

  describe "compress_point/1" do
    test "compresses an uncompressed point" do
      scalar = Math.generate_field_element()
      {pub, _priv} = :crypto.generate_key(:ecdh, :secp256k1, scalar)
      # pub is uncompressed (65 bytes: 0x04 || x || y)
      assert byte_size(pub) == 65
      compressed = Math.compress_point(pub)
      assert byte_size(compressed) == 33
      <<prefix, _rest::binary-size(32)>> = compressed
      assert prefix in [0x02, 0x03]
    end

    test "passes through already-compressed points" do
      scalar = Math.generate_field_element()
      compressed = Math.scalar_mult_generator(scalar)
      assert Math.compress_point(compressed) == compressed
    end
  end

  describe "valid_compressed_point?/1" do
    test "returns true for valid compressed points" do
      scalar = Math.generate_field_element()
      point = Math.scalar_mult_generator(scalar)
      assert Math.valid_compressed_point?(point)
    end

    test "returns false for invalid data" do
      refute Math.valid_compressed_point?("short")
      refute Math.valid_compressed_point?(<<0x04, 0::256>>)
      refute Math.valid_compressed_point?(<<0x00, 0::256>>)
    end
  end
end
