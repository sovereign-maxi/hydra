defmodule Hydra.DKG.Math do
  @moduledoc """
  Secp256k1 scalar field arithmetic and EC point operations.

  Shared math primitives used by `DKG.Protocol`.
  All scalar operations are performed modulo the secp256k1 curve order.
  """

  # secp256k1 curve order (number of points in the group)
  @secp256k1_order 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

  # secp256k1 field prime (p, not the curve order n)
  @secp256k1_field_prime 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

  @doc "Returns the secp256k1 curve order."
  @spec order() :: pos_integer()
  def order, do: @secp256k1_order

  @doc "Returns the secp256k1 field prime."
  @spec field_prime() :: pos_integer()
  def field_prime, do: @secp256k1_field_prime

  @doc "Modular addition: `(a + b) mod m`."
  @spec mod_add(integer(), integer(), pos_integer()) :: non_neg_integer()
  def mod_add(a, b, m), do: Integer.mod(a + b, m)

  @doc "Modular multiplication: `(a * b) mod m`."
  @spec mod_mul(integer(), integer(), pos_integer()) :: non_neg_integer()
  def mod_mul(a, b, m), do: Integer.mod(a * b, m)

  @doc "Modular exponentiation: `base^exp mod m`."
  @spec mod_pow(non_neg_integer(), non_neg_integer(), pos_integer()) :: non_neg_integer()
  def mod_pow(_base, 0, _m), do: 1
  def mod_pow(base, 1, m), do: Integer.mod(base, m)

  def mod_pow(base, exp, m) when is_integer(base) and is_integer(exp) and exp > 0 do
    base_bin = :binary.encode_unsigned(base)
    exp_bin = :binary.encode_unsigned(exp)
    m_bin = :binary.encode_unsigned(m)

    result_bin = :crypto.mod_pow(base_bin, exp_bin, m_bin)
    :binary.decode_unsigned(result_bin, :big)
  end

  @doc "Generates a random non-zero element in the secp256k1 scalar field."
  @spec generate_field_element() :: binary()
  def generate_field_element do
    raw = :crypto.strong_rand_bytes(32)
    val = :binary.decode_unsigned(raw, :big)
    reduced = Integer.mod(val, @secp256k1_order - 1) + 1
    <<reduced::unsigned-big-integer-size(256)>>
  end

  @doc """
  Multiplies the secp256k1 generator point by a scalar.

  Uses the scalar as an ECDH private key and derives the corresponding
  compressed public key (33 bytes).
  """
  @spec scalar_mult_generator(binary()) :: binary()
  def scalar_mult_generator(scalar_bin) when byte_size(scalar_bin) == 32 do
    {pub, _priv} = :crypto.generate_key(:ecdh, :secp256k1, scalar_bin)
    compress_point(pub)
  end

  @doc "Compresses an uncompressed EC point (65 bytes) to compressed form (33 bytes). Already-compressed points pass through."
  @spec compress_point(binary()) :: binary()
  def compress_point(<<0x04, x::binary-size(32), y::binary-size(32)>>) do
    y_int = :binary.decode_unsigned(y, :big)
    prefix = if rem(y_int, 2) == 0, do: 0x02, else: 0x03
    <<prefix, x::binary>>
  end

  def compress_point(<<prefix, _rest::binary-size(32)>> = point) when prefix in [0x02, 0x03] do
    point
  end

  @doc "Returns true if the binary is a valid compressed EC point (33 bytes with 0x02 or 0x03 prefix)."
  @spec valid_compressed_point?(binary()) :: boolean()
  def valid_compressed_point?(<<prefix, _rest::binary-size(32)>>) when prefix in [0x02, 0x03] do
    true
  end

  def valid_compressed_point?(_other), do: false

  @doc """
  Adds two compressed EC points using the secp256k1 curve.

  Uses the algebraic addition formula for Weierstrass curves (y^2 = x^3 + 7).
  Returns the compressed sum point.
  """
  @spec point_add(binary(), binary()) :: {:ok, binary()} | {:error, term()}
  def point_add(point_a, point_b) do
    {xa, ya} = decompress_to_affine(point_a)
    {xb, yb} = decompress_to_affine(point_b)
    p = @secp256k1_field_prime

    if xa == xb do
      if Integer.mod(ya + yb, p) == 0 do
        {:error, :point_at_infinity}
      else
        # Point doubling: lambda = (3*x^2) / (2*y)
        numerator = Integer.mod(3 * xa * xa, p)
        denominator = Integer.mod(2 * ya, p)
        lambda = Integer.mod(numerator * mod_inverse(denominator, p), p)

        xr = Integer.mod(lambda * lambda - 2 * xa, p)
        yr = Integer.mod(lambda * (xa - xr) - ya, p)
        {:ok, affine_to_compressed(xr, yr)}
      end
    else
      lambda = Integer.mod((yb - ya) * mod_inverse(Integer.mod(xb - xa, p), p), p)

      xr = Integer.mod(lambda * lambda - xa - xb, p)
      yr = Integer.mod(lambda * (xa - xr) - ya, p)
      {:ok, affine_to_compressed(xr, yr)}
    end
  rescue
    _error -> {:error, :point_add_failed}
  end

  @doc """
  Multiplies a compressed EC point by a scalar using double-and-add.

  Returns the compressed result point.
  """
  @spec ec_point_mul(binary(), non_neg_integer()) :: {:ok, binary()} | {:error, term()}
  def ec_point_mul(_point, 0), do: {:error, :point_at_infinity}
  def ec_point_mul(point, 1), do: {:ok, point}

  def ec_point_mul(point, scalar) when is_integer(scalar) and scalar > 1 do
    bits = Integer.digits(scalar, 2)
    [_first | rest] = bits

    Enum.reduce_while(rest, {:ok, point}, fn bit, {:ok, acc} ->
      case point_add(acc, acc) do
        {:ok, doubled} ->
          if bit == 1 do
            case point_add(doubled, point) do
              {:ok, result} -> {:cont, {:ok, result}}
              error -> {:halt, error}
            end
          else
            {:cont, {:ok, doubled}}
          end

        error ->
          {:halt, error}
      end
    end)
  end

  @doc """
  Decompresses a 33-byte compressed EC point to 65-byte uncompressed form.
  """
  @spec decompress_point(binary()) :: binary()
  def decompress_point(<<prefix, x_bin::binary-size(32)>>)
      when prefix in [0x02, 0x03] do
    parity = if prefix == 0x02, do: :even, else: :odd
    x = :binary.decode_unsigned(x_bin, :big)
    y = recover_y(x, parity)
    <<0x04, x::unsigned-big-integer-size(256), y::unsigned-big-integer-size(256)>>
  end

  @doc """
  Decompresses a compressed EC point to affine (x, y) integer coordinates.
  """
  @spec decompress_to_affine(binary()) :: {non_neg_integer(), non_neg_integer()}
  def decompress_to_affine(<<0x02, x_bin::binary-size(32)>>) do
    x = :binary.decode_unsigned(x_bin, :big)
    y = recover_y(x, :even)
    {x, y}
  end

  def decompress_to_affine(<<0x03, x_bin::binary-size(32)>>) do
    x = :binary.decode_unsigned(x_bin, :big)
    y = recover_y(x, :odd)
    {x, y}
  end

  # --- Private helpers ---

  defp recover_y(x, parity) do
    p = @secp256k1_field_prime
    # y^2 = x^3 + 7 mod p
    y_squared = Integer.mod(Integer.mod(x * x * x, p) + 7, p)
    # p ≡ 3 (mod 4), so y = y_squared^((p+1)/4) mod p
    exp = div(p + 1, 4)
    y = mod_pow_big(y_squared, exp, p)

    case parity do
      :even -> if Integer.mod(y, 2) == 0, do: y, else: p - y
      :odd -> if Integer.mod(y, 2) == 1, do: y, else: p - y
    end
  end

  defp affine_to_compressed(x, y) do
    prefix = if Integer.mod(y, 2) == 0, do: 0x02, else: 0x03
    <<prefix, x::unsigned-big-integer-size(256)>>
  end

  defp mod_pow_big(base, exp, m) do
    base_bin = :binary.encode_unsigned(base)
    exp_bin = :binary.encode_unsigned(exp)
    m_bin = :binary.encode_unsigned(m)
    :binary.decode_unsigned(:crypto.mod_pow(base_bin, exp_bin, m_bin), :big)
  end

  defp mod_inverse(a, m) do
    # Fermat's little theorem: a^(-1) = a^(m-2) mod m (m is prime)
    mod_pow_big(Integer.mod(a, m), m - 2, m)
  end
end
