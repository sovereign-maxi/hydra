defmodule Hydra.DKG.Protocol do
  @moduledoc """
  Pure FROST DKG protocol logic.

  Implements the polynomial, commitment, and verification math for
  distributed key generation using secp256k1 elliptic curve operations.

  ## Cryptographic Primitives

  - **Commitments**: Feldman VSS commitments computed as `G * coefficient`
    via the Hydra.Frost NIF (secp256k1 generator point multiplication).
  - **Polynomial evaluation**: Real modular arithmetic in the secp256k1
    scalar field (mod n).
  - **Share verification**: Full Feldman VSS verification via the NIF,
    checking `G * share == product(commitment_i ^ (x^i))`.
  - **Share aggregation**: Modular addition via the NIF in the secp256k1
    scalar field.
  - **Federation key**: EC point addition of all first commitments via NIF.

  ## Protocol Phases

  1. **Commitment**: Each signer generates a random polynomial of degree
     t-1, computes Feldman commitments, and broadcasts them.
  2. **Distribution**: Each signer evaluates their polynomial at each
     peer's index and sends the encrypted share via unicast.
  3. **Verification**: Each signer verifies received shares against
     commitments and computes the federation public key.
  """

  alias Hydra.DKG.Math
  alias Hydra.Frost

  require Logger

  @doc "Generates a polynomial of degree t-1 with random coefficients in the secp256k1 scalar field."
  @spec generate_polynomial(pos_integer()) :: [binary()]
  def generate_polynomial(degree) do
    Enum.map(0..degree, fn _i ->
      Math.generate_field_element()
    end)
  end

  @doc """
  Computes Feldman VSS commitments for polynomial coefficients.

  Each commitment is `G * coefficient` — the secp256k1 generator point
  multiplied by the coefficient scalar. This is computed by using the
  coefficient as a private key and deriving the corresponding public key
  (compressed, 33 bytes).
  """
  @spec compute_commitments([binary()]) :: [binary()]
  def compute_commitments(polynomial) do
    Enum.map(polynomial, fn coeff ->
      {:ok, point} = Frost.scalar_mult_generator(coeff)
      point
    end)
  end

  @doc """
  Evaluates polynomial at a given index using real modular arithmetic.

  Computes `f(x) = sum(coeff_i * x^i) mod n` where n is the secp256k1 curve order.
  Used to generate shares: `share_j = f(j)` for each signer j.

  Returns a 32-byte big-endian binary representing the scalar result.
  """
  @spec evaluate_at([binary()], pos_integer()) :: binary()
  def evaluate_at(polynomial, index) when is_integer(index) and index > 0 do
    order = Math.order()
    x = rem(index, order)

    result =
      polynomial
      |> Enum.with_index()
      |> Enum.reduce(0, fn {coeff_bin, power}, acc ->
        coeff = :binary.decode_unsigned(coeff_bin, :big)
        x_pow = Math.mod_pow(x, power, order)
        term = Math.mod_mul(coeff, x_pow, order)
        Math.mod_add(acc, term, order)
      end)

    <<result::unsigned-big-integer-size(256)>>
  end

  @doc """
  Verifies a share against the published Feldman VSS commitments.

  Full Feldman VSS verification via NIF checks that:

      G * share == product(commitment_i ^ (x^i)) for i = 0..degree
  """
  @spec verify_share(binary(), pos_integer(), [binary()]) :: boolean()
  def verify_share(share, index, commitments) when is_binary(share) and is_integer(index) do
    with true <- byte_size(share) == 32,
         true <- index > 0,
         true <- is_list(commitments) and commitments != [],
         true <- Enum.all?(commitments, &Math.valid_compressed_point?/1),
         share_int = :binary.decode_unsigned(share, :big),
         true <- share_int > 0 and share_int < Math.order() do
      case Frost.dkg_verify_share(share, index, commitments) do
        :ok ->
          true

        {:error, reason} ->
          Logger.warning(
            "Protocol: Feldman VSS verification failed for index #{index} — " <>
              "#{inspect(reason)}"
          )

          false
      end
    else
      _mismatch -> false
    end
  end

  def verify_share(_share, _index, _commitments), do: false

  @doc """
  Computes the federation public key from all signers' first commitments.

  Performs real EC point addition of all first commitment points via NIF.
  """
  @spec compute_federation_key([binary()]) :: binary()
  def compute_federation_key(first_commitments) do
    unless Enum.all?(first_commitments, &Math.valid_compressed_point?/1) do
      raise ArgumentError, "all commitments must be valid 33-byte compressed EC points"
    end

    {:ok, group_key} = Frost.dkg_compute_group_pubkey(first_commitments)
    group_key
  end

  @doc """
  Aggregates secret shares from all peers into the signer's secret share.

  Performs modular addition in the secp256k1 scalar field via NIF:
  `aggregate = sum(share_i) mod n`
  """
  @spec aggregate_shares([binary()]) :: binary()
  def aggregate_shares(shares) do
    {:ok, aggregated} = Frost.dkg_aggregate_shares(shares)
    aggregated
  end
end
