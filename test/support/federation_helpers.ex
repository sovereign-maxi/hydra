defmodule Hydra.Test.Helpers do
  @moduledoc """
  Test helpers for Hydra tests.
  """

  @doc "Builds a signer-like map with sensible defaults."
  @spec build_signer(keyword()) :: map()
  def build_signer(opts \\ []) do
    id = Keyword.get(opts, :id, random_id())

    %{
      id: id,
      onion_address: Keyword.get(opts, :onion_address, "#{id}.onion"),
      public_key: Keyword.get(opts, :public_key, :crypto.strong_rand_bytes(33)),
      status: :unknown,
      membership: :active
    }
  end

  @doc "Builds a list of n signer maps with unique IDs."
  @spec build_signers(pos_integer()) :: [map()]
  def build_signers(n) do
    Enum.map(1..n, fn _i -> build_signer() end)
  end

  @doc "Generates a random hex ID."
  @spec random_id() :: binary()
  def random_id do
    Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
  end
end
