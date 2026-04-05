defmodule Hydra.Store do
  @moduledoc """
  Persistence behaviour for federation data.

  The host application implements this behaviour to provide storage for
  key shares and federation configuration.
  """

  @doc "Stores encrypted key share data under the given label."
  @callback store_key_share(binary(), binary()) :: :ok | {:error, term()}

  @doc "Loads encrypted key share data by label."
  @callback load_key_share(binary()) :: {:ok, binary()} | {:error, :not_found}

  @doc "Deletes a key share by label."
  @callback delete_key_share(binary()) :: :ok | {:error, term()}

  @doc "Stores a federation config."
  @callback store_config(map()) :: :ok | {:error, term()}

  @doc "Retrieves a federation config by epoch."
  @callback get_config(non_neg_integer()) :: {:ok, map()} | {:error, :not_found}

  @doc "Returns the latest stored federation config."
  @callback latest_config() :: {:ok, map()} | {:error, :not_found}

  @doc "Returns all stored federation configs ordered by epoch."
  @callback config_history() :: {:ok, [map()]}
end
