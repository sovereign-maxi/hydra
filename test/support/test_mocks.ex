defmodule Hydra.Test.MockTransport do
  @moduledoc false
  @behaviour Hydra.Transport

  @impl Hydra.Transport
  def broadcast(_type, _payload), do: :ok

  @impl Hydra.Transport
  def send_message(_to, _type, _payload), do: :ok

  @impl Hydra.Transport
  def connected_peers, do: []
end

defmodule Hydra.Test.MockStore do
  @moduledoc false
  @behaviour Hydra.Store

  @impl Hydra.Store
  def store_key_share(_label, _data), do: :ok
  @impl Hydra.Store
  def load_key_share(_label), do: {:error, :not_found}
  @impl Hydra.Store
  def delete_key_share(_label), do: :ok
  @impl Hydra.Store
  def store_config(_config), do: :ok
  @impl Hydra.Store
  def get_config(_epoch), do: {:error, :not_found}
  @impl Hydra.Store
  def latest_config, do: {:error, :not_found}
  @impl Hydra.Store
  def config_history, do: {:ok, []}
end

defmodule Hydra.Test.StatefulMockStore do
  @moduledoc """
  ETS-backed mock store that actually persists data.

  Used for round-trip ceremony tests where key shares must survive
  store/load cycles. Thread-safe via public ETS table.
  """
  @behaviour Hydra.Store

  @table :hydra_stateful_mock_store

  @spec ensure_table() :: :ok
  def ensure_table do
    if :ets.whereis(@table) == :undefined do
      try do
        :ets.new(@table, [:named_table, :set, :public])
      catch
        :error, :badarg -> :ok
      end
    end

    :ok
  end

  @spec reset() :: :ok
  def reset do
    ensure_table()
    :ets.delete_all_objects(@table)
    :ok
  end

  @impl Hydra.Store
  def store_key_share(label, data) do
    ensure_table()
    :ets.insert(@table, {{:key_share, label}, data})
    :ok
  end

  @impl Hydra.Store
  def load_key_share(label) do
    ensure_table()

    case :ets.lookup(@table, {:key_share, label}) do
      [{_key, data}] -> {:ok, data}
      [] -> {:error, :not_found}
    end
  end

  @impl Hydra.Store
  def delete_key_share(label) do
    ensure_table()
    :ets.delete(@table, {:key_share, label})
    :ok
  end

  @impl Hydra.Store
  def store_config(config) do
    ensure_table()
    epoch = Map.get(config, :dkg_epoch, 0)
    :ets.insert(@table, {{:config, epoch}, config})
    :ets.insert(@table, {:latest_config, config})
    :ok
  end

  @impl Hydra.Store
  def get_config(epoch) do
    ensure_table()

    case :ets.lookup(@table, {:config, epoch}) do
      [{_key, config}] -> {:ok, config}
      [] -> {:error, :not_found}
    end
  end

  @impl Hydra.Store
  def latest_config do
    ensure_table()

    case :ets.lookup(@table, :latest_config) do
      [{_key, config}] -> {:ok, config}
      [] -> {:error, :not_found}
    end
  end

  @impl Hydra.Store
  def config_history, do: {:ok, []}
end
