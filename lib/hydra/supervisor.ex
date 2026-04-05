defmodule Hydra.Supervisor do
  @moduledoc """
  Supervisor for cryptographic processes.

  Children:
  1. PubSub registry — event distribution
  2. ThresholdSigner — Schnorr signing with pre-loaded keys
  """

  use Supervisor

  @spec start_link(keyword()) :: Supervisor.on_start()
  def start_link(opts) do
    Supervisor.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @impl Supervisor
  def init(opts) do
    transport = Keyword.fetch!(opts, :transport)
    store = Keyword.fetch!(opts, :store)
    signer_id = Keyword.fetch!(opts, :signer_id)
    n = Keyword.fetch!(opts, :n)
    t = Keyword.fetch!(opts, :t)
    pubsub_name = Keyword.get(opts, :pubsub_name, Hydra.PubSub.Registry)

    children = [
      {Hydra.PubSub, name: pubsub_name},
      {Hydra.ThresholdSigner,
       transport: transport,
       store: store,
       pubsub: pubsub_name,
       signer_id: signer_id,
       n: n,
       threshold: t}
    ]

    Supervisor.init(children, strategy: :rest_for_one)
  end
end
