defmodule Hydra.PubSub do
  @moduledoc """
  Registry-based event publish/subscribe for federation events.

  Wraps `Registry` to provide topic-based pub/sub. Events arrive as
  `{Hydra.PubSub, topic, event}` tuples in the subscriber's
  `handle_info/2`.

  ## Usage

      # In your GenServer
      def init(_) do
        Hydra.PubSub.subscribe(MyApp.FederationPubSub, :quorum)
        {:ok, %{}}
      end

      def handle_info({Hydra.PubSub, :quorum, event}, state) do
        # Handle quorum event
        {:noreply, state}
      end
  """

  @doc "Returns a child spec for the PubSub registry."
  @spec child_spec(keyword()) :: Supervisor.child_spec()
  def child_spec(opts) do
    name = Keyword.fetch!(opts, :name)

    %{
      id: name,
      start: {Registry, :start_link, [[keys: :duplicate, name: name]]}
    }
  end

  @doc "Subscribes the calling process to a topic."
  @spec subscribe(atom(), atom()) :: {:ok, pid()} | {:error, term()}
  def subscribe(registry, topic) do
    Registry.register(registry, topic, [])
  end

  @doc "Publishes an event to all subscribers of the given topic."
  @spec publish(atom(), atom(), term()) :: :ok
  def publish(registry, topic, event) do
    Registry.dispatch(registry, topic, fn entries ->
      for {pid, _value} <- entries do
        send(pid, {Hydra.PubSub, topic, event})
      end
    end)
  end

  @doc """
  Derives the topic for a given event struct.

  Topics: `:signing`.
  """
  @spec topic_for_event(struct()) :: atom()
  def topic_for_event(%{__struct__: module}) do
    module
    |> Module.split()
    |> List.last()
    |> event_name_to_topic()
  end

  defp event_name_to_topic("SigningStarted"), do: :signing
  defp event_name_to_topic("SigningCompleted"), do: :signing
  defp event_name_to_topic("SigningFailed"), do: :signing
  defp event_name_to_topic(_name), do: :unknown
end
