defmodule Hydra.Transport do
  @moduledoc """
  Network transport behaviour for federation messaging.

  The host application implements this behaviour to provide peer-to-peer
  communication between peers. The federation package never opens
  network connections directly.
  """

  @doc "Sends a message to a specific peer."
  @callback send_message(peer_id :: binary(), type :: atom(), payload :: term()) ::
              :ok | {:error, term()}

  @doc "Broadcasts a message to all connected peers."
  @callback broadcast(type :: atom(), payload :: term()) :: :ok | {:error, term()}

  @doc "Returns the list of currently connected peer IDs."
  @callback connected_peers() :: [binary()]
end
