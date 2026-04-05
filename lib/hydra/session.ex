defmodule Hydra.Session do
  @moduledoc """
  Individual FROST/ROAST signing session state machine.

  Lifecycle: `:collecting_nonces` -> `:collecting_partials` -> `:complete` | `:failed`

  Each session tracks nonce commitments and partial signatures from
  participating signers.
  """

  @enforce_keys [:id, :message, :threshold]
  defstruct [
    :id,
    :message,
    :threshold,
    :coordinator_id,
    :aggregated_signature,
    :created_at,
    phase: :collecting_nonces,
    nonce_commitments: %{},
    partial_signatures: %{},
    participant_ids: nil,
    round_timeout_ms: 30_000,
    max_retries: 3,
    retry_count: 0,
    timeout_at: nil
  ]

  @type phase :: :collecting_nonces | :collecting_partials | :complete | :failed

  @type t :: %__MODULE__{
          id: binary(),
          message: binary(),
          threshold: pos_integer(),
          coordinator_id: binary() | nil,
          phase: phase(),
          nonce_commitments: %{binary() => binary()},
          partial_signatures: %{binary() => binary()},
          participant_ids: MapSet.t(binary()) | nil,
          round_timeout_ms: pos_integer(),
          max_retries: non_neg_integer(),
          aggregated_signature: binary() | nil,
          retry_count: non_neg_integer(),
          created_at: integer(),
          timeout_at: integer() | nil
        }

  @round_timeout_ms 30_000
  @max_retries 3

  @doc "Creates a new signing session."
  @spec new(binary(), binary(), pos_integer(), binary(), keyword()) :: t()
  def new(session_id, message, threshold, coordinator_id, opts \\ []) do
    now = System.monotonic_time(:millisecond)
    round_timeout = Keyword.get(opts, :round_timeout_ms, @round_timeout_ms)

    %__MODULE__{
      id: session_id,
      message: message,
      threshold: threshold,
      coordinator_id: coordinator_id,
      participant_ids: Keyword.get(opts, :participant_ids),
      round_timeout_ms: round_timeout,
      max_retries: Keyword.get(opts, :max_retries, @max_retries),
      created_at: now,
      timeout_at: now + round_timeout
    }
  end

  @doc "Records a nonce commitment from a signer."
  @spec add_nonce(t(), binary(), binary()) :: t()
  def add_nonce(%__MODULE__{phase: :collecting_nonces} = session, signer_id, nonce) do
    if valid_participant?(session.participant_ids, signer_id) and
         not Map.has_key?(session.nonce_commitments, signer_id) do
      # First nonce from this signer — accept. Duplicates are rejected
      # to prevent nonce replacement attacks (RFC 4.3, commit-then-reveal).
      commitments = Map.put(session.nonce_commitments, signer_id, nonce)
      session = %{session | nonce_commitments: commitments}

      if map_size(commitments) >= session.threshold do
        %{
          session
          | phase: :collecting_partials,
            timeout_at: System.monotonic_time(:millisecond) + session.round_timeout_ms
        }
      else
        session
      end
    else
      session
    end
  end

  def add_nonce(session, _signer_id, _nonce), do: session

  @doc "Records a partial signature from a signer."
  @spec add_partial(t(), binary(), binary()) :: t()
  def add_partial(%__MODULE__{phase: :collecting_partials} = session, signer_id, partial_sig) do
    if valid_participant?(session.participant_ids, signer_id) and
         not Map.has_key?(session.partial_signatures, signer_id) do
      # First partial from this signer — accept. Duplicates rejected.
      partials = Map.put(session.partial_signatures, signer_id, partial_sig)
      session = %{session | partial_signatures: partials}

      if map_size(partials) >= session.threshold do
        aggregated = aggregate_partials(partials, session.message)
        %{session | phase: :complete, aggregated_signature: aggregated}
      else
        session
      end
    else
      session
    end
  end

  def add_partial(session, _signer_id, _partial_sig), do: session

  @doc "Checks if the session has timed out."
  @spec timed_out?(t()) :: boolean()
  def timed_out?(%__MODULE__{timeout_at: nil}), do: false

  def timed_out?(%__MODULE__{timeout_at: timeout_at}) do
    System.monotonic_time(:millisecond) > timeout_at
  end

  @doc "Returns true if the session can be retried."
  @spec retriable?(t()) :: boolean()
  def retriable?(%__MODULE__{retry_count: count, max_retries: max}), do: count < max

  @doc "Resets the session for a retry with a new coordinator."
  @spec retry(t(), binary()) :: t()
  def retry(%__MODULE__{} = session, new_coordinator_id) do
    %{
      session
      | phase: :collecting_nonces,
        nonce_commitments: %{},
        partial_signatures: %{},
        coordinator_id: new_coordinator_id,
        retry_count: session.retry_count + 1,
        timeout_at: System.monotonic_time(:millisecond) + session.round_timeout_ms
    }
  end

  @doc "Returns true if the session is complete."
  @spec complete?(t()) :: boolean()
  def complete?(%__MODULE__{phase: :complete}), do: true
  def complete?(_session), do: false

  # --- Private ---

  defp valid_participant?(nil, _signer_id), do: true
  defp valid_participant?(ids, signer_id), do: MapSet.member?(ids, signer_id)

  # Mock aggregation for non-FROST mode (testing only).
  # Real FROST aggregation happens in ThresholdSigner.frost_aggregate/2.
  defp aggregate_partials(partials, message) do
    data =
      partials
      |> Enum.sort_by(fn {id, _sig} -> id end)
      |> Enum.map(fn {_id, sig} -> sig end)
      |> IO.iodata_to_binary()

    :crypto.hash(:sha256, data <> message)
  end
end
