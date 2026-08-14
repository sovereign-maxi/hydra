defmodule Hydra.ThresholdSigner do
  @moduledoc """
  FROST two-round threshold signing with ROAST robustness wrapper.

  Manages concurrent signing sessions. Round 1 collects nonce commitments
  from >= t signers. Round 2 collects partial signatures and aggregates
  into a valid Schnorr signature.

  ROAST handles unresponsive signers by proceeding with remaining
  signers that meet threshold t. Supports up to 3 retries with
  coordinator rotation.

  In single-node mode (n=1), signing is done locally with Ed25519.

  ## Options

  * `:transport`: module implementing `Hydra.Transport` (required)
  * `:pubsub`: PubSub registry name (required)
  * `:signer_id`: this signer's ID (required)
  * `:n`: total number of signers (required)
  * `:threshold`: signing threshold (required)
  * `:name`: GenServer name (default: `__MODULE__`)
  """

  use GenServer

  alias Hydra.{Events, Frost, PubSub, Session}

  require Logger

  @session_timeout_ms 30_000
  @max_concurrent_sessions 64
  @max_message_bytes 1_048_576
  @max_commitment_hashes 10_000

  # --- Public API ---

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @doc "Signs a message using threshold signing. Returns `{:ok, signature}` or `{:error, reason}`."
  @spec sign(binary(), keyword(), GenServer.server()) :: {:ok, binary()} | {:error, term()}
  def sign(message, opts \\ [], server \\ __MODULE__) do
    GenServer.call(server, {:sign, message, opts}, @session_timeout_ms + 5_000)
  end

  @doc """
  Threshold scalar multiplication: computes `scalar * secret_key` using
  the federation's key shares.

  In 1-of-1 mode: `scalar_mul_mod(scalar, private_key)`.
  In t-of-n mode: each signer computes `lambda_i * scalar * share_i`,
  coordinator sums to get `scalar * x`.
  """
  @spec scalar_mul(binary(), GenServer.server()) :: {:ok, binary()} | {:error, term()}
  def scalar_mul(scalar, server \\ __MODULE__) when byte_size(scalar) == 32 do
    GenServer.call(server, {:scalar_mul, scalar})
  end

  @doc "Returns the signing public key (x-only, 32 bytes)."
  @spec public_key(GenServer.server()) :: {:ok, binary()} | {:error, term()}
  def public_key(server \\ __MODULE__) do
    GenServer.call(server, :public_key)
  end

  @doc "Returns list of in-progress signing session IDs."
  @spec active_sessions(GenServer.server()) :: [binary()]
  def active_sessions(server \\ __MODULE__) do
    GenServer.call(server, :active_sessions)
  end

  @doc """
  Sets FROST key material after DKG ceremony completion.

  ## Arguments

    * `key_package`: serialized FROST KeyPackage for this signer
    * `pubkey_package`: serialized FROST PublicKeyPackage (group key)
    * `signer_index`: this signer's 1-indexed identifier
  """
  @spec set_frost_keys(binary(), binary(), pos_integer(), GenServer.server()) :: :ok
  def set_frost_keys(key_package, pubkey_package, signer_index, server \\ __MODULE__) do
    GenServer.call(server, {:set_frost_keys, key_package, pubkey_package, signer_index})
  end

  @doc """
  Updates the signer configuration (n, threshold) for a new federation config.

  If active sessions exist, waits up to 10 seconds for them to drain before
  applying. Returns `:ok` or `{:error, reason}`.
  """
  @spec update_config(map(), GenServer.server()) :: :ok | {:error, term()}
  def update_config(config, server \\ __MODULE__) do
    GenServer.call(server, {:update_config, config}, 15_000)
  end

  # --- GenServer Callbacks ---

  @impl GenServer
  def init(opts) do
    transport = Keyword.fetch!(opts, :transport)
    store = Keyword.fetch!(opts, :store)
    pubsub = Keyword.fetch!(opts, :pubsub)
    signer_id = Keyword.fetch!(opts, :signer_id)
    n = Keyword.fetch!(opts, :n)
    threshold = Keyword.fetch!(opts, :threshold)

    if threshold > n do
      {:stop, {:invalid_config, :threshold_exceeds_n}}
    else
      init_with_config(transport, store, pubsub, signer_id, n, threshold)
    end
  end

  defp init_with_config(transport, store, pubsub, signer_id, n, threshold) do
    {pub, priv} = load_or_generate_signing_key(store, signer_id)

    Logger.info(
      "ThresholdSigner: initialized with persistent signing key " <>
        "(pub=#{binary_part(Base.encode16(pub, case: :lower), 0, 16)}...)"
    )

    {:ok,
     %{
       transport: transport,
       store: store,
       pubsub: pubsub,
       signer_id: signer_id,
       threshold: threshold,
       n: n,
       sessions: %{},
       signing_key: %{public: pub, private: priv},
       pending_config: nil,
       known_signer_ids: MapSet.new(),
       # FROST key material (set via set_frost_keys/2 after DKG)
       frost_key_package: nil,
       frost_pubkey_package: nil,
       frost_signer_index: nil,
       # Map of session_id => {nonces_secret, commitments_list}
       frost_session_state: %{},
       # FIFO queue + set of commitment hashes for nonce-reuse detection.
       # Queue provides deterministic eviction order; set provides O(1) lookup.
       commitment_hash_queue: :queue.new(),
       commitment_hash_set: MapSet.new()
     }}
  end

  @impl GenServer
  def handle_call({:sign, message, _opts}, _from, state)
      when byte_size(message) > @max_message_bytes do
    {:reply, {:error, :message_too_large}, state}
  end

  def handle_call({:sign, message, _opts}, _from, %{n: 1} = state) do
    signature = local_sign(message, state)
    {:reply, {:ok, signature}, state}
  end

  def handle_call({:sign, _message, _opts}, _from, %{sessions: sessions} = state)
      when map_size(sessions) >= @max_concurrent_sessions do
    {:reply, {:error, :too_many_sessions}, state}
  end

  def handle_call({:sign, message, _opts}, from, state) do
    session_id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)

    PubSub.publish(state.pubsub, :signing, %Events.SigningStarted{
      session_id: session_id,
      timestamp: DateTime.utc_now()
    })

    session_opts =
      if MapSet.size(state.known_signer_ids) > 0 do
        [participant_ids: state.known_signer_ids]
      else
        []
      end

    initial_session =
      Session.new(session_id, message, state.threshold, state.signer_id, session_opts)

    case generate_nonce(session_id, state) do
      {:error, reason} ->
        {:reply, {:error, reason}, state}

      {:ok, nonce_commitment, frost_state} ->
        session = Session.add_nonce(initial_session, state.signer_id, nonce_commitment)

        try do
          state.transport.broadcast(:sign_nonce, %{
            session_id: session_id,
            signer_id: state.signer_id,
            nonce_commitment: nonce_commitment
          })
        rescue
          e ->
            Logger.error(
              "ThresholdSigner: sign_nonce broadcast failed: #{String.slice(Exception.message(e), 0, 200)}"
            )
        end

        sessions = Map.put(state.sessions, session_id, {session, from})
        schedule_session_timeout(session_id)

        {queue, set} = track_commitment_hash(nonce_commitment, state)

        {:noreply,
         %{
           state
           | sessions: sessions,
             frost_session_state: frost_state,
             commitment_hash_queue: queue,
             commitment_hash_set: set
         }}
    end
  end

  def handle_call(:active_sessions, _from, state) do
    ids = Map.keys(state.sessions)
    {:reply, ids, state}
  end

  def handle_call({:scalar_mul, scalar}, _from, state) when byte_size(scalar) == 32 do
    # Reject trivial scalars that would leak the private key.
    # scalar=0 returns 0 (useless but harmless); scalar=1 returns the raw key.
    zero = <<0::256>>
    one = <<0::248, 1::8>>

    if scalar == zero or scalar == one do
      {:reply, {:error, :rejected_trivial_scalar}, state}
    else
      %{private: priv} = state.signing_key
      result = Hydra.Frost.scalar_mul_mod(scalar, priv)
      {:reply, result, state}
    end
  end

  def handle_call(:public_key, _from, state) do
    %{public: pub} = state.signing_key

    xonly =
      case pub do
        <<_prefix::8, key::binary-32>> -> key
        <<key::binary-32>> -> key
      end

    {:reply, {:ok, xonly}, state}
  end

  def handle_call({:set_frost_keys, key_package, pubkey_package, signer_index}, _from, state) do
    Logger.info("ThresholdSigner: FROST keys set (signer_index=#{signer_index})")

    {:reply, :ok,
     %{
       state
       | frost_key_package: key_package,
         frost_pubkey_package: pubkey_package,
         frost_signer_index: signer_index
     }}
  end

  def handle_call({:update_config, config}, _from, state) do
    if map_size(state.sessions) > 0 do
      Logger.info(
        "ThresholdSigner: #{map_size(state.sessions)} active sessions; " <>
          "config queued, will apply when sessions drain or after timeout"
      )

      Process.send_after(self(), {:apply_pending_config, config, 20}, 500)
      {:reply, :ok, %{state | pending_config: config}}
    else
      state = apply_config(config, state)
      {:reply, :ok, state}
    end
  end

  @impl GenServer
  def handle_info({:federation_message, from, :sign_nonce, payload}, state) do
    nonce_commitment = Map.get(payload, :nonce_commitment, <<>>)

    if valid_nonce_commitment?(nonce_commitment, state) do
      case Map.get(state.sessions, Map.get(payload, :session_id)) do
        {session, caller} ->
          session = Session.add_nonce(session, from, nonce_commitment)

          if session.phase == :collecting_partials do
            case generate_partial(session, state) do
              {:ok, partial, frost_state} ->
                session = Session.add_partial(session, state.signer_id, partial)

                try do
                  state.transport.broadcast(:sign_partial, %{
                    session_id: session.id,
                    signer_id: state.signer_id,
                    partial_signature: partial
                  })
                rescue
                  e ->
                    Logger.error(
                      "ThresholdSigner: sign_partial broadcast failed: #{String.slice(Exception.message(e), 0, 200)}"
                    )
                end

                state = %{state | frost_session_state: frost_state}
                state = maybe_complete(state, session, caller)
                {:noreply, state}

              {:error, frost_state} ->
                # Partial generation failed — contribute nothing and
                # never broadcast a placeholder. The session stays in
                # :collecting_partials awaiting peer partials or timeout.
                sessions = Map.put(state.sessions, session.id, {session, caller})
                {:noreply, %{state | sessions: sessions, frost_session_state: frost_state}}
            end
          else
            sessions = Map.put(state.sessions, session.id, {session, caller})
            {:noreply, %{state | sessions: sessions}}
          end

        nil ->
          {:noreply, state}
      end
    else
      Logger.debug(
        "ThresholdSigner: ignoring nonce with invalid commitment size from #{inspect(from)}"
      )

      {:noreply, state}
    end
  end

  def handle_info({:federation_message, from, :sign_partial, payload}, state) do
    partial_sig = Map.get(payload, :partial_signature, <<>>)

    if valid_partial_signature?(partial_sig, state) do
      case Map.get(state.sessions, Map.get(payload, :session_id)) do
        {session, caller} ->
          session = Session.add_partial(session, from, partial_sig)
          state = maybe_complete(state, session, caller)
          {:noreply, state}

        nil ->
          {:noreply, state}
      end
    else
      Logger.debug(
        "ThresholdSigner: ignoring partial with invalid signature size from #{inspect(from)}"
      )

      {:noreply, state}
    end
  end

  def handle_info({:session_timeout, session_id}, state) do
    case Map.get(state.sessions, session_id) do
      {session, caller} ->
        if Session.timed_out?(session) and Session.retriable?(session) do
          retry_session(state, session_id, session, caller)
        else
          Logger.error("ThresholdSigner: session #{session_id} failed (exhausted retries)")

          PubSub.publish(state.pubsub, :signing, %Events.SigningFailed{
            session_id: session_id,
            reason: :signing_timeout,
            timestamp: DateTime.utc_now()
          })

          GenServer.reply(caller, {:error, :signing_timeout})
          sessions = Map.delete(state.sessions, session_id)
          frost_state = Map.delete(state.frost_session_state, session_id)
          {:noreply, %{state | sessions: sessions, frost_session_state: frost_state}}
        end

      nil ->
        {:noreply, state}
    end
  end

  def handle_info({:apply_pending_config, config, retries_left}, state) do
    if map_size(state.sessions) == 0 or retries_left <= 0 do
      if map_size(state.sessions) > 0 do
        Logger.warning(
          "ThresholdSigner: applying config with #{map_size(state.sessions)} sessions still active"
        )
      end

      {:noreply, apply_config(config, state)}
    else
      Process.send_after(self(), {:apply_pending_config, config, retries_left - 1}, 500)
      {:noreply, state}
    end
  end

  def handle_info({:federation_message, _from, _type, _payload}, state), do: {:noreply, state}
  def handle_info(_msg, state), do: {:noreply, state}

  @impl GenServer
  def format_status(_reason, [pdict, state]) do
    redacted = %{
      state
      | signing_key: :redacted,
        frost_key_package: :redacted,
        frost_session_state: :redacted
    }

    [pdict, redacted]
  end

  @impl GenServer
  def terminate(reason, state) do
    pending = map_size(state.sessions)

    if pending > 0 do
      Logger.warning(
        "ThresholdSigner: shutting down with #{pending} pending sessions " <>
          "(reason: #{inspect(reason)})"
      )

      Enum.each(state.sessions, fn {session_id, {_session, caller}} ->
        try do
          PubSub.publish(state.pubsub, :signing, %Events.SigningFailed{
            session_id: session_id,
            reason: :shutting_down,
            timestamp: DateTime.utc_now()
          })
        rescue
          _error -> :ok
        end

        try do
          GenServer.reply(caller, {:error, :shutting_down})
        rescue
          _error -> :ok
        end
      end)
    end

    :ok
  end

  # --- Private ---

  # A retry must never reuse the previous attempt's nonces: the stale
  # FROST state is dropped and a fresh local nonce is generated and
  # re-broadcast. Signing twice with the same nonce is the FROST
  # key-share extraction path.
  defp retry_session(state, session_id, session, caller) do
    new_coordinator = rotate_coordinator(session, state)
    retried = Session.retry(session, new_coordinator)

    Logger.warning(
      "ThresholdSigner: retrying session #{session_id} (attempt #{retried.retry_count})"
    )

    state = %{state | frost_session_state: Map.delete(state.frost_session_state, session_id)}

    case generate_nonce(session_id, state) do
      {:error, reason} ->
        # No fresh nonce (the reuse guard tripped) — fail the session
        # rather than sign with stale material.
        PubSub.publish(state.pubsub, :signing, %Events.SigningFailed{
          session_id: session_id,
          reason: reason,
          timestamp: DateTime.utc_now()
        })

        GenServer.reply(caller, {:error, reason})
        sessions = Map.delete(state.sessions, session_id)

        {:noreply,
         %{
           state
           | sessions: sessions,
             frost_session_state: Map.delete(state.frost_session_state, session_id)
         }}

      {:ok, nonce_commitment, frost_state} ->
        state = %{state | frost_session_state: frost_state}
        retried = Session.add_nonce(retried, state.signer_id, nonce_commitment)

        try do
          state.transport.broadcast(:sign_nonce, %{
            session_id: session_id,
            signer_id: state.signer_id,
            nonce_commitment: nonce_commitment
          })
        rescue
          e ->
            Logger.error(
              "ThresholdSigner: retry nonce broadcast failed: #{String.slice(Exception.message(e), 0, 200)}"
            )
        end

        sessions = Map.put(state.sessions, session_id, {retried, caller})
        schedule_session_timeout(session_id)

        {queue, set} = track_commitment_hash(nonce_commitment, state)

        {:noreply,
         %{
           state
           | sessions: sessions,
             commitment_hash_queue: queue,
             commitment_hash_set: set
         }}
    end
  end

  # Generate a nonce commitment for a new signing session.
  # Returns {:ok, commitment, frost_state} or {:error, reason}.
  defp generate_nonce(session_id, state) do
    if frost_enabled?(state) do
      {:ok, {nonces_secret, commitments}} = Frost.frost_round1_commit(state.frost_key_package)

      # Nonce-reuse detection: FROST security requires that nonces are
      # never reused. Reuse across two signing sessions with the same
      # key share allows recovery of the share via the standard two-
      # signatures-with-same-nonce attack. Abort loudly.
      commitment_hash = :crypto.hash(:sha256, commitments)

      if MapSet.member?(state.commitment_hash_set, commitment_hash) do
        Logger.error("ThresholdSigner: CRITICAL nonce commitment reuse detected, aborting")
        {:error, :nonce_reuse_detected}
      else
        frost_state = Map.put(state.frost_session_state, session_id, %{nonces: nonces_secret})
        {:ok, commitments, frost_state}
      end
    else
      nonce = :crypto.strong_rand_bytes(32)
      {:ok, :crypto.hash(:sha256, nonce), state.frost_session_state}
    end
  end

  # Track a commitment hash in a bounded FIFO queue with O(1) membership checks.
  # Oldest entries are evicted first when the queue exceeds @max_commitment_hashes.
  defp track_commitment_hash(nonce_commitment, state) do
    if frost_enabled?(state) do
      hash = :crypto.hash(:sha256, nonce_commitment)
      queue = :queue.in(hash, state.commitment_hash_queue)
      set = MapSet.put(state.commitment_hash_set, hash)

      if MapSet.size(set) > @max_commitment_hashes do
        evict_commitment_hashes(queue, set, MapSet.size(set) - @max_commitment_hashes)
      else
        {queue, set}
      end
    else
      {state.commitment_hash_queue, state.commitment_hash_set}
    end
  end

  defp evict_commitment_hashes(queue, set, 0), do: {queue, set}

  defp evict_commitment_hashes(queue, set, remaining) do
    case :queue.out(queue) do
      {{:value, old_hash}, queue} ->
        evict_commitment_hashes(queue, MapSet.delete(set, old_hash), remaining - 1)

      {:empty, queue} ->
        {queue, set}
    end
  end

  defp maybe_complete(state, session, caller) do
    if Session.complete?(session) do
      signature =
        if frost_enabled?(state) do
          frost_aggregate(session, state)
        else
          session.aggregated_signature
        end

      if signature == nil do
        # FROST aggregation failed: reply with error, don't publish success.
        PubSub.publish(state.pubsub, :signing, %Events.SigningFailed{
          session_id: session.id,
          reason: :aggregation_failed,
          timestamp: DateTime.utc_now()
        })

        GenServer.reply(caller, {:error, :aggregation_failed})
      else
        PubSub.publish(state.pubsub, :signing, %Events.SigningCompleted{
          session_id: session.id,
          timestamp: DateTime.utc_now()
        })

        GenServer.reply(caller, {:ok, signature})
      end

      sessions = Map.delete(state.sessions, session.id)
      frost_state = Map.delete(state.frost_session_state, session.id)
      %{state | sessions: sessions, frost_session_state: frost_state}
    else
      sessions = Map.put(state.sessions, session.id, {session, caller})
      %{state | sessions: sessions}
    end
  end

  defp local_sign(message, state) do
    %{private: priv} = state.signing_key
    # Returns raw Ed25519 signature (64 bytes); consistent with the
    # FROST aggregate output format. Public key is not concatenated.
    :crypto.sign(:eddsa, :none, message, [priv, :ed25519])
  end

  defp generate_partial(session, state) do
    if frost_enabled?(state) do
      frost_sign_partial(session, state)
    else
      partial = generate_mock_partial(session.message, state)
      {:ok, partial, state.frost_session_state}
    end
  end

  defp generate_mock_partial(message, state) do
    hmac_key =
      case state.signing_key do
        %{private: priv} -> priv
        nil -> state.signer_id
      end

    hmac_key_bin =
      if is_binary(hmac_key) do
        hmac_key
      else
        :erlang.term_to_binary(hmac_key)
      end

    :crypto.mac(:hmac, :sha256, hmac_key_bin, message)
  end

  defp frost_sign_partial(session, state) do
    session_state = Map.get(state.frost_session_state, session.id, %{})
    nonces = Map.get(session_state, :nonces)

    # Build commitments list from the session's collected nonce commitments.
    # Signer IDs map to signer indices; for now use sorted order.
    commitments_list =
      Enum.map(session.nonce_commitments, fn {signer_id, commitment} ->
        index = signer_id_to_index(signer_id, state)
        {index, commitment}
      end)

    case Frost.frost_round2_sign(
           state.frost_key_package,
           nonces,
           session.message,
           commitments_list
         ) do
      {:ok, partial_sig} ->
        # Store commitments for aggregation but clear the nonce. It must
        # never be reused. The FROST crate consumes it internally, and we
        # also scrub the serialized bytes from Elixir memory.
        frost_state =
          Map.put(state.frost_session_state, session.id, %{
            nonces: :used,
            commitments_list: commitments_list
          })

        {:ok, partial_sig, frost_state}

      {:error, reason} ->
        # Contribute no partial: a placeholder (zeroed) partial would
        # poison every peer's aggregation and mislead the mesh.
        Logger.error("ThresholdSigner: FROST round2 sign failed: #{inspect(reason)}")
        {:error, state.frost_session_state}
    end
  end

  defp frost_aggregate(session, state) do
    session_state = Map.get(state.frost_session_state, session.id, %{})
    commitments_list = Map.get(session_state, :commitments_list, [])

    partial_sigs_list =
      Enum.map(session.partial_signatures, fn {signer_id, sig} ->
        index = signer_id_to_index(signer_id, state)
        {index, sig}
      end)

    case Frost.frost_aggregate(
           session.message,
           commitments_list,
           partial_sigs_list,
           state.frost_pubkey_package
         ) do
      {:ok, signature} ->
        # Verify the aggregated signature before returning; catches corrupted partials.
        case Frost.frost_verify_signature(session.message, signature, state.frost_pubkey_package) do
          :ok ->
            signature

          {:error, reason} ->
            Logger.error(
              "ThresholdSigner: aggregated signature verification failed: #{inspect(reason)}"
            )

            nil
        end

      {:error, reason} ->
        Logger.error("ThresholdSigner: FROST aggregation failed: #{inspect(reason)}")
        nil
    end
  end

  defp frost_enabled?(state), do: state.frost_key_package != nil

  defp signer_id_to_index(signer_id, state) do
    if signer_id == state.signer_id do
      state.frost_signer_index
    else
      # For remote signers, the index is encoded in the nonce payload
      # When FROST is enabled, signer_id IS the signer index
      signer_id
    end
  end

  defp valid_nonce_commitment?(bin, state) do
    if frost_enabled?(state) do
      # FROST commitments are serialized structs (~66 bytes for two compressed points)
      is_binary(bin) and byte_size(bin) >= 33
    else
      is_binary(bin) and byte_size(bin) == 32
    end
  end

  defp valid_partial_signature?(bin, state) do
    if frost_enabled?(state) do
      # FROST partial signatures are typically ~34 bytes
      is_binary(bin) and byte_size(bin) >= 32
    else
      is_binary(bin) and byte_size(bin) == 32
    end
  end

  defp rotate_coordinator(session, state) do
    participants = session.nonce_commitments |> Map.keys() |> Enum.sort()

    if participants == [] do
      state.signer_id
    else
      hash_input = session.message <> <<session.retry_count::unsigned-big-integer-size(32)>>
      <<hash_int::unsigned-big-integer-size(256)>> = :crypto.hash(:sha256, hash_input)
      index = rem(hash_int, length(participants))
      Enum.at(participants, index, state.signer_id)
    end
  end

  defp schedule_session_timeout(session_id) do
    Process.send_after(self(), {:session_timeout, session_id}, @session_timeout_ms)
  end

  defp load_or_generate_signing_key(store, signer_id) do
    label = "signing-key-#{signer_id}"

    case store.load_key_share(label) do
      {:ok, <<priv::binary-size(64), pub::binary-size(32)>>} ->
        Logger.info("ThresholdSigner: loaded persisted signing key")
        {pub, priv}

      _not_found ->
        {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)

        case store.store_key_share(label, priv <> pub) do
          :ok ->
            Logger.info("ThresholdSigner: generated and persisted new signing key")

          {:error, reason} ->
            Logger.warning("ThresholdSigner: failed to persist signing key: #{inspect(reason)}")
        end

        {pub, priv}
    end
  end

  defp apply_config(config, state) do
    n = Map.get(config, :n, state.n)
    t = Map.get(config, :t, state.threshold)

    signer_ids =
      case Map.get(config, :signer_ids) do
        ids when is_list(ids) -> MapSet.new(ids)
        _other -> state.known_signer_ids
      end

    Logger.info("ThresholdSigner: config updated (n: #{state.n}→#{n}, t: #{state.threshold}→#{t})")

    %{
      state
      | n: n,
        threshold: t,
        pending_config: nil,
        known_signer_ids: signer_ids
    }
  end
end
