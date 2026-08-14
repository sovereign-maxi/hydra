defmodule Hydra.ThresholdSignerTest do
  use ExUnit.Case, async: true

  alias Hydra.{Events, PubSub, Session, ThresholdSigner}
  alias Hydra.Test.{MockTransport, StatefulMockStore}

  defp unique_name(prefix) do
    :"#{prefix}_#{System.unique_integer([:positive])}"
  end

  defp start_signer(ctx, opts) do
    n = Keyword.get(opts, :n, 3)
    threshold = Keyword.get(opts, :threshold, 2)
    signer_id = Keyword.get(opts, :signer_id, "signer-1")
    name = unique_name(:signer)

    StatefulMockStore.ensure_table()

    {:ok, pid} =
      ThresholdSigner.start_link(
        transport: MockTransport,
        store: StatefulMockStore,
        pubsub: ctx.registry,
        signer_id: signer_id,
        n: n,
        threshold: threshold,
        name: name
      )

    on_exit(fn ->
      if Process.alive?(pid), do: GenServer.stop(pid)
    end)

    %{pid: pid, name: name, signer_id: signer_id}
  end

  defp send_and_sync(pid, msg) do
    send(pid, msg)
    _sync = :sys.get_state(pid)
  end

  defp expire_session(pid, session_id) do
    :sys.replace_state(pid, fn state ->
      case Map.get(state.sessions, session_id) do
        {session, caller} ->
          expired = %{session | timeout_at: System.monotonic_time(:millisecond) - 1}
          %{state | sessions: Map.put(state.sessions, session_id, {expired, caller})}

        nil ->
          state
      end
    end)
  end

  setup do
    registry = unique_name(:pubsub_signer)
    start_supervised!({PubSub, name: registry})
    PubSub.subscribe(registry, :signing)

    StatefulMockStore.ensure_table()

    %{registry: registry}
  end

  describe "n=1 local signing" do
    test "returns signature immediately", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      assert {:ok, signature} = ThresholdSigner.sign("hello world", [], name)
      assert is_binary(signature)
    end

    test "signature is raw Ed25519 (64 bytes)", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      {:ok, signature} = ThresholdSigner.sign("test message", [], name)

      # Raw Ed25519 signature: 64 bytes (no pubkey prefix)
      assert byte_size(signature) == 64
    end

    test "different messages produce different signatures", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      {:ok, sig1} = ThresholdSigner.sign("message-1", [], name)
      {:ok, sig2} = ThresholdSigner.sign("message-2", [], name)

      assert sig1 != sig2
    end

    test "same message produces same signature (deterministic)", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      {:ok, sig1} = ThresholdSigner.sign("same-msg", [], name)
      {:ok, sig2} = ThresholdSigner.sign("same-msg", [], name)

      assert sig1 == sig2
    end
  end

  describe "n>1 nonce collection and partial aggregation" do
    test "sign completes when peers send nonces and partials", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      # Start signing in a separate task (it blocks until complete)
      task = Task.async(fn -> ThresholdSigner.sign("threshold-msg", [], pid) end)

      # Wait for the SigningStarted event to know the session is created
      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # Simulate peer sending nonce commitment (must be 32 bytes)
      peer_nonce = :crypto.strong_rand_bytes(32)

      send_and_sync(
        pid,
        {:federation_message, "peer-2", :sign_nonce,
         %{
           session_id: session_id,
           signer_id: "peer-2",
           nonce_commitment: peer_nonce
         }}
      )

      # Now send partial signature from peer (must be 32 bytes)
      peer_partial = :crypto.mac(:hmac, :sha256, "peer-key", "threshold-msg")

      send_and_sync(
        pid,
        {:federation_message, "peer-2", :sign_partial,
         %{
           session_id: session_id,
           signer_id: "peer-2",
           partial_signature: peer_partial
         }}
      )

      {:ok, signature} = Task.await(task, 5_000)
      assert is_binary(signature)

      assert_receive {PubSub, :signing, %Events.SigningCompleted{session_id: ^session_id}}
    end

    test "session stays active until threshold met", ctx do
      %{pid: pid} = start_signer(ctx, n: 5, threshold: 3)

      # Start signing async
      spawn(fn -> ThresholdSigner.sign("msg", [], pid) end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # Send 1 peer nonce (own + 1 = 2, need 3)
      send_and_sync(
        pid,
        {:federation_message, "p2", :sign_nonce,
         %{
           session_id: session_id,
           signer_id: "p2",
           nonce_commitment: :crypto.strong_rand_bytes(32)
         }}
      )

      assert ThresholdSigner.active_sessions(pid) == [session_id]
    end
  end

  describe "ROAST session timeout and retry" do
    test "retries session after timeout", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      spawn(fn -> ThresholdSigner.sign("retry-msg", [], pid) end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # Expire the session so timed_out? returns true, then trigger timeout
      expire_session(pid, session_id)
      send_and_sync(pid, {:session_timeout, session_id})

      # Session should still be active (retried, not failed)
      state = :sys.get_state(pid)
      {session, _caller} = state.sessions[session_id]
      assert session.retry_count == 1
      assert session.phase == :collecting_nonces
    end

    test "retry regenerates the local nonce commitment", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      spawn(fn -> ThresholdSigner.sign("retry-nonce-msg", [], pid) end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      state = :sys.get_state(pid)
      {session, _caller} = state.sessions[session_id]
      [first_commitment] = Map.values(session.nonce_commitments)

      expire_session(pid, session_id)
      send_and_sync(pid, {:session_timeout, session_id})

      retry_state = :sys.get_state(pid)
      {retried, _caller} = retry_state.sessions[session_id]
      assert retried.retry_count == 1
      assert [new_commitment] = Map.values(retried.nonce_commitments)
      assert new_commitment != first_commitment
    end

    test "fails after exhausting retries", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      test_pid = self()

      spawn(fn ->
        result = ThresholdSigner.sign("fail-msg", [], pid)
        send(test_pid, {:sign_result, result})
      end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # Exhaust all retries (3 retries + 1 final)
      for _attempt <- 1..4 do
        expire_session(pid, session_id)
        send_and_sync(pid, {:session_timeout, session_id})
      end

      assert_receive {:sign_result, {:error, :signing_timeout}}, 1_000

      assert_receive {PubSub, :signing,
                      %Events.SigningFailed{
                        session_id: ^session_id,
                        reason: :signing_timeout
                      }}

      assert ThresholdSigner.active_sessions(pid) == []
    end
  end

  describe "message size validation" do
    test "rejects message larger than 1MB", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      large_message = :crypto.strong_rand_bytes(1_048_577)
      assert {:error, :message_too_large} = ThresholdSigner.sign(large_message, [], name)
    end

    test "accepts message at exactly 1MB", ctx do
      %{name: name} = start_signer(ctx, n: 1, threshold: 1)

      exact_1mb = :crypto.strong_rand_bytes(1_048_576)
      assert {:ok, _sig} = ThresholdSigner.sign(exact_1mb, [], name)
    end
  end

  describe "max concurrent sessions" do
    test "rejects sign when at 64 concurrent sessions", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      # Fill up 64 sessions by manipulating state directly
      fake_sessions =
        for i <- 1..64, into: %{} do
          session_id = "session-#{i}"
          fake_session = Session.new(session_id, "msg", 2, "coord")
          {session_id, {fake_session, {self(), make_ref()}}}
        end

      :sys.replace_state(pid, fn state ->
        %{state | sessions: fake_sessions}
      end)

      assert {:error, :too_many_sessions} = ThresholdSigner.sign("overflow", [], pid)
    end
  end

  describe "nonce/partial size validation" do
    test "ignores nonce commitment that is not 32 bytes", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      spawn(fn -> ThresholdSigner.sign("msg", [], pid) end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # Send nonce with wrong size (16 bytes instead of 32)
      send_and_sync(
        pid,
        {:federation_message, "peer", :sign_nonce,
         %{
           session_id: session_id,
           signer_id: "peer",
           nonce_commitment: :crypto.strong_rand_bytes(16)
         }}
      )

      state = :sys.get_state(pid)
      {session, _caller} = state.sessions[session_id]
      # Only own nonce should be present
      assert map_size(session.nonce_commitments) == 1
    end

    test "ignores partial signature that is not 32 bytes", ctx do
      %{pid: pid} = start_signer(ctx, n: 3, threshold: 2)

      spawn(fn -> ThresholdSigner.sign("msg", [], pid) end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}

      # First get to collecting_partials by sending a valid nonce
      send_and_sync(
        pid,
        {:federation_message, "peer", :sign_nonce,
         %{
           session_id: session_id,
           signer_id: "peer",
           nonce_commitment: :crypto.strong_rand_bytes(32)
         }}
      )

      # Send partial with wrong size
      send_and_sync(
        pid,
        {:federation_message, "peer", :sign_partial,
         %{
           session_id: session_id,
           signer_id: "peer",
           partial_signature: :crypto.strong_rand_bytes(16)
         }}
      )

      # Session should still be active (partial was rejected)
      assert ThresholdSigner.active_sessions(pid) == [session_id]
    end
  end

  describe "threshold > n rejected" do
    test "init stops when threshold exceeds n", ctx do
      name = unique_name(:bad_signer)

      # start_link propagates the exit; trap it
      Process.flag(:trap_exit, true)

      StatefulMockStore.ensure_table()

      result =
        ThresholdSigner.start_link(
          transport: MockTransport,
          store: StatefulMockStore,
          pubsub: ctx.registry,
          signer_id: "bad",
          n: 3,
          threshold: 5,
          name: name
        )

      assert {:error, {:invalid_config, :threshold_exceeds_n}} = result

      Process.flag(:trap_exit, false)
    end
  end

  # --- Config Updates ---

  describe "update_config/2" do
    test "updates n and threshold", ctx do
      %{name: name} = start_signer(ctx, n: 5, threshold: 4)

      config = %{n: 6, t: 5, signer_ids: Enum.map(1..6, &"g#{&1}")}
      assert :ok = ThresholdSigner.update_config(config, name)

      state = :sys.get_state(name)
      assert state.n == 6
      assert state.threshold == 5
    end
  end

  # --- FROST Integration ---

  describe "FROST-enabled signing" do
    setup ctx do
      {:ok, {_group_pubkey, key_packages, pubkey_package}} = Hydra.Frost.frost_keygen(3, 2)
      kp_map = Map.new(key_packages, fn {idx, kp} -> {idx, kp} end)

      Map.merge(ctx, %{kp_map: kp_map, pubkey_package: pubkey_package})
    end

    test "2-of-3 signing via ThresholdSigner", ctx do
      signer1 = start_frost_signer(ctx, 1)
      # Signer 2 is started only for its side effect of registering
      # with the mesh transport so signer1 can address it by id; the
      # pid isn't used directly in this test.
      _signer2 = start_frost_signer(ctx, 2)

      message = "threshold signed via GenServer"
      caller = self()

      spawn(fn ->
        result = ThresholdSigner.sign(message, [], signer1)
        send(caller, {:sign_result, result})
      end)

      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}, 1000

      {:ok, {nonces2, commitments2}} = Hydra.Frost.frost_round1_commit(ctx.kp_map[2])

      send(
        signer1,
        {:federation_message, 2, :sign_nonce,
         %{
           session_id: session_id,
           signer_id: 2,
           nonce_commitment: commitments2
         }}
      )

      # :sys.get_state is a synchronous GenServer call, so it blocks
      # until the prior federation_message in the mailbox has been
      # processed. No Process.sleep needed.
      state1 = :sys.get_state(signer1)
      {session, _caller} = state1.sessions[session_id]

      commitments_list =
        Enum.map(session.nonce_commitments, fn {signer_id, commitment} ->
          {signer_id, commitment}
        end)

      {:ok, partial2} =
        Hydra.Frost.frost_round2_sign(ctx.kp_map[2], nonces2, message, commitments_list)

      send(
        signer1,
        {:federation_message, 2, :sign_partial,
         %{
           session_id: session_id,
           signer_id: 2,
           partial_signature: partial2
         }}
      )

      assert_receive {:sign_result, {:ok, signature}}, 2000
      assert byte_size(signature) == 64

      assert :ok = Hydra.Frost.frost_verify_signature(message, signature, ctx.pubkey_package)
    end

    test "failed round-2 sign contributes no partial", ctx do
      signer1 = start_frost_signer(ctx, 1)

      message = "round2 failure"
      spawn(fn -> ThresholdSigner.sign(message, [], signer1) end)
      assert_receive {PubSub, :signing, %Events.SigningStarted{session_id: session_id}}, 1000

      # Corrupt the session's frost state so round-2 signing fails:
      # drop the stored nonces for this session.
      :sys.replace_state(signer1, fn state ->
        %{state | frost_session_state: Map.delete(state.frost_session_state, session_id)}
      end)

      {:ok, {_nonces2, commitments2}} = Hydra.Frost.frost_round1_commit(ctx.kp_map[2])

      send(
        signer1,
        {:federation_message, 2, :sign_nonce,
         %{session_id: session_id, signer_id: 2, nonce_commitment: commitments2}}
      )

      state = :sys.get_state(signer1)
      {session, _caller} = state.sessions[session_id]

      assert session.phase == :collecting_partials
      refute Map.has_key?(session.partial_signatures, 1)
    end
  end

  # --- FROST Helpers ---

  defp start_frost_signer(ctx, index) do
    name = :"frost_signer_#{index}_#{System.unique_integer([:positive])}"
    StatefulMockStore.ensure_table()

    {:ok, pid} =
      ThresholdSigner.start_link(
        transport: MockTransport,
        store: StatefulMockStore,
        pubsub: ctx.registry,
        signer_id: index,
        n: 3,
        threshold: 2,
        name: name
      )

    :ok =
      ThresholdSigner.set_frost_keys(
        ctx.kp_map[index],
        ctx.pubkey_package,
        index,
        pid
      )

    pid
  end
end
