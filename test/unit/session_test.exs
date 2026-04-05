defmodule Hydra.SessionTest do
  use ExUnit.Case, async: true

  alias Hydra.Session

  defp build_session(threshold \\ 2) do
    Session.new("session-1", "message-to-sign", threshold, "coordinator-1")
  end

  describe "new/4" do
    test "creates session in collecting_nonces phase" do
      session = build_session()
      assert session.id == "session-1"
      assert session.message == "message-to-sign"
      assert session.threshold == 2
      assert session.coordinator_id == "coordinator-1"
      assert session.phase == :collecting_nonces
      assert session.nonce_commitments == %{}
      assert session.partial_signatures == %{}
      assert session.retry_count == 0
      assert is_integer(session.created_at)
      assert is_integer(session.timeout_at)
    end
  end

  describe "add_nonce/3" do
    test "records nonce commitment" do
      with_nonce = Session.add_nonce(build_session(), "g1", "nonce1")
      assert map_size(with_nonce.nonce_commitments) == 1
      assert with_nonce.phase == :collecting_nonces
    end

    test "transitions to collecting_partials when threshold met" do
      result =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      assert result.phase == :collecting_partials
    end

    test "ignores nonce in wrong phase" do
      in_partials =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      assert in_partials.phase == :collecting_partials

      # Adding more nonces should be ignored
      still_partials = Session.add_nonce(in_partials, "g3", "nonce3")
      assert map_size(still_partials.nonce_commitments) == 2
    end
  end

  describe "add_partial/3" do
    test "records partial signature" do
      in_partials =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      assert in_partials.phase == :collecting_partials

      with_partial = Session.add_partial(in_partials, "g1", "partial1")
      assert map_size(with_partial.partial_signatures) == 1
      assert with_partial.phase == :collecting_partials
    end

    test "transitions to complete when threshold met" do
      completed =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")
        |> Session.add_partial("g1", "partial1")
        |> Session.add_partial("g2", "partial2")

      assert completed.phase == :complete
      assert is_binary(completed.aggregated_signature)
    end

    test "ignores partial in wrong phase" do
      ignored = Session.add_partial(build_session(), "g1", "partial1")
      assert ignored.partial_signatures == %{}
    end
  end

  describe "timed_out?/1" do
    test "returns false when timeout_at is nil" do
      refute Session.timed_out?(%{build_session() | timeout_at: nil})
    end

    test "returns false when not expired" do
      refute Session.timed_out?(build_session())
    end

    test "returns true when expired" do
      expired = %{build_session() | timeout_at: System.monotonic_time(:millisecond) - 1}
      assert Session.timed_out?(expired)
    end
  end

  describe "retriable?/1" do
    test "returns true when retry_count < 3" do
      assert Session.retriable?(build_session())
      assert Session.retriable?(%{build_session() | retry_count: 2})
    end

    test "returns false when retry_count >= 3" do
      refute Session.retriable?(%{build_session() | retry_count: 3})
    end
  end

  describe "retry/2" do
    test "resets session for retry" do
      with_nonces =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      retried = Session.retry(with_nonces, "new-coordinator")
      assert retried.phase == :collecting_nonces
      assert retried.nonce_commitments == %{}
      assert retried.partial_signatures == %{}
      assert retried.coordinator_id == "new-coordinator"
      assert retried.retry_count == 1
      assert retried.message == with_nonces.message
    end
  end

  describe "complete?/1" do
    test "returns true when complete" do
      completed =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")
        |> Session.add_partial("g1", "partial1")
        |> Session.add_partial("g2", "partial2")

      assert Session.complete?(completed)
    end

    test "returns false when not complete" do
      refute Session.complete?(build_session())
    end
  end

  describe "participant filtering with MapSet" do
    test "rejects nonce from non-participant" do
      participant_ids = MapSet.new(["g1", "g2"])
      session = Session.new("s1", "msg", 2, "coord", participant_ids: participant_ids)

      result = Session.add_nonce(session, "g3", "nonce3")
      assert result.nonce_commitments == %{}
    end

    test "accepts nonce from valid participant" do
      participant_ids = MapSet.new(["g1", "g2"])
      session = Session.new("s1", "msg", 2, "coord", participant_ids: participant_ids)

      result = Session.add_nonce(session, "g1", "nonce1")
      assert map_size(result.nonce_commitments) == 1
    end

    test "rejects partial from non-participant" do
      participant_ids = MapSet.new(["g1", "g2"])

      session =
        Session.new("s1", "msg", 2, "coord", participant_ids: participant_ids)
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      assert session.phase == :collecting_partials
      result = Session.add_partial(session, "g3", "partial3")
      assert result.partial_signatures == %{}
    end

    test "nil participant_ids accepts any signer" do
      session = Session.new("s1", "msg", 2, "coord", [])
      assert session.participant_ids == nil

      result = Session.add_nonce(session, "anyone", "nonce1")
      assert map_size(result.nonce_commitments) == 1
    end

    test "empty MapSet rejects all signers" do
      session = Session.new("s1", "msg", 2, "coord", participant_ids: MapSet.new())

      result = Session.add_nonce(session, "g1", "nonce1")
      assert result.nonce_commitments == %{}
    end
  end

  describe "duplicate signer submissions" do
    test "duplicate nonce from same signer is rejected" do
      session =
        3
        |> build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g1", "nonce1-updated")

      assert map_size(session.nonce_commitments) == 1
      # First nonce accepted, duplicate rejected — original value preserved
      assert session.nonce_commitments["g1"] == "nonce1"
    end

    test "duplicate partial from same signer is rejected" do
      in_partials =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      result =
        in_partials
        |> Session.add_partial("g1", "partial1")
        |> Session.add_partial("g1", "partial1-updated")

      assert map_size(result.partial_signatures) == 1
      # First partial accepted, duplicate rejected
      assert result.partial_signatures["g1"] == "partial1"
    end

    test "duplicate nonce does not double-count toward threshold" do
      session =
        2
        |> build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g1", "nonce1-again")

      assert session.phase == :collecting_nonces
      assert map_size(session.nonce_commitments) == 1
    end

    test "duplicate partial does not double-count toward threshold" do
      in_partials =
        build_session()
        |> Session.add_nonce("g1", "nonce1")
        |> Session.add_nonce("g2", "nonce2")

      result =
        in_partials
        |> Session.add_partial("g1", "partial1")
        |> Session.add_partial("g1", "partial1-v2")

      assert result.phase == :collecting_partials
      assert map_size(result.partial_signatures) == 1
    end
  end
end
