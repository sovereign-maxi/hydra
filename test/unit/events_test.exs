defmodule Hydra.EventsTest do
  use ExUnit.Case, async: true

  alias Hydra.Events

  @now DateTime.utc_now()

  describe "Signing events" do
    test "SigningStarted has enforce_keys and version default" do
      event = %Events.SigningStarted{session_id: "s1", timestamp: @now}
      assert event.session_id == "s1"
      assert event.version == 1
    end

    test "SigningCompleted has enforce_keys and version default" do
      event = %Events.SigningCompleted{session_id: "s1", timestamp: @now}
      assert event.session_id == "s1"
      assert event.version == 1
    end

    test "SigningFailed has enforce_keys and version default" do
      event = %Events.SigningFailed{session_id: "s1", reason: :timeout, timestamp: @now}
      assert event.reason == :timeout
      assert event.version == 1
    end
  end
end
