defmodule Hydra.PubSubTest do
  use ExUnit.Case, async: true

  alias Hydra.{Events, PubSub}

  setup do
    registry_name =
      :"Elixir.Hydra.PubSub.Test#{System.unique_integer([:positive])}"

    start_supervised!({PubSub, name: registry_name})
    %{registry: registry_name}
  end

  describe "subscribe/2 and publish/3" do
    test "subscriber receives published events", %{registry: reg} do
      PubSub.subscribe(reg, :signing)

      event = %Events.SigningStarted{session_id: "s1", timestamp: DateTime.utc_now()}
      PubSub.publish(reg, :signing, event)

      assert_receive {Hydra.PubSub, :signing, ^event}
    end

    test "subscriber does not receive events from other topics", %{registry: reg} do
      PubSub.subscribe(reg, :signing)

      PubSub.publish(reg, :other, %{data: "test"})

      refute_receive {Hydra.PubSub, :other, _}
    end

    test "multiple subscribers receive the same event", %{registry: reg} do
      test_pid = self()

      pids =
        for _i <- 1..2 do
          spawn(fn ->
            PubSub.subscribe(reg, :signing)
            send(test_pid, {:subscribed, self()})

            receive do
              msg -> send(test_pid, {:received, self(), msg})
            end
          end)
        end

      for pid <- pids do
        assert_receive {:subscribed, ^pid}, 100
      end

      event = %Events.SigningStarted{session_id: "s1", timestamp: DateTime.utc_now()}
      PubSub.publish(reg, :signing, event)

      for pid <- pids do
        assert_receive {:received, ^pid, {Hydra.PubSub, :signing, ^event}}, 100
      end
    end

    test "subscribe to multiple topics", %{registry: reg} do
      PubSub.subscribe(reg, :signing)
      PubSub.subscribe(reg, :other_topic)

      event1 = %Events.SigningStarted{session_id: "s1", timestamp: DateTime.utc_now()}

      event2 = %Events.SigningFailed{
        session_id: "s2",
        reason: :timeout,
        timestamp: DateTime.utc_now()
      }

      PubSub.publish(reg, :signing, event1)
      PubSub.publish(reg, :other_topic, event2)

      assert_receive {Hydra.PubSub, :signing, ^event1}
      assert_receive {Hydra.PubSub, :other_topic, ^event2}
    end
  end

  describe "topic_for_event/1" do
    test "signing events" do
      assert PubSub.topic_for_event(%Events.SigningStarted{
               session_id: "s1",
               timestamp: DateTime.utc_now()
             }) == :signing

      assert PubSub.topic_for_event(%Events.SigningCompleted{
               session_id: "s1",
               timestamp: DateTime.utc_now()
             }) == :signing

      assert PubSub.topic_for_event(%Events.SigningFailed{
               session_id: "s1",
               reason: :timeout,
               timestamp: DateTime.utc_now()
             }) == :signing
    end
  end
end
