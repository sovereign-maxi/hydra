defmodule Hydra.Events do
  @moduledoc """
  Event structs published by Hydra's ThresholdSigner.

  ## Signing Events

  - `SigningStarted` - A signing session was initiated
  - `SigningCompleted` - A signing session completed successfully
  - `SigningFailed` - A signing session failed
  """

  defmodule SigningStarted do
    @moduledoc "A signing session was initiated."

    @enforce_keys [:session_id, :timestamp]
    defstruct [:session_id, :timestamp, version: 1]

    @type t :: %__MODULE__{
            session_id: binary(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
  end

  defmodule SigningCompleted do
    @moduledoc "A signing session completed successfully."

    @enforce_keys [:session_id, :timestamp]
    defstruct [:session_id, :timestamp, version: 1]

    @type t :: %__MODULE__{
            session_id: binary(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
  end

  defmodule SigningFailed do
    @moduledoc "A signing session failed."

    @enforce_keys [:session_id, :reason, :timestamp]
    defstruct [:session_id, :reason, :timestamp, version: 1]

    @type t :: %__MODULE__{
            session_id: binary(),
            reason: term(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
  end
end
