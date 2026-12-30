defmodule DependShirudo.Beam.Slot do
  @moduledoc """
  An explicit guard slot for a BEAM service. Add one supervised child per
  registered entry point and supply an application-defined atom as its name.
  Only the trusted in-process adapter should supply new snapshots.
  """

  use GenServer

  defmodule Blocked do
    defexception [:generation, message: "call declined by the active guard"]
  end

  defmodule Snapshot do
    @moduledoc false
    @enforce_keys [:generation, :mode, :limit, :prefix]
    defstruct [:generation, :mode, :limit, :prefix]
  end

  defp initial, do: %Snapshot{generation: 0, mode: :off, limit: 0, prefix: "-"}
  @max_generation 2_147_483_647

  def child_spec(opts) do
    %{id: {__MODULE__, Keyword.fetch!(opts, :name)}, start: {__MODULE__, :start_link, [opts]}}
  end

  def start_link(opts) do
    name = Keyword.fetch!(opts, :name)
    GenServer.start_link(__MODULE__, name, name: name)
  end

  @doc "Install a previously authenticated typed rule. This slot does no network I/O."
  def install(name, generation, mode, limit, prefix) do
    if valid?(generation, mode, limit, prefix) do
      next = %Snapshot{generation: generation, mode: mode, limit: limit, prefix: prefix}
      GenServer.call(name, {:install, next})
    else
      {:error, :invalid}
    end
  catch
    :exit, _ -> {:error, :unavailable}
  end

  defp valid?(generation, mode, limit, prefix) do
    generation in 1..@max_generation and
      ((mode == :off and limit === 0 and prefix == "-") or
         (mode in [:observe, :enforce] and limit in 1..4096 and is_binary(prefix) and
            byte_size(prefix) in 1..16 and Regex.match?(~r/\A[A-Za-z]+\z/, prefix)))
  end

  @doc "Pin the current immutable rule for this invocation, including deferred work."
  def pin(name) do
    :ets.lookup_element(name, :current, 2)
  rescue
    ArgumentError ->
      # A supervisor may be restarting the table owner. Never silently
      # replace an active guard with a default during that interval.
      :persistent_term.get({__MODULE__, name}, :unavailable)
  end

  @doc """
  Run the original zero-arity continuation in the caller. Its return value and
  exceptions propagate unchanged. Refusals raise Blocked before the call.
  """
  def invoke(snapshot, label, original, notify \\ fn _ -> :ok end)

  def invoke(%Snapshot{} = snapshot, label, original, notify)
      when is_binary(label) and is_function(original, 0) and is_function(notify, 1) do
    decision = decide(snapshot, label)
    notify_safely(notify, %{generation: snapshot.generation, decision: decision})

    case decision do
      :blocked -> raise Blocked, generation: snapshot.generation
      _ -> original.()
    end
  end

  def invoke(:unavailable, _, _, _), do: raise("guard slot not initialized")

  defp decide(%Snapshot{mode: :off}, _), do: :pass

  defp decide(rule, label) do
    cond do
      byte_size(label) <= rule.limit and not String.starts_with?(label, rule.prefix) -> :pass
      rule.mode == :observe -> :would_block
      true -> :blocked
    end
  end

  defp notify_safely(notify, event) do
    notify.(event)
  catch
    _, _ -> :ok
  end

  @impl true
  def init(name) do
    current = :persistent_term.get({__MODULE__, name}, initial())
    :ets.new(name, [:set, :named_table, :protected, read_concurrency: true])
    publish(name, current)
    {:ok, {name, current.generation}}
  end

  @impl true
  def handle_call({:install, %Snapshot{} = next}, _from, {name, generation} = state) do
    cond do
      not valid?(next.generation, next.mode, next.limit, next.prefix) ->
        {:reply, {:error, :invalid}, state}

      next.generation <= generation ->
        {:reply, {:error, :stale}, state}

      true ->
        publish(name, next)
        {:reply, :ok, {name, next.generation}}
    end
  end

  def handle_call(_, _, state), do: {:reply, {:error, :invalid}, state}

  # A single writer serializes revisions. Only updates pay the VM-wide
  # persistent_term write cost. The fallback survives worker restarts within
  # this node but is not storage across VM restarts.
  defp publish(name, snapshot) do
    :persistent_term.put({__MODULE__, name}, snapshot)
    :ets.insert(name, {:current, snapshot})
  end
end
