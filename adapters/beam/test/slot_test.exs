Code.require_file("../lib/slot.ex", __DIR__)
ExUnit.start()

defmodule DependShirudo.Beam.SlotTest do
  use ExUnit.Case, async: false
  alias DependShirudo.Beam.Slot

  @name :test_label_guard

  setup do
    sup = start_supervised!({Slot, name: @name})
    on_exit(fn -> :persistent_term.erase({Slot, @name}) end)
    %{owner: sup}
  end

  test "a pinned generation survives a replacement and a withdrawal" do
    initial = Slot.pin(@name)
    assert %{generation: 0, mode: :off} = initial
    assert :ok = Slot.install(@name, 1, :observe, 3, "X")
    pinned = Slot.pin(@name)
    assert :ok = Slot.install(@name, 2, :enforce, 3, "X")
    current = Slot.pin(@name)

    original = fn ->
      send(self(), :ran)
      {:answer, 6}
    end

    reporter = fn event -> send(self(), event) end

    assert_raise Slot.Blocked, fn -> Slot.invoke(current, "X", original, reporter) end
    assert_received %{generation: 2, decision: :blocked}
    refute_received :ran
    assert Slot.invoke(pinned, "X", original, reporter) == {:answer, 6}
    assert_received %{generation: 1, decision: :would_block}
    assert_received :ran
    refute_received :ran
    assert :ok = Slot.install(@name, 3, :off, 0, "-")
    assert Slot.invoke(Slot.pin(@name), "X", original, reporter) == {:answer, 6}
    assert_received %{generation: 3, decision: :pass}
    assert_received :ran
    refute_received :ran
    assert_raise Slot.Blocked, fn -> Slot.invoke(current, "X", original) end
    refute_received :ran
  end

  test "UTF-8 byte length is inclusive and prefix matching is case-sensitive" do
    :ok = Slot.install(@name, 1, :enforce, 3, "X")
    snapshot = Slot.pin(@name)

    for input <- ["貓", "x", "é!"] do
      assert Slot.invoke(snapshot, input, fn -> input end) == input
    end

    for input <- ["貓!", "X", "XX", "🐱"] do
      assert_raise Slot.Blocked, fn -> Slot.invoke(snapshot, input, fn -> flunk() end) end
    end
  end

  test "exceptions, return values and event privacy" do
    :ok = Slot.install(@name, 1, :observe, 4, "H")
    snapshot = Slot.pin(@name)
    error = ArgumentError.exception("original exception")

    original = fn ->
      send(self(), :ran)
      raise error
    end

    report = fn event -> send(self(), {:event, event}) end

    assert error ==
             assert_raise(ArgumentError, fn ->
               Slot.invoke(snapshot, "Hidden", original, report)
             end)

    assert_received {:event, meta}
    assert meta == %{generation: 1, decision: :would_block}
    assert_received :ran
    refute_received :ran
    assert Slot.invoke(snapshot, "Hidden", fn -> 9 end, fn _ -> raise "sink" end) == 9
    assert catch_throw(Slot.invoke(snapshot, "Hidden", fn -> throw(:original) end)) == :original
  end

  test "invalid rules and stale decisions leave the current generation untouched" do
    :ok = Slot.install(@name, 4, :enforce, 4096, "AbCdEfGhIjKlMnOp")
    snapshot = Slot.pin(@name)

    for {g, m, l, p} <- [
          {4, :off, 0, "-"},
          {3, :enforce, 1, "B"},
          {0, :off, 0, "-"},
          {2_147_483_648, :off, 0, "-"},
          {5, :off, 1, "-"},
          {5, :off, 0, "X"},
          {5, :observe, 0, "X"},
          {5, :observe, 4097, "X"},
          {5, :enforce, 1, ""},
          {5, :enforce, 1, "AbCdEfGhIjKlMnOpQ"},
          {5, :observe, 9, "語"},
          {5, :bad, 2, "X"},
          {6.0, :off, 0, "-"},
          {nil, :off, 0, "-"},
          {6, :enforce, "0", "X"}
        ] do
      assert {:error, _} = Slot.install(@name, g, m, l, p)
      assert Slot.pin(@name) == snapshot
    end

    assert :ok = Slot.install(@name, 2_147_483_647, :off, 0, "-")
  end

  test "the original runs outside the owner and may install a newer version" do
    :ok = Slot.install(@name, 1, :enforce, 3, "X")

    assert :ok ==
             Slot.invoke(Slot.pin(@name), "ok", fn ->
               Slot.install(@name, 2, :enforce, 2, "ok")
             end)

    assert_raise Slot.Blocked, fn -> Slot.invoke(Slot.pin(@name), "ok", fn -> flunk() end) end
  end

  test "a stable revision survives supervised restart and rejects stale writes", %{owner: owner} do
    :ok = Slot.install(@name, 34, :enforce, 9, "Old")
    pinned = Slot.pin(@name)
    ref = Process.monitor(owner)
    Process.exit(owner, :kill)
    assert_receive {:DOWN, ^ref, :process, ^owner, :killed}
    assert pinned == Slot.pin(@name)

    assert eventually(fn ->
             pid = Process.whereis(@name)
             is_pid(pid) and pid != owner and :ets.info(@name, :owner) == pid
           end)

    assert Slot.pin(@name) == pinned
    assert {:error, :stale} = Slot.install(@name, 33, :off, 0, "-")
  end

  test "concurrent updates always converge to the largest accepted generation" do
    results =
      1..24
      |> Task.async_stream(
        fn i ->
          Slot.install(@name, i, :observe, i, "Guard")
          Slot.pin(@name)
        end,
        max_concurrency: 6
      )
      |> Enum.to_list()

    for result <- results do
      assert {:ok, snapshot} = result
      assert snapshot.generation == snapshot.limit
    end

    assert %{generation: 24, limit: 24, prefix: "Guard"} = Slot.pin(@name)
  end

  test "separate slots never share state" do
    other = :independent_test_slot
    start_supervised!({Slot, name: other})
    on_exit(fn -> :persistent_term.erase({Slot, other}) end)
    assert :ok = Slot.install(@name, 1, :observe, 4, "Alpha")
    assert Slot.pin(other).generation == 0
    assert Slot.pin(@name).generation == 1
    assert :ok = Slot.install(other, 2, :enforce, 6, "Beta")
    assert Slot.pin(@name).generation == 1
    assert Slot.pin(other).generation == 2
  end

  test "an uninitialized slot explicitly reports unavailability" do
    name = :uninitialized_test_slot
    assert :unavailable = Slot.pin(name)
    assert {:error, :unavailable} = Slot.install(name, 1, :observe, 3, "A")

    assert_raise RuntimeError, fn ->
      Slot.invoke(Slot.pin(name), "A", fn -> flunk() end)
    end
  end

  defp eventually(f, retries \\ 100)
  defp eventually(_, 0), do: false

  defp eventually(f, retries) do
    if f.() do
      true
    else
      Process.sleep(5)
      eventually(f, retries - 1)
    end
  end
end
