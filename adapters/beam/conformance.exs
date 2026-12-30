Code.require_file("lib/slot.ex", __DIR__)
Code.require_file("lib/method_slot.ex", __DIR__)

defmodule DependShirudo.Beam.Conformance do
  @moduledoc false
  alias DependShirudo.Beam.Slot
  alias DependShirudo.Beam.MethodSlot
  @unit :unit_price
  @slot :demo_label_guard

  def main do
    methods = [fn x -> x end, &(&1 * 2), &(&1 * 3)]
    {:ok, _} = Supervisor.start_link([{Slot, name: @slot}, {MethodSlot, {@unit, methods}}],
      strategy: :one_for_one)
    :io.setopts(:standard_io, [:binary, encoding: :latin1])

    IO.binstream(:stdio, :line)
    |> Enum.reduce_while(%{}, fn line, pins ->
      line = line |> String.replace_suffix("\n", "") |> String.replace_suffix("\r", "")
      result = if String.valid?(line), do: command(:binary.split(line, " ", [:global]), pins)

      case result do
        :quit ->
          IO.binwrite("BYE\n")
          {:halt, pins}

        {response, next} ->
          IO.binwrite(response <> "\n")
          {:cont, next}

        _ ->
          IO.binwrite("ERROR\n")
          {:cont, pins}
      end
    end)
  end

  defp number(text) do
    if byte_size(text) <= 10 and Regex.match?(~r/\A(?:0|[1-9][0-9]*)\z/, text) do
      String.to_integer(text)
    end
  end

  defp label?(label), do: label != "" and not Regex.match?(~r/[\s\p{Z}\x{85}]/u, label)

  defp command(["QUIT"], _), do: :quit

  defp command(["MSET", g, m, v | extra], pins) when length(extra) <= 1 do
    mode = %{"observe" => :observe, "enforce" => :enforce, "off" => :off}[m]
    previous = if extra != [], do: number(hd(extra)) || :invalid
    if MethodSlot.install(@unit, number(g), mode, number(v), previous) == :ok, do: {"OK #{g}", pins}
  end

  defp command(["MGET"], pins), do: {"VALUE #{MethodSlot.invoke(@unit, [7])}", pins}
  defp command(["MSTATE"], pins) do
    m = MethodSlot.pin(@unit)
    {"METHOD #{m.generation} #{m.mode} #{m.variant} #{m.active}", pins}
  end
  defp command(["MPIN"], pins) when not is_map_key(pins, :method) do
    held = MethodSlot.pin(@unit)
    {"HELD #{held.generation}", Map.put(pins, :method, held)}
  end
  defp command(["MEND"], %{method: held} = pins) do
    {"VALUE #{held.body.(7)}", Map.delete(pins, :method)}
  end

  defp command(["STATE"], pins) do
    rule = Slot.pin(@slot)
    {"STATE #{rule.generation} #{rule.mode}", pins}
  end

  defp command(["APPLY", g, m, l, prefix], pins) do
    mode = %{"observe" => :observe, "enforce" => :enforce, "off" => :off}[m]

    if Slot.install(@slot, number(g), mode, number(l), prefix) == :ok do
      {"OK #{g}", pins}
    end
  end

  defp command(["CALL", label], pins) do
    if label?(label), do: {report(Slot.pin(@slot), label), pins}
  end

  defp command(["BEGIN", id, label], pins) do
    if Regex.match?(~r/\A[A-Za-z0-9]{1,32}\z/, id) and label?(label) and
         not Map.has_key?(pins, id) do
      snapshot = Slot.pin(@slot)
      {"PIN #{snapshot.generation}", Map.put(pins, id, {snapshot, label})}
    end
  end

  defp command(["END", id], pins) do
    case Map.pop(pins, id) do
      {nil, _} -> nil
      {{snapshot, label}, rest} -> {report(snapshot, label), rest}
    end
  end

  defp command(_, _), do: nil

  defp report(snapshot, label) do
    calls = :counters.new(1, [])
    ref = make_ref()
    notify = fn event -> send(self(), {ref, event}) end

    try do
      Slot.invoke(snapshot, label, fn -> :counters.add(calls, 1, 1) end, notify)
    rescue
      Slot.Blocked -> :ok
    end

    receive do
      {^ref, event} ->
        "RESULT #{event.generation} #{event.decision} #{:counters.get(calls, 1)}"
    end
  end
end

DependShirudo.Beam.Conformance.main()
