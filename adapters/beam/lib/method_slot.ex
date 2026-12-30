defmodule DependShirudo.Beam.MethodSlot do
  @moduledoc "Locally supplied functions of the same arity. Invoke outside the Agent."
  use Agent

  def start_link({name, [base | variants] = table}) do
    {:arity, arity} = Function.info(base, :arity)
    true = length(variants) <= 65535 and Enum.all?(variants, &is_function(&1, arity))
    revision = %{generation: 0, mode: :off, variant: 0, active: 0, body: base}
    Agent.start_link(fn -> {List.to_tuple(table), revision} end, name: name)
  end

  def pin(name), do: Agent.get(name, &elem(&1, 1))
  def invoke(name, args), do: apply(pin(name).body, args)

  def install(name, generation, mode, variant, previous \\ nil) do
    Agent.get_and_update(name, fn {table, prior} = state ->
      if is_integer(generation) and generation > prior.generation and generation <= 2_147_483_647 and
           mode in [:observe, :enforce, :off] and is_integer(variant) and variant >= 0 and
           (is_nil(previous) or (is_integer(previous) and previous in 0..(tuple_size(table)-1))) and
           variant < tuple_size(table) and (mode == :off) == (variant == 0) do
        active = if mode == :observe, do: previous || prior.active, else: variant
        next = %{generation: generation, mode: mode, variant: variant,
                 active: active, body: elem(table, active)}
        {:ok, {table, next}}
      else
        {:error, state}
      end
    end)
  end
end
