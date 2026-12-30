# Elixir / BEAM · flagd-ui

This adapter provides an explicit application entry point for the server side of
OpenTelemetry Demo 2.2.0's flag management UI. The local tests use a label callback.
Connecting it to the Phoenix release requires a one-time build with the module and
a call site, plus the Operator's authenticated feed consumer. No live service is
modified by these tests.

## Embedded use

Add the module under the service's Mix project and register one child with a
fixed application-defined atom for each slot.

~~~elixir
alias DependShirudo.Beam.Slot

# Include this child in the existing service supervision tree.
children = [{Slot, name: :flag_label}]
{:ok, _supervisor} = Supervisor.start_link(children, strategy: :one_for_one)

# The trusted consumer supplies a verified snapshot. These values are fixtures.
:ok = Slot.install(:flag_label, 1, :observe, 8, "Test")
rule = Slot.pin(:flag_label)
:ok = Slot.install(:flag_label, 2, :enforce, 8, "Test")

# A callback may receive only generation and decision for local accounting.
notify = fn meta -> send(self(), {:decision, meta}) end
:original = Slot.invoke(rule, "Test", fn -> :original end, notify)
# A fresh pin would raise Slot.Blocked for this input before the original runs.
:ok = Slot.install(:flag_label, 3, :off, 0, "-")
~~~

Each call copies an immutable ETS snapshot once. The supervised writer serializes
installation and rejects invalid or stale changes. The original callback executes
in the caller. A per-slot `:persistent_term` recovery copy survives worker restarts
within the same VM. Writes incur VM-wide overhead, so use this for infrequent
configuration updates only. Keep names static and finite. A fresh BEAM node
starts off and requires trusted resynchronization before accepting traffic.
A missing slot reports `:unavailable`.

## Isolated checks

With Elixir 1.19 installed, run the following from this directory. Otherwise
pre-pull the official Docker image with `docker pull elixir:1.19-alpine`. The
runner then uses a read-only source mount and no network. It never pulls images.

~~~sh
./run.sh test
printf 'STATE\nAPPLY 1 observe 4 X\nBEGIN a X\nAPPLY 2 enforce 4 X\nCALL X\nEND a\nAPPLY 3 off 0 -\nQUIT\n' | ./run.sh
~~~

The fixture in `conformance.exs` is exclusively for [R1](../CONTRACT.md)
conformance. It accepts no external connections and grants no release authority.
