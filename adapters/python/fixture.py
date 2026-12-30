"""R1 stdio conformance fixture. No application or Operator is started."""

from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "target" / "src"))
from depend_shirudo.domain.guard_slot import GuardBlocked, GuardSlot
from depend_shirudo.domain.method_slot import MethodSlot


def number(value):
    if not re.fullmatch("0|[1-9][0-9]{0,9}", value):
        raise ValueError
    return int(value)


def valid_id(key):
    return re.fullmatch("[A-Za-z0-9]{1,32}", key)


def main():
    class Price:
        unit = MethodSlot(lambda self, x: x, lambda self, x: 2 * x, lambda self, x: 3 * x)

        def total(self):
            return self.unit(7)

    price = Price()
    total = price.total
    held = None
    events = []
    slot = GuardSlot(on_decision=events.append)
    pins = {}

    def result(snapshot, label):
        calls = 0

        def original():
            nonlocal calls
            calls += 1

        try:
            snapshot.call(label, original)
        except GuardBlocked:
            pass
        event = events.pop()
        return f"RESULT {event.generation} {event.decision} {calls}"

    def handle(line):
        nonlocal held
        fields = line.split(" ")
        if any(not s or any(c.isspace() for c in s) for s in fields):
            raise ValueError
        match fields:
            case ["MSET", gen, mode, variant, *prev] if len(prev) <= 1:
                Price.unit.apply(number(gen), mode, number(variant), number(prev[0]) if prev else None)
                return f"OK {gen}"
            case ["MGET"]:
                return f"VALUE {total()}"
            case ["MSTATE"]:
                m = Price.unit.pin()
                return f"METHOD {m.generation} {m.mode} {m.variant} {m.active}"
            case ["MPIN"] if held is None:
                held = Price.unit.pin()
                return f"HELD {held.generation}"
            case ["MEND"] if held is not None:
                old, held = held, None
                return f"VALUE {old.implementation(price, 7)}"
            case ["APPLY", gen, mode, limit, prefix]:
                updated = slot.apply(number(gen), mode, number(limit), prefix)
                return f"OK {updated.generation}"
            case ["BEGIN", key, label] if valid_id(key) and key not in pins:
                pinned = slot.pin()
                pins[key] = (pinned, label)
                return f"PIN {pinned.generation}"
            case ["END", key] if key in pins:
                return result(*pins.pop(key))
            case ["CALL", label]:
                return result(slot.pin(), label)
            case ["STATE"]:
                current = slot.pin()
                return f"STATE {current.generation} {current.mode}"
            case ["QUIT"]:
                return "BYE"
            case _:
                return "ERROR"

    for raw in sys.stdin.buffer:
        try:
            response = handle(raw.removesuffix(b"\n").removesuffix(b"\r").decode("utf-8"))
        except ValueError:
            response = "ERROR"
        print(response, flush=True)
        if response == "BYE":
            break


if __name__ == "__main__":
    main()
