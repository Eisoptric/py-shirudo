"""What a session is given: the adapters that reach the outside world."""

from dataclasses import dataclass

from .session import Session


@dataclass
class Adapters:
    read_lock: object                 # () -> [LockedPackage]
    find_advisories: object           # [LockedPackage] -> [Advisory]
    make_model: object                # () -> Model
    attack_from_outside: object       # (model, board, advisories, boxes) -> [ExternalResult]
    traffic_script: object = None     # the service's traffic script, loaded, or None
    start_traffic: object = None      # (script, on_failure) -> BackgroundTraffic, started


__all__ = ["Adapters", "Session"]
