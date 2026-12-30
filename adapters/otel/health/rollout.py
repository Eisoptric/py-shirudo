"""Observe the real gate. Verify activation, then always withdraw this demo revision."""
import os
import subprocess
import sys
import time

from accept import HOME, ROOT, audit, capture, read, require
from deploy import DEMO, PHASES, publish, write


def stamp(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def check_shop(name):
    proc = subprocess.run([sys.executable, "-B", str(DEMO/"check_live.py")],
                          cwd=DEMO, capture_output=True, timeout=90)
    if proc.returncode:
        raise RuntimeError("shop check failed at "+name)
    write(HOME/("shop-"+name+".json"),proc.stdout)
    stamp("shop "+name+" confirmed")


def wait_for(mode, names, deadline):
    generation = PHASES[mode][0]
    last = -1
    while time.monotonic() < deadline:
        record = read(HOME/"latest.json")
        rows = record["services"]
        if time.time() - record["at"] > 45 or set(rows) != names:
            raise RuntimeError("missing live health reports")
        if any(s.get("faults") or s.get("would_block") for s in rows.values()):
            raise RuntimeError("unhealthy observation")
        if any(s.get("generation",0)>generation for s in rows.values()):
            raise RuntimeError("unexpected later revision")
        matching = [s for s in rows.values() if s.get("mode")==mode and s.get("generation")==generation]
        if len(matching) != last:
            last = len(matching)
            stamp(f"{mode} receipts {last}/{len(names)}")
        if len(matching)==len(names) and min(s["calls"] for s in matching)>=5:
            return
        time.sleep(4)
    raise TimeoutError("missing confirmations for "+mode)


def run():
    os.umask(0o077)
    first=read(HOME/"phase-observe.json")["services"]
    names=set(first)
    require(len(names)==17 and not (HOME/"published-off.json").exists(),"not a fresh observation")
    require(all((ROOT/"feeds"/("health-"+name+".json")).read_bytes()==
                (HOME/"release"/"observe"/(name+".json")).read_bytes() for name in names),
            "unexpected starting revision")
    require(all((ROOT/"feeds"/("health-"+name+".pending")).read_bytes()==
                (HOME/"release"/"enforce"/(name+".json")).read_bytes() for name in names),
            "unexpected scheduled revision")
    deadline=time.monotonic()+max(0,max(s["observed_since"] for s in first.values())+900-time.time())+180
    failure=None
    try:
        wait_for("enforce",names,deadline)
        capture("enforce")
        check_shop("enforce")
        stamp("recorded active measurements for all container methods")
    except Exception as e:
        failure=e
        stamp("check failed; withdrawing approved demo selectors: "+type(e).__name__)
    for name in names:
        current=(ROOT/"feeds"/("health-"+name+".json")).read_bytes()
        require(any(current==(HOME/"release"/phase/(name+".json")).read_bytes()
                    for phase in ("observe","enforce")), "unexpected revision at withdrawal")
    publish("off")
    wait_for("off",names,time.monotonic()+120)
    capture("off")
    check_shop("off")
    if failure is not None:
        raise failure
    audit()
    stamp("all checks passed")


if __name__=="__main__":
    run()
