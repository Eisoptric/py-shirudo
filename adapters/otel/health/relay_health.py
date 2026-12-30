"""Local target relay for container health only. One Operator, one process per container.

Secrets and envelope verification stay on the host. The fixed Go worker sees
only validated numeric selectors via its private stdin. Status reads never
call the reporting method. The worker's own cgroup sampling clock does.
"""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
import select
import signal
import subprocess
import sys
import threading
import time

from deploy import HOME, ENDPOINT, binding, get_containers, listener, load_plan, write
from depend_shirudo.application.guard_client import GuardClient
from depend_shirudo.application.method_port import MethodReceipt, NativeMethodPort
from depend_shirudo_spec.trust import MLDSAVerifier


class Worker:
    def __init__(self, name, row, plan):
        self.name = name
        self.row = row
        self.latest = None
        self.first = None
        self.process = subprocess.Popen(
            ["docker","exec","-i","--user","65532:65532","-e","GOMAXPROCS=1",
             "-e","GOMEMLIMIT=5MiB",row["id"],"/ds-health-"+plan["binary"][:20]],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0)
        try:
            scope = binding(name,row)
            token = json.loads((HOME/"credentials"/(name+".json")).read_bytes())["token"]
            port = NativeMethodPort("go",self.install,self.snapshot)
            self.snapshot()
            self.client = GuardClient(
                endpoint="http://"+ENDPOINT,token=token,service=scope["service"],
                instance="health-"+name, target=scope["target"],build_sha256=scope["build_sha256"],
                verifier=MLDSAVerifier.from_dir(HOME/"test-identity"),state_dir=HOME/"state"/name,
                synthetic=False,method_slot=port)
        except BaseException:
            self.close()
            raise

    def tell(self, text):
        self.process.stdin.write((text+"\n").encode("ascii"))
        if not select.select([self.process.stdout],[],[],12)[0]:
            raise TimeoutError(self.name)
        data = self.process.stdout.readline(4096)
        if not data or not data.endswith(b"\n"):
            raise RuntimeError("worker disconnected: "+self.name)
        reply = json.loads(data)
        if "error" in reply:
            raise ValueError("method selection rejected: "+self.name)
        return reply

    def install(self, revision):
        self.tell(f"select {revision.generation} {revision.mode} {revision.variant} {revision.previous}")

    def snapshot(self):
        state = self.tell("state")
        # No sample exists immediately after a selection. Wait for the next
        # real two-second tick, without crediting reads or control messages.
        for _ in range(15):
            if state["sample_ms"]:
                break
            time.sleep(.2)
            state = self.tell("state")
        report = state["report"]
        if not 0 <= time.time()*1000-state["sample_ms"]+1000 < 13000:
            raise ValueError("missing or stale sample: "+self.name)
        if not report["pid1_start_ticks"] or report["limit_bytes"] != self.row["limit"]:
            raise ValueError("container identity or limits changed: "+self.name)
        actual = report["memory_bytes"]
        if state["active"] == 1:
            expected = max(0,actual-report["inactive_file_bytes"])
            schema = "working-set-v2"
        else:
            expected, schema = actual,"cgroup-total-v1"
        if (report["used_bytes"] != expected or report["schema"] != schema or
                report["usage_bp"] != expected*10000//report["limit_bytes"]):
            raise ValueError("health report disagrees with method: "+self.name)
        identity = (state["pid"],report["pid1_start_ticks"])
        if self.first is None:
            self.first = identity
        if identity != self.first:
            raise RuntimeError("worker or service restarted: "+self.name)
        self.latest = state
        return MethodReceipt(**{k:state[k] for k in MethodReceipt.__dataclass_fields__})

    def sync(self):
        try:
            seen = self.client.sync(timeout=10)
            if seen != self.latest["generation"]:
                raise ValueError("generation mismatch")
            return {**self.latest,"container":self.row["id"],"operator_ack":time.time(),
                    "reconciled_reports":self.client.reconciled_reports}
        except Exception as e:
            return {"error":type(e).__name__,"status":getattr(e,"code",None)}

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.process.stdout.close()


def main():
    os.umask(0o077)
    lock=(HOME/"relay.lock").open("a")
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    plan=load_plan()
    listener()
    rows=get_containers()
    if any(r["id"]!=plan["rows"][n]["id"] or r["image"]!=plan["rows"][n]["image"] for n,r in rows.items()):
        raise RuntimeError("expected enrolled container cohort")
    workers={}
    done=threading.Event()
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,lambda *_:done.set())
    (HOME/"relay.pid").write_text(str(os.getpid()))
    try:
        for name,row in sorted(rows.items()):
            workers[name]=Worker(name,row,plan)
        with ThreadPoolExecutor(8) as pool, (HOME/"history.jsonl").open("a",buffering=1) as log:
            while not done.is_set():
                try:
                    listener()
                    snapshots=dict(zip(workers,pool.map(Worker.sync,workers.values())))
                    record={"at":time.time(),"services":snapshots}
                    write(HOME/"latest.json",record)
                    log.write(json.dumps(record,separators=(",",":"))+"\n")
                    errors={n:s["error"] for n,s in snapshots.items() if "error" in s}
                    if errors:
                        print("sync failures",errors,flush=True)
                    if any(w.process.poll() is not None for w in workers.values()):
                        raise RuntimeError("container health process stopped")
                except (OSError,subprocess.SubprocessError) as exc:
                    print("Operator unavailable",type(exc).__name__,flush=True)
                done.wait(8)
    finally:
        for worker in workers.values():
            worker.close()
        (HOME/"relay.pid").unlink(missing_ok=True)


if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="start":
        with (HOME/"relay.log").open("a") as log:
            child=subprocess.Popen([sys.executable,"-Bu",__file__],stdin=subprocess.DEVNULL,
                                   stdout=log,stderr=log,start_new_session=True)
        print("Local health relay",child.pid)
    else:
        main()
