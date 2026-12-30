"""Local OpenTelemetry 2.2.0 health rollout. Paths come only from the demo owner."""
import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from depend_shirudo_op.domain.adapter_catalog import RUNTIME, HEALTH_TARGET
from depend_shirudo_op.infrastructure import signing
from depend_shirudo_spec import adapter
from depend_shirudo_spec.trust import MLDSAVerifier

HOME = Path(os.environ["E"]).resolve()
OP = Path(os.environ["LAB"]).resolve()
DEMO = Path(os.environ["OT"]).resolve()
ROOT = OP / "data" / "adapter-v2"
BINARY = HOME / "bin" / "m1-health"
PHASES = {"observe": (1, 1), "enforce": (2, 1), "off": (3, 0)}
PROJECT = "dsotel220live"
ENDPOINT = "127.0.0.1:8782"
sys.path.insert(0, str(DEMO))
from relay import listener


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data if isinstance(data, bytes) else json.dumps(data, sort_keys=True).encode())
    tmp.replace(path)


def docker(*args):
    return subprocess.check_output(["docker", *args], timeout=45, stdin=subprocess.DEVNULL)


def get_containers():
    ids = docker("ps", "-q", "--filter", "label=com.docker.compose.project="+PROJECT).decode().split()
    fields = ("index .Config.Labels \"com.docker.compose.service\"", ".Id", ".Image", ".Config.Image",
              ".State.StartedAt", ".State.Pid", ".Name", ".State.Status", ".HostConfig.Memory",
              ".HostConfig.MemorySwap", ".RestartCount")
    template = "|".join("{{"+k+"}}" for k in fields)
    text = docker("inspect", "--type", "container", "--format", template, *ids).decode()
    rows = {}
    for line in text.splitlines():
        service, cid, image, tag, start, pid, name, status, limit, swap, restarts = line.split("|")
        if service not in RUNTIME:
            continue
        if (name != "/"+PROJECT+"-"+service+"-1" or status != "running" or service in rows
                or tag != "ghcr.io/open-telemetry/demo:2.2.0-"+service
                or not re.fullmatch("[a-f0-9]{64}", cid) or not re.fullmatch("sha256:[a-f0-9]{64}", image)):
            raise ValueError("unexpected service or image: "+service)
        rows[service] = dict(id=cid, image=image, start=start, pid=int(pid), limit=int(limit),
                             swap=int(swap), restarts=int(restarts))
    if set(rows) != set(RUNTIME):
        raise ValueError("missing live services: "+str(set(RUNTIME)-set(rows)))
    return rows


def binding(service, row):
    build = digest((row["image"] + "/" + digest(BINARY.read_bytes())).encode())
    return dict(service="health-"+service, target=HEALTH_TARGET, runtime="go", build_sha256=build,
                format=adapter.METHOD_FORMAT)


def enroll():
    rows = get_containers()
    baseline = {r[0]: r[1:4] for line in (HOME/"baseline.psv").read_text().splitlines()
                if (r := line.split("|"))}
    if any([r["id"], r["image"], r["start"]] != baseline[s] for s,r in rows.items()):
        raise RuntimeError("deployment changed since preflight")
    if (HOME/"plan.json").exists():
        raise RuntimeError("already prepared")
    if any((ROOT/part/("health-"+s+".json")).exists()
           for part in ("enrollments", "feeds", "reports") for s in rows):
        raise RuntimeError("health slot already enrolled")
    private = HOME/"test-identity"
    pub, = private.glob("*.pub")
    trusted = ROOT/"health-trusted"
    if trusted.exists():
        raise RuntimeError("health trust already configured")
    verifier = MLDSAVerifier.from_dir(private)
    for service in sorted(rows):
        scope = binding(service, rows[service])
        cred = secrets.token_urlsafe(36)
        write(HOME/"credentials"/(service+".json"), {"token":cred})
        config = {k:scope[k] for k in ("target","format","build_sha256")}
        config["report_token_sha256"] = digest(cred.encode())
        write(HOME/"enrollments"/(scope["service"]+".json"), config)
        for mode, (gen, variant) in PHASES.items():
            payload = adapter.method_bytes(variant)
            manifest = adapter.manifest_bytes(**scope, generation=gen, mode=mode, payload=payload)
            signature = signing.sign(manifest, str(private/"signing_key.pem"))
            verified = adapter.verify_update(manifest, signature, payload, verifier,
                                              previous_generation=gen-1, **scope)
            if verified.variant != variant or verified.mode != mode:
                raise RuntimeError("selector mismatch")
            raw = {k:base64.b64encode(v).decode("ascii") for k,v in
                   dict(manifest=manifest, signature=signature, payload=payload).items()}
            write(HOME/"release"/mode/(service+".json"), raw)
    write(trusted/pub.name, pub.read_bytes())
    for f in (HOME/"enrollments").glob("*.json"):
        write(ROOT/"enrollments"/f.name, f.read_bytes())
    write(HOME/"plan.json", {"rows":rows, "binary":digest(BINARY.read_bytes()), "public":pub.stem})
    print("Verified 51 signed health-only envelopes and enrolled", len(rows), "reporters")


def load_plan():
    plan = json.loads((HOME/"plan.json").read_bytes())
    if digest(BINARY.read_bytes()) != plan["binary"]:
        raise ValueError("worker build changed")
    return plan


def deploy():
    plan = load_plan()
    rows = get_containers()
    destination = "/ds-health-" + plan["binary"][:20]
    for name, row in rows.items():
        expected = plan["rows"][name]
        if any(row[k]!=expected[k] for k in ("id", "image", "start", "pid")):
            raise RuntimeError("service changed: "+name)
    for name in ("checkout", "product-catalog"):
        row = rows[name]
        if row["limit"] == 20*1024*1024:
            new = 32*1024*1024
            args = ["update", "--memory", str(new)]
            if row["swap"]>0:
                args.extend(["--memory-swap",str(max(row["swap"],new))])
            docker(*args, row["id"])
    def copy(name):
        cid = rows[name]["id"]
        docker("cp", str(BINARY), cid+":"+destination)
        # Read back only the newly installed worker and compare its exact bytes.
        import io, tarfile
        with tarfile.open(fileobj=io.BytesIO(docker("cp", cid+":"+destination, "-"))) as archive:
            f, = archive.getmembers()
            if not f.isfile() or (f.mode & 0o022) or digest(archive.extractfile(f).read()) != plan["binary"]:
                raise RuntimeError("copy mismatch: "+name)
        return name
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        copied = list(pool.map(copy, rows))
    write(HOME/"installed.json",dict(services=sorted(copied),path=destination,at=time.time()))
    print("Verified installed file in",len(copied),"containers")


def publish(mode):
    listener()
    plan = load_plan()
    rows = get_containers()
    if any(rows[s]["id"]!=r["id"] for s,r in plan["rows"].items()):
        raise RuntimeError("original cohort changed")
    auth = (OP/"data"/"admin_token").read_text().strip()
    status = {}
    for service in sorted(rows):
        conn = http.client.HTTPConnection(ENDPOINT, timeout=15)
        try:
            data = (HOME/"release"/mode/(service+".json")).read_bytes()
            conn.request("POST","/api/adapters/feeds/health-"+service, data,
                         {"Authorization":"Bearer "+auth,"X-Depend-Shirudo":"dashboard",
                          "Content-Type":"application/json"})
            response = conn.getresponse()
            result = json.loads(response.read(2048))
            status[service] = result.get("state",str(response.status))
        finally:
            conn.close()
    write(HOME/("published-"+mode+".json"),dict(time=time.time(),results=status))
    print(mode,status)
    if any(x not in ("pending","published") for x in status.values()):
        raise RuntimeError("some selectors were not accepted")


if __name__ == "__main__":
    os.umask(0o077)
    action = sys.argv[1]
    if action == "enroll":
        enroll()
    elif action == "deploy":
        deploy()
    elif action in PHASES:
        publish(action)
    else:
        raise SystemExit("expected enroll, deploy, observe, enforce or off")
