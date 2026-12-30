"""Capture real three-phase health receipts. Does not change deployment state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from deploy import (HOME, OP, PHASES, ROOT, binding, get_containers, listener,
                    load_plan, write)
from depend_shirudo_op.application.adapter_reports import MIN_CALLS, MIN_SECONDS
from depend_shirudo_spec import adapter
from depend_shirudo_spec.trust import MLDSAVerifier

sys.path.insert(0,str(OP))
from check import snapshot


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def read(path):
    return json.loads(path.read_bytes())


def checked_sample(name, state, mode, row):
    gen, variant = PHASES[mode]
    active = 1 if mode=="enforce" else 0
    require(state.get("container")==row["id"] and state["pid"]>1, name+" container")
    require((state["generation"], state["mode"], state["active"], state["variant"]) ==
            (gen,mode,active,variant),name+" method state")
    require(not state["faults"] and not state["would_block"] and state["calls"]>0,name+" faults")
    report=state["report"]
    require(report["pid1_start_ticks"] and report["memory_bytes"]>0 and report["limit_bytes"]==row["limit"],
            name+" sample source")
    expected=report["memory_bytes"]
    if active:
        expected=max(0,expected-report["inactive_file_bytes"])
    require(report["schema"]==("working-set-v2" if active else "cgroup-total-v1") and
            report["used_bytes"]==expected and report["usage_bp"]==expected*10000//report["limit_bytes"],
            name+" sample computation")


def capture(mode):
    plan=load_plan()
    gen,_=PHASES[mode]
    current=get_containers()
    listener()
    dashboard=snapshot()
    services={row["service"]:row for row in dashboard["adapters"]["services"]}
    require(set(current)==set(services)==set(plan["rows"]),"cohort changed")
    require(not dashboard["scan"]["running"],"unexpected active scan")
    tree={f.name:hashlib.sha256(f.read_bytes()).hexdigest()
          for f in (OP/"data/tree").glob("*.json*") if f.is_file()}
    require(tree==read(HOME/"previous-digests.json"),"original signed material differs")
    latest=read(HOME/"latest.json")
    require(0<=time.time()-latest["at"]<35,"stale reporter")
    result={"mode":mode,"generation":gen,"captured":time.time(),"business_methods_in_scope":False,
            "original_documents_unchanged":True,"services":{}}
    verifier=MLDSAVerifier.from_dir(ROOT/"health-trusted")
    for name,row in sorted(current.items()):
        original=plan["rows"][name]
        require(all(row[k]==original[k] for k in ("id","image","pid","start","restarts")),name+" restarted")
        state=latest["services"][name]
        checked_sample(name,state,mode,row)
        require(abs(state["operator_ack"]-state["sample_ms"]/1000)<12,name+" delayed sample")
        health=services[name]["health_method"]
        require(health["confirmed"] and health["online"]==1 and not health["held"]
                and health["mode"]==mode and health["generation"]==gen
                and health["active"]==state["active"],name+" Operator not confirmed")
        if mode!="observe":
            require(not health["pending"],name+" queued action after activation")
        scope=binding(name,row)
        key=scope["service"]
        raw=(ROOT/"feeds"/(key+".json")).read_bytes()
        require(raw==(HOME/"release"/mode/(name+".json")).read_bytes(),name+" different envelope")
        update=adapter.verify_update(*adapter.decode_envelope(raw),verifier,**scope)
        require(update.generation==gen and update.active==state["active"],name+" different signed target")
        ledger=read(ROOT/"reports"/("v2-"+key+".json"))
        slot,=ledger["slots"].values()
        evidence,=ledger["groups"].values()
        require(not slot["synthetic"] and slot["generation"]==gen and slot["calls"]>0 and
                slot["payload_sha256"]==update.payload_sha256 and evidence["generation"]==gen and
                not evidence["held"] and slot["calls"]>=state["calls"],name+" missing real receipt")
        result["services"][name]={"container":row,"worker_pid":state["pid"],"boot":slot["boot_id"],
            "active":state["active"],"variant":state["variant"],"generation":gen,
            "observed_since":evidence["since"],"calls":slot["calls"],"gate_calls":evidence["calls"],
            "sample_ms":state["sample_ms"],"report":state["report"],"confirmed":True,
            "signed_document_sha256":hashlib.sha256(raw).hexdigest(),
            "business_binding_confirmed":services[name]["live_verified"]}
    out=HOME/("phase-"+mode+".json")
    if mode=="observe" and out.exists():
        out=HOME/"progress.json"
    write(out,result)
    print(mode,len(current),"confirmed; calls",min(s["calls"] for s in result["services"].values()),
          "..",max(s["calls"] for s in result["services"].values()),"unchanged container/worker identities")


def audit():
    phases={name:read(HOME/("phase-"+name+".json"))["services"] for name in PHASES}
    frames=[json.loads(s) for s in (HOME/"history.jsonl").read_text().splitlines() if s.strip()]
    records={}
    for name, first in phases["observe"].items():
        stage=[rows[name] for rows in phases.values()]
        require(len({(s["worker_pid"],s["boot"],s["report"]["pid1_start_ticks"],s["container"]["id"])
                     for s in stage})==1,name+" changed process or report identity")
        samples=[f["services"][name] for f in frames if name in f["services"]]
        transitions=[]
        calls=last=0
        seen={}
        for s in samples:
            require("error" not in s,name+" reporting error")
            require(s["pid"]==first["worker_pid"] and
                    s["report"]["pid1_start_ticks"]==first["report"]["pid1_start_ticks"],
                    name+" PID changed")
            gen=s["generation"]
            if not transitions or gen!=transitions[-1]:
                transitions.append(gen)
                calls=0
            require(not last or 0<=s["operator_ack"]-last<60,name+" reporting interrupted")
            last=s["operator_ack"]
            if gen:
                checked_sample(name,s,s["mode"],first["container"])
            require(s["calls"]>=calls,name+" counter regressed")
            calls=s["calls"]
            seen[gen]=s
        require(transitions==[0,1,2,3],name+" missing phase")
        seconds=phases["enforce"][name]["observed_since"]-first["observed_since"]
        require(seconds>=MIN_SECONDS and seen[1]["calls"]>=MIN_CALLS,name+" activation evidence incomplete")
        records[name]={"seconds_until_enforce_receipt":round(seconds,2),"observed_calls":seen[1]["calls"],
            "active_calls":seen[2]["calls"],"rollback_calls":seen[3]["calls"],"samples":len(samples),
            "worker_pid":first["worker_pid"],"container":first["container"]["id"][:12],
            "schemas":[r["report"]["schema"] for r in stage],"generations":transitions,
            "working_set_difference_bytes":phases["enforce"][name]["report"]["inactive_file_bytes"]}
    write(HOME/"result.json",dict(checked=time.time(),scope="container health reporter",
          business_methods_covered=False,minimum_calls=MIN_CALLS,minimum_seconds=MIN_SECONDS,services=records))
    print("validated complete trajectories:",len(records))


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=(*PHASES,"audit"))
    stage=parser.parse_args().stage
    if stage=="audit":
        audit()
    else:
        capture(stage)
