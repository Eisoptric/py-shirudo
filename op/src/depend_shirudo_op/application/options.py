"""Everything a pass, the forge and the operator service are told.

One plain object. The operator service fills in the directories from its
data directory and the rest from what was saved in the dashboard; a test
fills in what it needs. There is no command line behind it.
"""

from dataclasses import dataclass


@dataclass
class Options:
    # Where things are.
    data: str = ".depend-shirudo"              # the operator's directory
    work: str = None                      # state, cases and reports of the scan
    inventory: list = None                # reports of the targets: files or directories
    sources: str = None                   # application sources the targets sent
    tree: str = None                      # the tree directory upatches are staged in
    key: str = None                       # signing_key.pem; None publishes unsigned

    # The operator service.
    root_key: str = None                  # where the root key is; None: with the other keys
    listen: str = "127.0.0.1:8780"
    docker_port: int | None = None        # automatic on macOS, -1 disables, 0 requests a free port
    every: int = 1800                     # seconds between passes
    promote_after: int | None = 900       # seconds observed before a upatch enforces; None: a person promotes
    promote_calls: int = 300              # real calls observed before a upatch enforces, at least 1
    promote_by: str = "both"              # which of the two decides: "calls", "time" or "both"
    notify_url: str = None                # where notices are sent; None keeps them on the dashboard
    no_scan: bool = False                 # serve only: run no passes
    unsigned: bool = False                # legacy input, rejected by the service
    publish_cmd: str = None               # run after every publish; {dir} is the tree directory

    # What a pass works on.
    only: list = None                     # these advisory ids only
    retry: list = None                    # forget entries recorded with these outcomes
    limit: int = 0                        # at most this many findings; 0 for all
    include_unloaded: bool = False        # also packages and modules no process imported
    list: bool = False                    # only list the new advisories
    triage_only: bool = False             # stop after triage

    # How much at once, and how much in all. 0 is no limit.
    jobs: int = 0                         # cases built at the same time
    triage_jobs: int = 0                  # triage calls at the same time
    budget_calls: int = 0                 # model calls one pass may make

    # The forge.
    rounds: int = 10
    clean_rounds: int = 2                 # white-box rounds a candidate must hold in a row
    blind_rounds: int = 0                 # red rounds without the candidate's source, first
    min_evidence: int = 8                 # tests a candidate needs before an idle round counts

    # Both default to what the published patches were made with. The new ones
    # have been tested without a model only; see docs/pipeline.md.
    flow: str = "last"                    # "last", or "best": keep the best candidate, no exam
    prompts: str = "v1"                   # "v1" or "v2"

    # Local demonstration only. Other operators require provisioned credentials.
    demo_login: bool = False

    # The sandbox.
    image: str = "python:3.12-slim"
    no_sandbox: bool = False              # run on this machine with NO isolation: tests only

    # The model service.
    backend: str = "claude-code"          # "claude-code", "openai" or "api"
    model: str = "claude-opus-5-5"
    effort: str = "medium"
    endpoint: str = None                  # base URL of an OpenAI-compatible API
    api_key: str = None
