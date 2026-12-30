"""The operator side of depend-shirudo: find advisories, forge upatches, sign and
publish them.

    domain/          what a case and an outcome are, the rules that judge a
                     candidate, and what the blue side may be told
    application/     the use cases: a scan pass, triage, building a case,
                     the forge loop, publishing and promoting
    infrastructure/  the advisory database, the model backends, the Docker
                     sandbox and the harness that runs inside it, signing,
                     the OCI registry
    interface/       the command line, and the operator service with its
                     HTTP interface and dashboard

A layer may import from the layers above it in this list, never from the
ones below: nothing in domain/ or application/ knows about the command line
or HTTP.
"""

__version__ = "0.1.0"
