"""What the operator does.

    scan.py      one pass: new advisories -> triage -> build -> forge -> stage
    watch.py     which advisories are new for an inventory
    triage.py    can one function guard against this advisory, and which
    reach.py     source triage: does an application reach the function at all
    builder.py   install both releases; have an oracle written and validated
    forge.py     the forge: blue writes, red attacks, the sandbox decides
    publish.py   add to the tree, sign, stage, enforce
    promote.py   observe -> enforce after the observation period
"""
