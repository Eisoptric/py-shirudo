"""What the operator uses from outside.

    osv.py       the OSV advisory database
    upstream.py  the upstream fix as a diff; installing a release in a container
    json_files.py  the small files the pipeline keeps between passes
    models/      the model backends: Claude Code CLI, Anthropic API,
                 OpenAI-compatible; and the prompts they are given
    sandbox.py   run the harness in a locked-down container
    harness.py   runs INSIDE that container: one payload, one outcome
    signing.py   ML-DSA-87 signatures through OpenSSL
    registry.py  push a tree to an OCI registry
"""
