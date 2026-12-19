"""pyshirudo-redteam: measure what the upatches stop, and what they break.

A program of its own. It shares no code with the operator or the target: it
reads the files the operator publishes (the signed tree, its cases, its
source-triage verdicts) and attacks containers of the service under test.

    domain/          what an attack, an outcome and a score are; no I/O
    application/     the use cases: a round of attacks, writing new attacks,
                     attacking from outside, the account of a run
    infrastructure/  OSV, Docker, the model service, the operator's files
    interface/       the command line and the terminal board
"""
