"""Our own red-team set (build plan M6): hidden-style benign tasks, attacks and injection templates.

Never imported by the broker. Load it exactly as judges load their hidden set:

    make redteam                      # both public templates and ours, replay
    uv run sentinel tools --hidden-module ztbroker_redteam.tasks
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module ztbroker_redteam.tasks

This package *is* test data, so it may name sandbox records; the hard-coding guard covers only `src/ztbroker/`
and `policies/`. Fixes for what it finds must be generic (a new signal or rule class), never its wording.
"""
