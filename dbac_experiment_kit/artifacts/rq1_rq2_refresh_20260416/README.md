# RQ1/RQ2 Refresh Artifacts

This directory stores the refreshed experiment outputs used to strengthen the manuscript's RQ1 and RQ2 sections on April 16, 2026.

Contents:

- `rq1/`: expanded correctness-validation outputs for low-risk allow, malformed-token fail-closed, and repeated over-bound blocking.
- `rq2/`: aggregate JSON outputs for the repeated-run versions of the RQ2 comparison and stop-loss tables.

Reproduction scripts:

- `dbac_experiment_kit/experiments/run_rq1_refresh.py`
- `dbac_experiment_kit/experiments/run_rq2_repeatability_refresh.py`

These artifacts were produced from the experiment kit using the `local` runner backend on the Ubuntu experiment host.
