# RQ2 fairness-extension experiment pack

This pack is a standalone, dependency-free simulator for the revision experiments proposed to address the reviewer comment that the current RQ2 compares DBAC against static baselines while DBAC uniquely benefits from runtime stop-loss mechanisms.

## What is implemented

Models:
- DBAC
- ABAC-static
- ABAC-dyn (dynamic attribute re-evaluation)
- UCON-pre-on (pre-update reservation + ongoing authorization)

Scenarios:
1. `latent_budget_abuse_fair`
2. `midstream_risk_spike`
3. `midstream_revocation`
4. `degrade_vs_deny_boundary`

## Paper parameters encoded here

The script directly uses the surrogate-loss instantiation and default parameters described in the paper draft:

- `B(ExportWindow)=5.0`
- `gamma_rate=0.3`
- `gamma_budget=0.4`
- `gamma_degrade=0.8`
- `export_degrade_threshold=0.8`
- `proxy_reeval_trigger=0.7`
- `FULL_EXPORT_BUDGET_COST=2.0`
- `DEGRADED_EXPORT_BUDGET_COST=1.0`

## Run

```bash
python rq2b_new_experiments.py
```

## How to read the output

- `latent_budget_abuse_fair`: shared mutable budget is exposed to DBAC, ABAC-dyn, and UCON-pre-on.
- `midstream_risk_spike` and `midstream_revocation`: isolate continuous authorization under a shared chunked execution path.
- `degrade_vs_deny_boundary`: full request is infeasible but degraded request is feasible; this is the main scenario showing DBAC's distinct value beyond continuous control alone.