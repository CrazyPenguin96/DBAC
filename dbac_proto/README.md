# DBAC Prototype (Host / Proxy / Terminal / PLC)

This repository is a runnable prototype aligned with your 4-node simulation mapping:

- Host (Ubuntu VM): PAP/PDP/AA - policy B selection, mechanism bundle, evidence pi, decision and token issuance
- Proxy (Docker): PEP - token check, revocation, rate limit, budget, degrade; forwards to PLC; writes JSONL logs
- Terminal (Raspberry Pi): client + load generator
- PLC (Raspberry Pi): PLC simulation service

## Quick start (single machine demo via docker compose)

1) Generate Ed25519 keys:

```bash
python tools/generate_keys.py
```

Copy the two env lines and export them:

```bash
export HOST_SIGN_SK_B64=...
export HOST_VERIFY_VK_B64=...
```

2) Run services:

```bash
cd deploy
docker compose up
```

3) Run terminal client (on host machine):

```bash
pip install -r requirements.txt
python terminal/client.py
```

Proxy logs (JSONL) are in the docker volume. To analyze:

- If running locally with bind mount, you can map /var/log/dbac_proxy.jsonl out of the container, or add a volume mapping.
- Then:

```bash
python experiments/analyze.py /path/to/dbac_proxy.jsonl
```

## Notes
- Token is a demo JSON string. For stronger security, replace with signed JWT (EdDSA) for offline verification.
- Revocation list endpoint: GET /revocations and POST /revoke?token_hash=...
