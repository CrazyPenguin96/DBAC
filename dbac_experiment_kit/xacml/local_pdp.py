from __future__ import annotations

from fastapi import FastAPI, Request
from common.metrics import LATENCY_HIST, REQUEST_COUNTER, metrics_response
import time

app = FastAPI(title="Local XACML-like PDP")


@app.get('/health')
def health():
    return {'ok': True}


@app.get('/metrics')
def metrics():
    return metrics_response()


@app.post('/evaluate')
async def evaluate(req: Request):
    t0 = time.perf_counter()
    body = await req.json()
    access_subject = {x['AttributeId']: x['Value'] for x in body['Request']['AccessSubject']['Attribute']}
    resource = {x['AttributeId']: x['Value'] for x in body['Request']['Resource']['Attribute']}
    action = {x['AttributeId']: x['Value'] for x in body['Request']['Action']['Attribute']}
    env = {x['AttributeId']: x['Value'] for x in body['Request']['Environment']['Attribute']}
    role = access_subject.get('subject:role', 'operator')
    risk = float(env.get('env:risk_score', 0.0))
    act = action.get('action:id')
    decision = 'Deny'
    obligations = []
    rule_id = 'deny'
    if act == 'ReadTelemetry':
        decision = 'Permit'
        rule_id = 'read'
    elif act == 'ExportWindow':
        if role in {'engineer', 'admin'} and risk < 0.6:
            decision = 'Permit'
            rule_id = 'export_full'
        elif risk < 0.8:
            decision = 'Permit'
            obligations = ['degrade_to_features']
            rule_id = 'export_degrade'
    elif act == 'WriteSamplingProfile':
        if role in {'engineer', 'admin'} and risk < 0.4:
            decision = 'Permit'
            obligations = ['rollback_guard']
            rule_id = 'write'
    elapsed = time.perf_counter() - t0
    REQUEST_COUNTER.labels('xacml_local', 'xacml', act, 'ALLOW' if decision == 'Permit' else 'DENY', 'na').inc()
    LATENCY_HIST.labels('xacml_local', 'xacml', act, 'eval').observe(elapsed)
    return {'decision': decision, 'policy_id': 'xacml-local-policy', 'rule_id': rule_id, 'obligations': obligations}
