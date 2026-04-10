# DBAC Prototype Experiments (Scenarios)

## A. Functional correctness
- ReadTelemetry: expect ALLOW, mechanisms = rate + budget + account
- ExportWindow: expect ALLOW, mechanisms = degrade + rate + budget + account; proxy returns features-only
- WriteSamplingProfile: expect ALLOW, mechanisms = rollback + account (+ optional collateral)

## B. Deny-by-evidence-failure
- Tamper token JSON (exp/scope) and replay; expect DENY (TokenParseError/TokenExpired) in demo.
- In a real signed-JWT version: any tamper => signature failure => DENY.

## C. Upper-bound constraint (U <= B)
- Increase export minutes to reach U > B => DENY with reason UpperBoundTooHigh.

## D. Budget and rate limiting
- Repeated export consumes budget => BudgetExceeded.
- Loadgen high QPS => RateLimited.

## E. Revocation
- Call host /revoke with token_hash; replay => TokenRevoked.
