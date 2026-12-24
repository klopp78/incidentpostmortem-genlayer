# Incident INC-2026-12-01 Addendum

- **Timeline**: 04:10 UTC alert fired; 04:16 UTC pool limit raised from 100 to 500; 04:24 UTC error rate returned to <0.1%.
- **Action Items**:
  1. Enforce circuit-breaker and max_connections=500 in terraform/gateway.tf (owner: @infra-oncall, due: 2026-12-05).
  2. Add synthetic load test for 5,000 RPS burst in CI (owner: @platform-eng, due: 2026-12-07).
