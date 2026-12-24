# Incident INC-2026-12-01 Postmortem (Initial Draft)

- **Summary**: RPC gateway returned HTTP 503 for 14 minutes on 2026-12-01.
- **Root Cause**: Connection pool exhaustion under burst traffic.
- **Impact**: ~12% of read requests failed between 04:10 UTC and 04:24 UTC.
- **Remediation**: We will review pool settings next sprint.
