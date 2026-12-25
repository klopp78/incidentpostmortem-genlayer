# IncidentPostmortemGate

Standalone GenLayer Intelligent Contract primitive for **verifiable incident postmortem & root-cause disclosure gating** on Studionet (`61999`).

## What It Solves
Teams and protocols often publish incident postmortems that omit root-cause details, concrete remediation owners, or contradict telemetry. `IncidentPostmortemGate` lets any service register an immutable disclosure rubric and challenge window, then gates incident attestation behind multi-validator HTTPS + SHA-256 verification and Subjective Consensus (`gl.vm.run_nondet`).

## Contract Architecture (`contracts/incident_postmortem_gate.py`)
1. **`register_rubric(service_name, criteria_json, challenge_window_seconds)`**: Registers 2–6 structured disclosure criteria and a bounded challenge window (`60s–604800s`).
2. **`submit_postmortem(rubric_id, incident_ref, postmortem_url, postmortem_sha256, evidence_url, evidence_sha256)`**: Commits pinned HTTPS URLs and exact 64-hex SHA-256 hashes for both the postmortem report and telemetry/status evidence.
3. **`audit_postmortem(postmortem_id)`**: Executes `gl.vm.run_nondet(evaluate, validator)`:
   - Every validator independently fetches both pinned HTTPS documents and verifies full-body UTF-8 SHA-256 hashes (marking `passed: false` immediately on mismatch or fetch failure).
   - Validators independently evaluate each criterion against the postmortem and telemetry, require matching `passed` and per-criterion `met` flags, and verify quote/rationale faithfulness via `gl.nondet.exec_prompt`.
4. **`appeal_audit(postmortem_id, addendum_url, addendum_sha256, rationale)`**: Allows either the publisher or rubric owner one bounded appeal within `challenge_until` with a pinned HTTPS addendum (`addendum_url` + `addendum_sha256`), followed by re-audit.
5. **`finalize_postmortem(postmortem_id)`**: Permissionlessly finalizes an immutable `ipt_*` attestation record once re-audited or after `challenge_until` expires.

## Testing & Verification
```bash
pip install -r requirements-test.txt
python -m pytest tests -q
npm install
node scripts/verify-live.mjs
```

## Live Deployment (Studionet `61999`)
- **Contract Address**: `0x39298ea1052056820C1F320cf587c60282A4EC91`
- **Explorer**: https://explorer-studio.genlayer.com/address/0x39298ea1052056820C1F320cf587c60282A4EC91
- **On-Chain Lifecycle Proof**: [deployments/live-proof.json](deployments/live-proof.json) (`register_rubric` -> `submit_postmortem` -> `audit_postmortem` -> `appeal_audit` -> `audit_postmortem` -> `finalize_postmortem`)
