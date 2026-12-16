# Project record: AI-CICD-01 (Sp.CarBooking.Api)

| Field | Value |
|---|---|
| Change ID | AI-CICD-01 |
| Scope | `src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api` only (pilot); other services unchanged |
| Governance | External framework `evgeny1984/ai-engineering-template`, pin `b1af6fd` (identifier only; no framework text in this repository) |
| Decision record | Issue #1 (P0/P1, frozen P1 reference), issue #2 (P2 authorization and CEI-0 S2), issue #6 (P3 authorization and execution record) |
| Owner / approver | Product owner (PO); independent reviewer is separate from the implementer |
| Baseline | `d0fc78787fd9445a375876b8da97634d58ac4476` |

## Boundaries

- Merge, repository settings (branch protection, B-05) and any deployment need separate PO authorization.
- No history rewrite. The historical credential file was removed from HEAD only; it is not to be used or tested.
- Critical/High findings block (fail closed). Exceptions only through `ci/vuln-exceptions.json` with owner, reason and expiry.

## Where things are

| Concern | Location |
|---|---|
| CI workflow | `.github/workflows/carbooking-ci.yml` |
| Gate predicate and policy | `ci/gate.py`, `ci/gate-policy.json`, `ci/tests/test_gate.py` |
| Equivalence harness (FULL + EQUIV) | `test/equiv/` (manifest `MANIFEST-P2.sha256`) |
| Unit tests | `test/Sp.CarBooking.Api.Tests/` |
| Isolated test deployment (needs PO GO) | `deploy/isolated-test/`, `.github/workflows/deploy-isolated-test.yml`, `ci/deploy_preflight.py`, `ci/deploy_smoke.py`, `ci/egress_check.py` |
| Architecture | `docs/ARCHITECTURE.md` |
