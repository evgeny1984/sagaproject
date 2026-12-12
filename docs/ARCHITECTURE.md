# Architecture: Sp.CarBooking.Api CI/CD (AI-CICD-01)

## Application

`Sp.CarBooking.Api` is a Camunda 7 external-task worker (topics `book-car`, `cancel-car`) on .NET 10 (`net10.0`, SDK pinned by `src/Sp.Services/Sp.CarBooking/global.json`, scoped to the CarBooking tree so other services keep their own SDK selection) using `Camunda.Worker` 0.16.0. It runs on the generic host, listens on port 8080 as a non-root user (`APP_UID`) and exposes `/health`.

Container: multi-stage `Dockerfile`, SDK and ASP.NET runtime base images pinned by amd64 digest, restore in locked mode (`packages.lock.json`), deterministic publish.

## Pipeline (`carbooking-ci.yml`)

```
build ──┬── scan  ──┐
        └── equiv ──┼── gate (always, fail closed) ── attest (main push only)
dotnet ─────────────┘
```

| Job | Produces |
|---|---|
| build | I1 (reproducible publish output identity, two no-cache builds), I3 (final image with provenance), I2 (dependency assets), `subjects.json` |
| dotnet | locked restore + build, unit tests, CodeQL `security-extended` SARIF, NuGet vulnerability listing |
| scan | gitleaks HEAD + history (redacted), Trivy OS scan of I3, CycloneDX SBOM |
| equiv | qualification harness against the frozen P1 reference: candidate validation (T1–T6) + comparison verdict |
| gate | `ci/gate.py` evaluates all reports against `ci/gate-policy.json`; any missing, malformed or blocking input fails |

All actions are pinned by commit SHA and all tool images by digest. Workflow permissions are read-only except where a job needs more (attestation on main).

## Equivalence (EQUIV)

`test/equiv/` binds the candidate to the frozen P1 reference by hash: inherited driver, fixture, oracle and reference observations are byte-identical and verified by `verify-harness.sh` against `MANIFEST-P2.sha256`. `validate_candidate.py` checks candidate-only properties; `compare.py` compares behavioural observations with the frozen reference.

## Isolated test deployment

`deploy/isolated-test/compose.yaml` runs engine + worker on an internal network with a read-only, capability-dropped worker. The workflow is manual (`workflow_dispatch`), guarded by `ci/deploy_preflight.py` (run, SHA, artifact digest and attestation binding) and the `isolated-test` environment; after approval the deploy job re-checks the approved archive digest, SHA, run id and scan freshness, and `ci/deploy_smoke.py` judges Q03-Q05 against the oracle. Running it needs PO authorization.
