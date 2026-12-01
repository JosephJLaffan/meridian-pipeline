# Meridian Expenses API

Internal staff expense API used as the CA2 (Secure Programming) codebase.

## Quick start

```powershell
$env:SESSION_SECRET = "dev-only-secret-change-me-0123456789"
node app/server.js
# then in a second terminal:
node --test tests/security/business-logic.test.js tests/security/authorisation.test.js
```

Requires Node.js >= 22.5 (uses the built-in `node:sqlite` driver).
Zero runtime dependencies; one development dependency (`marked`, docs only).

## Security pipeline

| Stage | Tool | Runs | Fails when |
| --- | --- | --- | --- |
| 1. Secret detection | gitleaks | CI (gitleaks-action) | any secret, anywhere in history |
| 2. Static analysis (SAST) | semgrep + custom rules | CI | finding at severity ERROR |
| 3. Dependency / supply-chain (SCA) | npm audit | CI + local | advisory at high or critical |
| 4. Custom scripted tests | node:test | CI + local | any failing test |

CI: `.github/workflows/security-pipeline.yml` - push, pull_request, weekly
schedule, and manual dispatch.

## Demonstration (introduce - observe - revert)

The six deliberate demonstrations (five blocking-failure cases plus one
warning-band case that stays green) and their revert steps are documented
in `demos/DEMO.md`. Each demo evidence capture is expected under `evidence/`.

## Evidence provenance

`evidence/E01`-`E05` were captured in a Linux build environment (Node 22.20.0)
during pipeline development against the exact sources shipped here. CI-run
captures (semgrep, gitleaks, npm audit) are produced by GitHub Actions after
pushing to GitHub - see the Build Guide (CI capture naming table, stage 6).
