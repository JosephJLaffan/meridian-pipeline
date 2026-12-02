# Demonstration protocol: introduce a vulnerability, watch the pipeline fail, revert

Each demo below is a single commit. Make the change, commit, push, and observe.
Capture the failing output (from GitHub Actions or a local run) into `evidence/`.
Then revert with `git revert <sha>` (except Demo 5, read its note first).

Never leave any of these changes in the final state of the repository.

---

## Demo 1 - SQL injection in claim search (CWE-89)

In `app/server.js`, find the search route (GET /api/claims/search) and replace
the parameterised block with the concatenation below.

Before (clean):

```js
    const escaped = q.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
    const rows = db.prepare(
      "SELECT id, title, amount_cents, status, created_at FROM claims WHERE owner_id = ? AND title LIKE ? ESCAPE '\\' ORDER BY id DESC"
    ).all(user.uid, `%${escaped}%`);
```

After (vulnerable):

```js
    const rows = db.prepare(
      "SELECT id, title, amount_cents, status, created_at FROM claims WHERE title LIKE '%" + q + "%' ORDER BY id DESC"
    ).all();
```

Expected to fail: Stage 2 (blocking rule `js.sqlite.sql-string-concatenation`) and Stage 4 (custom test A5 "search: no cross-user leakage
under injection payloads"). Captured local evidence: `evidence/E02`.

## Demo 2 - IDOR in claim read (CWE-639)

In `app/server.js`, GET /api/claims/:id route, change

```js
    const claim = db.prepare("SELECT id, title, amount_cents, status, created_at FROM claims WHERE id = ? AND owner_id = ?").get(id, user.uid);
```

to

```js
    const claim = db.prepare("SELECT id, title, amount_cents, status, created_at FROM claims WHERE id = ?").get(id);
```

Expected to fail: Stage 4 (custom test A2 "blocks horizontal IDOR between staff
members"). Captured local evidence: `evidence/E03`.

## Demo 3 - missing server-side amount validation (CWE-840 class)

In `app/server.js`, POST /api/claims route, delete this block:

```js
    // Business rule: amounts must be positive and within the company limit.
    if (amountCents <= 0 || amountCents > AMOUNT_LIMIT_CENTS) {
      return json(res, 400, { error: "Amount must be between 0 and 5000.00 EUR" });
    }
```

Expected to fail: Stage 4 (custom tests B1, B2 and B6; the boundary test B5
still passes, since acceptance of the cap value is correct behaviour with or
without the validation block). Captured local evidence: `evidence/E04`.

## Demo 4 - vulnerable dependency (CVE/GHSA high)

In `package.json`, change the devDependency

```json
    "marked": "^18.2.1"
```

to

```json
    "marked": "4.0.9"
```

Commit, push, and in the SCA job first run `npm install --package-lock-only` if
you changed the workspace lockfile, or regenerate the lockfile before pushing.
Expected to fail: Stage 3 (npm audit reports the two high advisories
GHSA-rrrm-qjm4-v8hf and GHSA-5v2h-r2cx-5xgj, ReDoS in marked < 4.0.10).
Advisory data captured in `evidence/E05`.

## Demo 5 - hardcoded SMTP password (CWE-798)

Create a new file `config/mail.js`:

```js
// Transactional mail settings (demo - NEVER do this)
const SMTP_HOST = "smtp.internal.meridian.example";
// Before committing, replace the "..." on the next line with a strong
// DUMMY password of your own choosing (12+ characters). Never use a
// real credential - the whole point is that gitleaks catches it:
const SMTP_PASSWORD = "...";

export function mailConfig() {
  return { host: SMTP_HOST, password: SMTP_PASSWORD };
}
```

Expected to fail: Stage 1 (gitleaks: our custom `meridian-smtp-password` rule,
plus likely a generic rule). NOTE: Stage 2 stays green here, and that is a
finding of its own - semgrep is scoped to `app/ tools/ tests/`, so `config/`
sits outside its reach. Scan scope governance matters as much as rule choice.

IMPORTANT - git history lesson: reverting removes the secret from the
current tree but not from history. Push runs scan only the commits they
introduce, so to see the leak again after reverting, run the workflow on
demand: Actions tab -> Security Pipeline -> Run workflow. The on-demand
and weekly scans cover the ENTIRE history, and gitleaks will fail on the
reverted secret still visible there. This is honest behaviour: a leaked
credential is burned even after deletion. In a real system you would
rotate the credential first. For this assessment, add the finding
fingerprint to `.gitleaksignore` (one fingerprint per line, format
`<commit>:<file>:<rule>:<line>` from the SARIF output) so the full scan
returns to green, and record in your report that the rotation step, not
the ignore step, is what protects a real organisation.

## Demo 6 - moderate advisory only: the warning band (fail/warn threshold proof)

This is the deliberate PASS case: a dependency whose advisories are all below
the gate, so the SCA stage logs them and the build stays green. It proves the
warn side of the threshold policy.

In `package.json`, add a second development dependency:

```json
  "devDependencies": {
    "marked": "^18.2.1",
    "ms": "1.0.0"
  }
```

Regenerate the lockfile (`npm install --package-lock-only --ignore-scripts`),
commit, push. ms@1.0.0 carries one moderate advisory (GHSA-w9mr-4mfr-499f,
ReDoS, vulnerable < 2.0.0) and nothing at high or critical - registry data in
`evidence/E05`, Query C.

Expected: the sca job stays GREEN. `npm audit --audit-level=high` prints the
moderate advisory in its log (severity `moderate` is below the gate) and
exits 0. Capture the green run WITH the advisory visible in the sca job log
as `E15_dem6_sca_advisory_logged_build_GREEN.png`, then revert
(`git revert` restores package.json and package-lock.json together).

---

## After each demo

1. Revert (`git revert <sha>` and push). For demo 5, also add the
   `.gitleaksignore` entry.
2. Confirm the pipeline returns to green on the next Actions run.
3. Save screenshots or log excerpts of BOTH the failing and the passing run.
