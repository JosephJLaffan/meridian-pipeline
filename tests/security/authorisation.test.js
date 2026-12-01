// Custom scripted test 2 of 2: application-specific authorisation checks.
// Generic SAST/SCA tooling cannot verify that a route enforces the intended
// access rule, because the intent lives in Meridian's business model, not in
// the syntax of the code. These tests act the part of the least-trusted user.
//
//  A1  Unauthenticated access to any authenticated route is refused (401).
//  A2  Horizontal privilege escalation (IDOR): one staff member must not be
//      able to read another staff member's claim, even with a valid session.
//  A3  Vertical privilege escalation: staff must not reach the admin user list.
//  A4  Finance legitimately approves a staff claim (positive control - guards
//      against tests that only pass because everything is forbidden).
//  A5  Search must never leak another user's claims, including under SQL
//      injection payloads in the q parameter.
import test from "node:test";
import assert from "node:assert/strict";
import { startServer, stopServer, api, login, createClaim } from "../helpers.js";

test("authorisation: application-specific access rules", async (t) => {
  const srv = await startServer();
  t.after(() => stopServer(srv));
  const { port } = srv;

  const jdoe = await login(port, "jdoe", "Doe-Passw0rd!");
  const rsmith = await login(port, "rsmith", "Smith-Passw0rd!");
  const finance = await login(port, "achen", "Chen-Passw0rd!");

  await t.test("A1 refuses unauthenticated access to claims", async () => {
    const r = await api(port, "GET", "/api/claims");
    assert.equal(r.status, 401, `expected 401, got ${r.status}: ${JSON.stringify(r.json)}`);
  });

  await t.test("A2 blocks horizontal IDOR between staff members", async () => {
    const victimId = await createClaim(port, jdoe, "Hotel, Cork", 120);
    // rsmith holds a perfectly valid session - his crime is the id, not the auth.
    const r = await api(port, "GET", `/api/claims/${victimId}`, { cookie: rsmith });
    assert.ok(r.status === 404 || r.status === 403,
      `cross-user claim read leaked data: got ${r.status}: ${JSON.stringify(r.json)}`);
    const own = await api(port, "GET", `/api/claims/${victimId}`, { cookie: jdoe });
    assert.equal(own.status, 200, "owner must be able to read her own claim");
  });

  await t.test("A3 blocks vertical escalation to the admin user list", async () => {
    const r = await api(port, "GET", "/api/admin/users", { cookie: rsmith });
    assert.equal(r.status, 403, `expected 403, got ${r.status}: ${JSON.stringify(r.json)}`);
  });

  await t.test("A4 positive control: finance can approve a staff claim", async () => {
    const id = await createClaim(port, rsmith, "Airport parking", 15);
    const r = await api(port, "POST", `/api/claims/${id}/approve`, { cookie: finance, body: {} });
    assert.equal(r.status, 200, `legitimate approval should succeed, got ${r.status}`);
  });

  await t.test("A5 search: no cross-user leakage under injection payloads", async () => {
    const ownId = await createClaim(port, jdoe, "Printer toner", 30);
    const victimId = await createClaim(port, rsmith, "Secret project travel", 60);

    const payloads = ["' OR '1'='1", "x'; --", "%", "' OR '1'='1' --"];
    for (const q of payloads) {
      const r = await api(port, "GET", `/api/claims/search?q=${encodeURIComponent(q)}`, { cookie: jdoe });
      assert.equal(r.status, 200, `search crashed under payload ${q}: ${r.status}`);
      // Ownership is checked by claim ID, so a duplicate title can never mask a leak.
      const results = r.json.claims ?? [];
      assert.ok(!results.some((c) => c.id === victimId),
        `search leaked claim not owned by requester: id ${victimId} (payload ${q})`);
      const own = await api(port, "GET", "/api/claims", { cookie: jdoe });
      const ownIds = new Set(own.json.claims.map((c) => c.id));
      for (const c of results) {
        assert.ok(ownIds.has(c.id),
          `search returned a claim outside the requester's own set: id ${c.id} (payload ${q})`);
      }
    }

    // Injection must not smuggle in a second statement either.
    const r2 = await api(port, "GET", `/api/claims/search?q=${encodeURIComponent("'; DROP TABLE claims; --")}`, { cookie: jdoe });
    assert.equal(r2.status, 200, "sanity: endpoint survived DROP TABLE payload");
  });
});
