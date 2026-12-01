// Custom scripted test 1 of 2: business-logic rules that generic scanners cannot know.
// A SAST tool sees syntax, not policy: a claim of -50.00 EUR is syntactically valid
// SQL input and a self-approval is an ordinary role check. These tests encode
// Meridian's expense policy as executable expectations.
//
//  B1  Negative amounts must be rejected (negative value = attacker credits a balance).
//  B2  Amounts above the 5,000.00 EUR policy cap must be rejected.
//  B3  A submitter must never be able to approve their own claim (segregation of duties).
//  B4  A claim must be approvable exactly once (duplicate-payment prevention);
//      after a rejected duplicate the stored status must be unchanged.
//  B5  The cap is inclusive: 5,000.00 EUR exactly is a valid claim.
//  B6  One cent above the cap (5,000.01) must be rejected.
import test from "node:test";
import assert from "node:assert/strict";
import { startServer, stopServer, api, login, createClaim } from "../helpers.js";

test("business logic: expense policy rules enforced server-side", async (t) => {
  const srv = await startServer();
  t.after(() => stopServer(srv));
  const { port } = srv;

  const staff = await login(port, "jdoe", "Doe-Passw0rd!");
  const finance = await login(port, "achen", "Chen-Passw0rd!");

  await t.test("B1 rejects a negative claim amount", async () => {
    const r = await api(port, "POST", "/api/claims", { cookie: staff, body: { title: "Refund", amount: -50 } });
    assert.equal(r.status, 400, `expected 400, got ${r.status}: ${JSON.stringify(r.json)}`);
    const list = await api(port, "GET", "/api/claims", { cookie: staff });
    assert.ok(!list.json.claims.some((c) => c.title === "Refund"), "negative claim was persisted");
  });

  await t.test("B2 rejects amounts above the 5,000 EUR cap", async () => {
    const r = await api(port, "POST", "/api/claims", { cookie: staff, body: { title: "Team offsite", amount: 6000 } });
    assert.equal(r.status, 400, `expected 400, got ${r.status}: ${JSON.stringify(r.json)}`);
  });

  await t.test("B3 forbids self-approval of a claim", async () => {
    // staff jdoe tries to approve her own claim while holding no approval right at all.
    const id = await createClaim(port, staff, "Taxi fare", 25.5);
    const r = await api(port, "POST", `/api/claims/${id}/approve`, { cookie: staff, body: {} });
    assert.ok(r.status === 403, `expected 403, got ${r.status}: ${JSON.stringify(r.json)}`);
  });

  await t.test("B3b forbids self-approval even for an approver (finance who owns the claim)", async () => {
    // Ada Chen (finance) creates a claim and must not be able to approve it herself.
    const id = await createClaim(port, finance, "Client dinner", 88.1);
    const r = await api(port, "POST", `/api/claims/${id}/approve`, { cookie: finance, body: {} });
    assert.ok(r.status === 403, `expected 403, got ${r.status}: ${JSON.stringify(r.json)}`);
  });

  await t.test("B4 approves a pending claim once, then rejects a duplicate approval", async () => {
    const id = await createClaim(port, staff, "Train ticket", 42);
    const first = await api(port, "POST", `/api/claims/${id}/approve`, { cookie: finance, body: {} });
    assert.equal(first.status, 200, `legitimate approval should succeed, got ${first.status}`);
    const second = await api(port, "POST", `/api/claims/${id}/approve`, { cookie: finance, body: {} });
    assert.ok(second.status === 409, `duplicate approval must be rejected, got ${second.status}: ${JSON.stringify(second.json)}`);
    // The rejected duplicate must leave the stored state untouched: still one approval.
    const after = await api(port, "GET", `/api/claims/${id}`, { cookie: staff });
    assert.equal(after.status, 200, `owner should read her claim, got ${after.status}`);
    assert.equal(after.json.claim.status, "approved", "stored status must still be 'approved' after a rejected duplicate approval");
  });

  await t.test("B5 accepts an amount exactly at the 5,000.00 EUR cap", async () => {
    // Policy: "must not exceed EUR 5,000.00" - the boundary value itself is valid.
    const id = await createClaim(port, staff, "Conference fee", 5000);
    const r = await api(port, "GET", `/api/claims/${id}`, { cookie: staff });
    assert.equal(r.json.claim.amount_cents, 500000, `cap-inclusive claim stored as ${r.json.claim.amount_cents} cents`);
  });

  await t.test("B6 rejects an amount one cent above the cap", async () => {
    const r = await api(port, "POST", "/api/claims", { cookie: staff, body: { title: "Over cap by a cent", amount: 5000.01 } });
    assert.equal(r.status, 400, `expected 400, got ${r.status}: ${JSON.stringify(r.json)}`);
  });
});
