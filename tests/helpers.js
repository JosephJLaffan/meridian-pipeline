// Test helper: boots one instance of the API and exposes an HTTP client wrapper
// that manages cookies and JSON parsing. Zero dependencies - node:test internals.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

export async function startServer() {
  const child = spawn(process.execPath, ["app/server.js"], {
    cwd: resolve(dirname(fileURLToPath(import.meta.url)), ".."),
    env: { ...process.env, PORT: "0", SESSION_SECRET: "unit-test-secret-0123456789abcdef" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let buf = "";
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("server did not start in 10s")), 10000);
    child.stdout.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/LISTENING (\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    child.on("exit", (code) => reject(new Error(`server exited early with code ${code}`)));
  });
  const port = await ready;
  return { child, port };
}

export async function stopServer(handle) {
  handle.child.kill("SIGTERM");
  await once(handle.child, "exit").catch(() => {});
}

export async function api(port, method, path, { body, cookie } = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: {
      ...(cookie ? { Cookie: cookie } : {}),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const setCookie = res.headers.get("set-cookie");
  let json = null;
  try {
    json = await res.json();
  } catch {
    /* non-JSON response */
  }
  return { status: res.status, json, setCookie: setCookie ? setCookie.split(";")[0] : null };
}

export async function login(port, username, password) {
  const r = await api(port, "POST", "/api/login", { body: { username, password } });
  if (r.status !== 200) throw new Error(`login failed for ${username}: ${r.status}`);
  return r.setCookie;
}

// Creates a claim and returns its id (used to build test preconditions).
export async function createClaim(port, cookie, title, amount) {
  const r = await api(port, "POST", "/api/claims", { cookie, body: { title, amount } });
  if (r.status !== 201) throw new Error(`claim creation failed: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json.claim.id;
}
