import test from "node:test";
import assert from "node:assert/strict";
import { signUserSessionEdge } from "../_governance";
import { onRequestGet, onRequestOptions } from "./stream";

test("Pages Function /api/sync/stream rejects unauthenticated requests when Request is provided", async () => {
  const req = new Request("https://technolabs.online/api/sync/stream", {
    headers: { Origin: "https://technolabs.online" },
  });
  const res = await onRequestGet({ request: req, env: { ADMIN_SESSION_SECRET: "test-secret-0123456789" } });
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("access-control-allow-origin"), "https://technolabs.online");
});

test("Pages Function /api/sync/stream returns valid text/event-stream headers for authenticated client", async () => {
  const env = { ADMIN_SESSION_SECRET: "test-secret-0123456789" };
  const token = await signUserSessionEdge(env, "30129", "staff");
  const req = new Request("https://technolabs.online/api/sync/stream", {
    headers: {
      Origin: "https://technolabs.online",
      "x-session-token": token,
    },
  });
  const res = await onRequestGet({ request: req, env });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "text/event-stream; charset=utf-8");
  assert.match(res.headers.get("cache-control") || "", /no-cache/);

  const text = await res.text();
  assert.match(text, /retry:\s*30000/);
  assert.match(text, /event:\s*connected/);
  assert.match(text, /"runtime":"cloudflare-pages-edge"/);
});

test("Pages Function /api/sync/stream includes versionHash from KV metadata when present", async () => {
  const env = {
    ADMIN_SESSION_SECRET: "test-secret-0123456789",
    TECHNOLAB_KV: {
      async get(key: string) {
        return key === "master_state_meta" ? JSON.stringify({ versionHash: "abc12345" }) : null;
      },
      async put() {},
    },
  };
  const token = await signUserSessionEdge(env, "30129", "staff");
  const req = new Request("https://technolabs.online/api/sync/stream", {
    headers: { "x-session-token": token },
  });
  const res = await onRequestGet({ request: req, env });
  const text = await res.text();
  assert.match(text, /"versionHash":"abc12345"/);
});

test("Pages Function /api/sync/stream reflects allowlisted CORS origin and blocks untrusted origins", async () => {
  const allowed = await onRequestOptions({
    request: new Request("https://technolabs.online/api/sync/stream", {
      headers: { Origin: "https://technolabs.online" },
    }),
  });
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers.get("access-control-allow-origin"), "https://technolabs.online");

  const blocked = await onRequestOptions({
    request: new Request("https://technolabs.online/api/sync/stream", {
      headers: { Origin: "https://evil.example.com" },
    }),
  });
  assert.equal(blocked.headers.get("access-control-allow-origin"), null);
});
