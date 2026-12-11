import { describe, expect, it } from "vitest";
import {
  WebhookRouter,
  computeSignature,
  createWebhookHandler,
  extractHeaders,
  timingSafeEqualHex,
  verifyWebhook,
} from "../src/webhook";

const secret = "whsec_test";
const body = JSON.stringify({ type: "user.created", id: 1 });
const ts = 1700000000;

describe("webhook signatures", () => {
  it("computes and verifies signatures", async () => {
    const sig = await computeSignature(secret, body, ts);
    await expect(verifyWebhook(secret, body, { signature: sig, timestamp: String(ts) }, { now: ts })).resolves.toBe(true);
    await expect(verifyWebhook(secret, "tampered", { signature: sig, timestamp: String(ts) }, { now: ts })).resolves.toBe(false);
  });

  it("rejects stale timestamps and compares safely", async () => {
    const sig = await computeSignature(secret, body, ts);
    await expect(verifyWebhook(secret, body, { signature: sig, timestamp: String(ts) }, { now: ts + 1000, toleranceSeconds: 300 })).resolves.toBe(false);
    expect(timingSafeEqualHex(sig, sig)).toBe(true);
    expect(timingSafeEqualHex(sig, "sha256=00")).toBe(false);
  });
});

describe("WebhookRouter", () => {
  it("dispatches by header event", async () => {
    const router = new WebhookRouter().on("user.created", async (event) => ({ ok: event.id }));
    await expect(router.dispatch(body, { event: "user.created" })).resolves.toEqual({ ok: 1 });
  });

  it("extracts headers and handles requests", async () => {
    const sig = await computeSignature(secret, body, Math.floor(Date.now() / 1000));
    const now = Math.floor(Date.now() / 1000);
    const headers = extractHeaders(new Headers({ "x-webhook-signature": sig, "x-webhook-timestamp": String(now) }));
    expect(headers.signature).toBe(sig);
    const router = new WebhookRouter().setFallback(() => "done");
    const handler = createWebhookHandler({ secret, router });
    const request = new Request("https://example.com/webhook", {
      method: "POST",
      body,
      headers: { "x-webhook-signature": sig, "x-webhook-timestamp": String(now) },
    });
    const response = await handler(request);
    expect(response.status).toBe(200);
  });
});
