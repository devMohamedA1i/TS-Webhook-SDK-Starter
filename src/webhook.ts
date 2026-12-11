export interface WebhookHeaders {
  signature?: string | null;
  timestamp?: string | null;
  id?: string | null;
  event?: string | null;
}

export function getHeader(headers: Headers | Record<string, string | undefined>, name: string): string | null {
  if (typeof (headers as Headers).get === "function") return (headers as Headers).get(name);
  const record = headers as Record<string, string | undefined>;
  return record[name] ?? record[name.toLowerCase()] ?? null;
}

export function extractHeaders(headers: Headers | Record<string, string | undefined>): WebhookHeaders {
  return {
    signature: getHeader(headers, "x-webhook-signature"),
    timestamp: getHeader(headers, "x-webhook-timestamp"),
    id: getHeader(headers, "x-webhook-id"),
    event: getHeader(headers, "x-webhook-event"),
  };
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("sha256=") ? hex.slice(7) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const left = hexToBytes(a.replace(/^sha256=/, ""));
  const right = hexToBytes(b.replace(/^sha256=/, ""));
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  return diff === 0;
}

export async function computeSignature(secret: string, body: string | Uint8Array, timestamp: number): Promise<string> {
  const data = typeof body === "string" ? new TextEncoder().encode(body) : body;
  const payload = new Uint8Array([...new TextEncoder().encode(`${timestamp}.`), ...data]);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, payload);
  const hex = [...new Uint8Array(signature)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256=${hex}`;
}

export interface VerifyOptions {
  toleranceSeconds?: number;
  now?: number;
}

export async function verifyWebhook(
  secret: string,
  body: string | Uint8Array,
  headers: WebhookHeaders,
  options: VerifyOptions = {},
): Promise<boolean> {
  if (!headers.signature || !headers.timestamp) return false;
  const timestamp = Number(headers.timestamp);
  if (!Number.isFinite(timestamp)) return false;
  const tolerance = options.toleranceSeconds ?? 300;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > tolerance) return false;
  const expected = await computeSignature(secret, body, timestamp);
  return timingSafeEqualHex(expected, headers.signature);
}

export type WebhookHandler<T = any> = (event: T, context: { id?: string | null; timestamp?: string | null; rawBody: string }) => Promise<unknown> | unknown;

export class WebhookRouter {
  private handlers = new Map<string, WebhookHandler>();
  private fallback: WebhookHandler | undefined;

  on(eventType: string, handler: WebhookHandler) {
    this.handlers.set(eventType, handler);
    return this;
  }

  setFallback(handler: WebhookHandler) {
    this.fallback = handler;
    return this;
  }

  async dispatch(rawBody: string, headers: WebhookHeaders) {
    let parsed: any;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      throw new Error("webhook body is not valid JSON");
    }
    const type = headers.event ?? parsed?.type ?? parsed?.event ?? "message";
    const handler = this.handlers.get(type) ?? this.fallback;
    if (!handler) throw new Error(`no handler for webhook event: ${type}`);
    return handler(parsed, { id: headers.id, timestamp: headers.timestamp, rawBody });
  }
}

export function createWebhookHandler(options: {
  secret: string;
  router: WebhookRouter;
  toleranceSeconds?: number;
}) {
  return async (request: Request) => {
    const rawBody = await request.text();
    const headers = extractHeaders(request.headers);
    const valid = await verifyWebhook(options.secret, rawBody, headers, { toleranceSeconds: options.toleranceSeconds });
    if (!valid) return new Response("invalid signature", { status: 401 });
    try {
      const result = await options.router.dispatch(rawBody, headers);
      return Response.json({ received: true, result: result ?? null });
    } catch (err) {
      return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 400 });
    }
  };
}
