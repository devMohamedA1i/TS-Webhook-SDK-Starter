# ts-webhook-sdk-starter

Minimal webhook signature verifier and typed event router compatible with Node, Hono, and Edge runtimes using Web Crypto.

Built in TypeScript for React and local-first web applications—lightweight, strictly typed, and verified with Vitest.

## Problem

Webhook receivers in edge/serverless runtimes cannot use Node-only crypto helpers. This starter verifies HMAC signatures with Web Crypto, enforces replay tolerance, and routes parsed events.

## Quickstart

1. Install:

```bash
npm install
```

2. Create a handler:

```ts
import { WebhookRouter, createWebhookHandler } from 'ts-webhook-sdk-starter';

const router = new WebhookRouter().on('user.created', async (event) => { console.log(event); });
const handleWebhook = createWebhookHandler({ secret: process.env.WEBHOOK_SECRET!, router });
```

3. Run checks:

```bash
npm run lint && npm test && npm run build
```

## Architecture

`computeSignature` signs `<timestamp>.<body>` with HMAC-SHA256 via `crypto.subtle`. `verifyWebhook` checks timestamp tolerance and constant-time hex comparison. `WebhookRouter` dispatches on the `x-webhook-event` header or payload `type`/`event`.

## Usage

```ts
export const POST = handleWebhook; // Next.js Route Handler shape
export default handleWebhook; // Hono/edge fetch handler shape
```

Expected headers are `x-webhook-signature`, `x-webhook-timestamp`, `x-webhook-id`, and `x-webhook-event`.

Exports are `verifyWebhook`, `computeSignature`, `extractHeaders`, `timingSafeEqualHex`, `WebhookRouter`, and `createWebhookHandler`.

## License

Apache-2.0. See [LICENSE](LICENSE).
