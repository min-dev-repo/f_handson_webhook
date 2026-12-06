import crypto from "node:crypto";

export interface WebhookRequest {
  rawBody: string | Buffer;
  signature: string; // lowercase hex HMAC-SHA256 of `${timestamp}.${rawBody}`
  timestamp: number; // unix seconds
}

export interface WebhookEvent {
  id: string;
  type: string;
  payload: unknown;
}

export interface WebhookHandlerOptions {
  /** Maximum allowed clock skew in seconds; a difference of exactly this much is rejected. Default 300. */
  toleranceSec?: number;
  /** Maximum number of in-flight plus completed event IDs kept for deduplication. Default 10_000. */
  maxEntries?: number;
}

export type WebhookResult = { status: "processed" | "duplicate" | "rejected" };

const DEFAULT_TOLERANCE_SEC = 300;
const DEFAULT_MAX_ENTRIES = 10_000;
const SIGNATURE_PATTERN = /^[0-9a-f]{64}$/;

function positiveSafeInteger(name: string, value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new RangeError(`${name} must be a positive safe integer`);
  }
  return value;
}

function isNonBlankString(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function parseEvent(body: Buffer): WebhookEvent | undefined {
  let parsed: unknown;
  try {
    // fatal: reject invalid UTF-8; ignoreBOM: keep a BOM so JSON.parse rejects it instead of silently stripping it.
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  if (!Object.hasOwn(parsed, "id") || !Object.hasOwn(parsed, "type") || !Object.hasOwn(parsed, "payload")) {
    return undefined;
  }
  const candidate = parsed as Record<string, unknown>;
  if (!isNonBlankString(candidate["id"]) || !isNonBlankString(candidate["type"])) return undefined;
  return candidate as unknown as WebhookEvent;
}

export function createWebhookHandler(
  secret: string,
  onEvent: (event: WebhookEvent) => Promise<void>,
  options: WebhookHandlerOptions = {},
) {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new TypeError("secret must be a non-empty string");
  }
  if (typeof onEvent !== "function") {
    throw new TypeError("onEvent must be a function");
  }
  const toleranceMs = positiveSafeInteger("toleranceSec", options.toleranceSec, DEFAULT_TOLERANCE_SEC) * 1000;
  const maxEntries = positiveSafeInteger("maxEntries", options.maxEntries, DEFAULT_MAX_ENTRIES);
  const ttlMs = 2 * toleranceMs;

  const inFlight = new Set<string>();
  // Completed IDs in completion order, so the oldest is always first. Values are monotonic expiry times.
  const completed = new Map<string, number>();

  function pruneExpired(now: number): void {
    for (const [id, expiresAt] of completed) {
      if (expiresAt > now) break;
      completed.delete(id);
    }
  }

  function verify(req: unknown): WebhookEvent | undefined {
    if (typeof req !== "object" || req === null) return undefined;
    const { rawBody, signature, timestamp } = req as Record<string, unknown>;
    if (typeof rawBody !== "string" && !Buffer.isBuffer(rawBody)) return undefined;
    if (typeof signature !== "string" || !SIGNATURE_PATTERN.test(signature)) return undefined;
    if (typeof timestamp !== "number" || !Number.isSafeInteger(timestamp) || timestamp < 0) return undefined;

    if (!(Math.abs(Date.now() - timestamp * 1000) < toleranceMs)) return undefined;

    const body = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : rawBody;
    const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.`, "utf8").update(body).digest();
    const provided = Buffer.from(signature, "hex");
    if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) return undefined;

    return parseEvent(body);
  }

  return async function handle(req: WebhookRequest): Promise<WebhookResult> {
    const event = verify(req);
    if (event === undefined) return { status: "rejected" };

    // Everything from here to the reservation is synchronous, so concurrent calls cannot interleave.
    pruneExpired(performance.now());
    if (inFlight.has(event.id) || completed.has(event.id)) {
      return { status: "duplicate" };
    }
    if (inFlight.size + completed.size >= maxEntries) return { status: "rejected" };

    // onEvent receives the mutable event, so the reserved key must not be re-read from it afterwards.
    const id = event.id;
    inFlight.add(id);
    try {
      await onEvent(event);
    } catch (error) {
      inFlight.delete(id);
      throw error;
    }
    inFlight.delete(id);
    completed.set(id, performance.now() + ttlMs);
    print("test")
    return { status: "processed" };
  };
}
