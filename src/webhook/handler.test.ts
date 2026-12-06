import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createWebhookHandler, type WebhookEvent, type WebhookRequest } from "./handler";

const SECRET = "whsec_test_fixture";
const NOW_SEC = 1_700_000_000;
const NOW_MS = NOW_SEC * 1000;

// Known-answer fixtures computed once, independently of the handler.
const FIXTURE_BODY = '{"id":"evt_fixture","type":"payment.succeeded","payload":{"amount":1000}}';
const FIXTURE_SIG = "47e6b5a9ff6d550a7bda54f759a42944637988755a2a8a775938985c8ff85036";
const MULTIBYTE_BODY = Buffer.from(
  "7b226964223a226576745f6d756c7469222c2274797065223a227061796d656e742e737563636565646564222c227061796c6f6164223a7b226d656d6f223a22eab2b0eca09c20ec9984eba38c20e29c93227d7d",
  "hex",
);
const MULTIBYTE_SIG = "9267bfc6750265e2f1b473a9c94d0a0b0eedaed42fd998c940c3c54f6c52f875";

type OnEvent = (event: WebhookEvent) => Promise<void>;

function sign(timestamp: number, body: string | Buffer, secret = SECRET): string {
  return crypto
    .createHmac("sha256", secret)
    .update(Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), Buffer.from(body)]))
    .digest("hex");
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function signedRequest(body: string | Buffer, timestamp = nowSec()): WebhookRequest {
  return { rawBody: body, timestamp, signature: sign(timestamp, body) };
}

function eventBody(id: string, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ id, type: "payment.succeeded", payload: { id }, ...extra });
}

function eventRequest(id: string, timestamp = nowSec()): WebhookRequest {
  return signedRequest(eventBody(id), timestamp);
}

function deferred(): { promise: Promise<void>; resolve: () => void; reject: (error: unknown) => void } {
  let resolve: () => void = () => undefined;
  let reject: (error: unknown) => void = () => undefined;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function setup(options?: Parameters<typeof createWebhookHandler>[2], impl: OnEvent = async () => undefined) {
  const onEvent = vi.fn<OnEvent>(impl);
  const handle = createWebhookHandler(SECRET, onEvent, options);
  return { onEvent, handle };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date", "performance"], now: NOW_MS });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("createWebhookHandler configuration", () => {
  const onEvent: OnEvent = async () => undefined;

  it.each([
    ["empty secret", ""],
    ["non-string secret", 123],
    ["undefined secret", undefined],
  ])("throws for %s", (_label, secret) => {
    expect(() => createWebhookHandler(secret as unknown as string, onEvent)).toThrow(TypeError);
  });

  it("throws when onEvent is not a function", () => {
    expect(() => createWebhookHandler(SECRET, "nope" as unknown as OnEvent)).toThrow(TypeError);
  });

  it.each(["toleranceSec", "maxEntries"] as const)("throws for invalid %s", (key) => {
    for (const value of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, "10"]) {
      expect(() => createWebhookHandler(SECRET, onEvent, { [key]: value as number })).toThrow(RangeError);
    }
  });

  it("accepts positive safe integer options", () => {
    expect(() => createWebhookHandler(SECRET, onEvent, { toleranceSec: 1, maxEntries: 1 })).not.toThrow();
  });
});

describe("signature verification", () => {
  it("accepts the known-answer string fixture and passes the parsed event", async () => {
    const { handle, onEvent } = setup();
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature: FIXTURE_SIG })).resolves.toEqual({
      status: "processed",
    });
    expect(onEvent).toHaveBeenCalledExactlyOnceWith({
      id: "evt_fixture",
      type: "payment.succeeded",
      payload: { amount: 1000 },
    });
  });

  it("accepts the known-answer multibyte Buffer fixture", async () => {
    const { handle, onEvent } = setup();
    await expect(handle({ rawBody: MULTIBYTE_BODY, timestamp: NOW_SEC, signature: MULTIBYTE_SIG })).resolves.toEqual({
      status: "processed",
    });
    expect(onEvent).toHaveBeenCalledExactlyOnceWith({
      id: "evt_multi",
      type: "payment.succeeded",
      payload: { memo: "결제 완료 ✓" },
    });
  });

  it("signs a string body as its UTF-8 bytes", async () => {
    const { handle } = setup();
    const result = await handle({
      rawBody: MULTIBYTE_BODY.toString("utf8"),
      timestamp: NOW_SEC,
      signature: MULTIBYTE_SIG,
    });
    expect(result).toEqual({ status: "processed" });
  });

  it("rejects a body with a single altered byte", async () => {
    const { handle, onEvent } = setup();
    const tampered = Buffer.from(MULTIBYTE_BODY);
    tampered[tampered.length - 3] = (tampered[tampered.length - 3] ?? 0) ^ 0x01;
    await expect(handle({ rawBody: tampered, timestamp: NOW_SEC, signature: MULTIBYTE_SIG })).resolves.toEqual({
      status: "rejected",
    });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects a signature made with another secret", async () => {
    const { handle, onEvent } = setup();
    const signature = sign(NOW_SEC, FIXTURE_BODY, "other-secret");
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature })).resolves.toEqual({
      status: "rejected",
    });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects when the timestamp differs from the signed one", async () => {
    const { handle, onEvent } = setup();
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC + 1, signature: FIXTURE_SIG })).resolves.toEqual({
      status: "rejected",
    });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("rejects a body with surrounding whitespace instead of trimming it", async () => {
    const { handle, onEvent } = setup();
    await expect(
      handle({ rawBody: ` ${FIXTURE_BODY}`, timestamp: NOW_SEC, signature: FIXTURE_SIG }),
    ).resolves.toEqual({ status: "rejected" });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it.each([
    ["empty", ""],
    ["uppercase hex", FIXTURE_SIG.toUpperCase()],
    ["63 characters", FIXTURE_SIG.slice(0, 63)],
    ["65 characters", `${FIXTURE_SIG}0`],
    ["non-hex characters", `${FIXTURE_SIG.slice(0, 63)}g`],
    ["sha256= prefix", `sha256=${FIXTURE_SIG}`],
    ["surrounding whitespace", ` ${FIXTURE_SIG} `],
    ["valid format, wrong digest", "0".repeat(64)],
  ])("rejects a signature that is %s", async (_label, signature) => {
    const { handle, onEvent } = setup();
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature })).resolves.toEqual({
      status: "rejected",
    });
    expect(onEvent).not.toHaveBeenCalled();
  });
});

describe("fail-closed request validation", () => {
  const valid = { rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature: FIXTURE_SIG };

  it.each<[string, unknown]>([
    ["undefined request", undefined],
    ["null request", null],
    ["string request", "request"],
    ["missing signature", { rawBody: valid.rawBody, timestamp: valid.timestamp }],
    ["non-string signature", { ...valid, signature: Buffer.from(FIXTURE_SIG, "hex") }],
    ["missing rawBody", { signature: valid.signature, timestamp: valid.timestamp }],
    ["numeric rawBody", { ...valid, rawBody: 42 }],
    ["Uint8Array rawBody", { ...valid, rawBody: new Uint8Array(Buffer.from(FIXTURE_BODY)) }],
    ["parsed-object rawBody", { ...valid, rawBody: JSON.parse(FIXTURE_BODY) }],
    ["missing timestamp", { rawBody: valid.rawBody, signature: valid.signature }],
    ["string timestamp", { ...valid, timestamp: String(NOW_SEC) }],
    ["fractional timestamp", { ...valid, timestamp: NOW_SEC + 0.5 }],
    ["negative timestamp", { ...valid, timestamp: -1 }],
    ["NaN timestamp", { ...valid, timestamp: Number.NaN }],
    ["infinite timestamp", { ...valid, timestamp: Number.POSITIVE_INFINITY }],
    ["unsafe integer timestamp", { ...valid, timestamp: Number.MAX_SAFE_INTEGER + 1 }],
    ["millisecond timestamp", { ...valid, timestamp: NOW_MS }],
  ])("rejects %s without throwing", async (_label, req) => {
    const { handle, onEvent } = setup();
    await expect(handle(req as WebhookRequest)).resolves.toEqual({ status: "rejected" });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it.each<[string, string | Buffer]>([
    ["invalid UTF-8", Buffer.from([0x7b, 0xff, 0x7d])],
    ["a UTF-8 BOM", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(eventBody("evt_bom"))])],
    ["an empty body", ""],
    ["malformed JSON", '{"id":"evt_1",'],
    ["a JSON array", JSON.stringify([{ id: "evt_1", type: "t", payload: null }])],
    ["JSON null", "null"],
    ["a JSON string", '"evt_1"'],
    ["a JSON number", "1"],
    ["an empty object", "{}"],
    ["a missing id", JSON.stringify({ type: "t", payload: null })],
    ["a numeric id", JSON.stringify({ id: 1, type: "t", payload: null })],
    ["an empty id", JSON.stringify({ id: "", type: "t", payload: null })],
    ["a blank id", JSON.stringify({ id: " \t\n", type: "t", payload: null })],
    ["a missing type", JSON.stringify({ id: "evt_1", payload: null })],
    ["a non-string type", JSON.stringify({ id: "evt_1", type: ["t"], payload: null })],
    ["a blank type", JSON.stringify({ id: "evt_1", type: "  ", payload: null })],
    ["a missing payload", JSON.stringify({ id: "evt_1", type: "t" })],
  ])("rejects a correctly signed body with %s and reserves nothing", async (_label, body) => {
    const { handle, onEvent } = setup({ maxEntries: 1 });
    await expect(handle(signedRequest(body))).resolves.toEqual({ status: "rejected" });
    expect(onEvent).not.toHaveBeenCalled();

    // The single slot must still be free, and the rejected id must not be marked as seen.
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it("does not reserve an id from a request with a bad signature", async () => {
    const { handle, onEvent } = setup({ maxEntries: 1 });
    const req = eventRequest("evt_1");
    await expect(handle({ ...req, signature: "0".repeat(64) })).resolves.toEqual({ status: "rejected" });
    await expect(handle(req)).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it("accepts a null payload and preserves extra fields", async () => {
    const { handle, onEvent } = setup();
    const body = JSON.stringify({ id: " evt_1 ", type: "t", payload: null, extra: { nested: true } });
    await expect(handle(signedRequest(body))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledExactlyOnceWith({ id: " evt_1 ", type: "t", payload: null, extra: { nested: true } });
  });
});

describe("timestamp tolerance", () => {
  const PAST_EDGE = NOW_MS + 300_000; // timestamp NOW_SEC is 300 s in the past
  const FUTURE_EDGE = NOW_MS - 300_000; // timestamp NOW_SEC is 300 s in the future

  it.each([
    ["1 ms inside the past boundary", PAST_EDGE - 1, "processed"],
    ["exactly at the past boundary", PAST_EDGE, "rejected"],
    ["1 ms outside the past boundary", PAST_EDGE + 1, "rejected"],
    ["1 ms inside the future boundary", FUTURE_EDGE + 1, "processed"],
    ["exactly at the future boundary", FUTURE_EDGE, "rejected"],
    ["1 ms outside the future boundary", FUTURE_EDGE - 1, "rejected"],
  ] as const)("uses a 300 s default: %s", async (_label, wallClockMs, status) => {
    vi.setSystemTime(wallClockMs);
    const { handle, onEvent } = setup();
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature: FIXTURE_SIG })).resolves.toEqual({
      status,
    });
    expect(onEvent).toHaveBeenCalledTimes(status === "processed" ? 1 : 0);
  });

  it.each([
    ["1 ms inside the past boundary", NOW_MS + 9_999, "processed"],
    ["exactly at the past boundary", NOW_MS + 10_000, "rejected"],
    ["1 ms inside the future boundary", NOW_MS - 9_999, "processed"],
    ["exactly at the future boundary", NOW_MS - 10_000, "rejected"],
  ] as const)("honors a custom toleranceSec of 10: %s", async (_label, wallClockMs, status) => {
    vi.setSystemTime(wallClockMs);
    const { handle } = setup({ toleranceSec: 10 });
    await expect(handle({ rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature: FIXTURE_SIG })).resolves.toEqual({
      status,
    });
  });

  it("does not reserve an id from a stale request", async () => {
    const { handle, onEvent } = setup();
    await expect(handle(eventRequest("evt_1", NOW_SEC - 300))).resolves.toEqual({ status: "rejected" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledOnce();
  });
});

describe("idempotency", () => {
  it("returns duplicate for a repeated event and does not rerun onEvent", async () => {
    const { handle, onEvent } = setup();
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it("treats string and Buffer deliveries of the same event as duplicates", async () => {
    const { handle, onEvent } = setup();
    const body = eventBody("evt_1");
    await expect(handle(signedRequest(body))).resolves.toEqual({ status: "processed" });
    await expect(handle(signedRequest(Buffer.from(body)))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it("keeps different handler instances independent", async () => {
    const first = setup();
    const second = setup();
    await expect(first.handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    await expect(second.handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
  });

  it("runs onEvent exactly once for overlapping in-flight requests", async () => {
    const gate = deferred();
    const { handle, onEvent } = setup(undefined, () => gate.promise);
    const first = handle(eventRequest("evt_1"));
    const second = handle(eventRequest("evt_1"));
    const third = handle(eventRequest("evt_1"));
    await expect(second).resolves.toEqual({ status: "duplicate" });
    await expect(third).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();

    gate.resolve();
    await expect(first).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it("never expires an in-flight id, even past the completed-entry TTL", async () => {
    const gate = deferred();
    const { handle, onEvent } = setup(undefined, () => gate.promise);
    const first = handle(eventRequest("evt_1"));
    vi.advanceTimersByTime(10 * 600_000);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
    gate.resolve();
    await expect(first).resolves.toEqual({ status: "processed" });
  });

  it("keeps a completed id until just before 2 x toleranceSec and expires it exactly at that age", async () => {
    const { handle, onEvent } = setup({ toleranceSec: 10 });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });

    vi.advanceTimersByTime(19_999);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });

    vi.advanceTimersByTime(1);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("uses the default 600 s TTL for completed ids", async () => {
    const { handle, onEvent } = setup();
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    vi.advanceTimersByTime(599_999);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    vi.advanceTimersByTime(1);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("starts the TTL when onEvent completes, not when it starts", async () => {
    const gate = deferred();
    const { handle } = setup({ toleranceSec: 10 }, () => gate.promise);
    const first = handle(eventRequest("evt_1"));
    vi.advanceTimersByTime(15_000);
    gate.resolve();
    await expect(first).resolves.toEqual({ status: "processed" });

    vi.advanceTimersByTime(19_999);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
  });

  it("does not refresh the TTL when a duplicate arrives", async () => {
    const { handle } = setup({ toleranceSec: 10 });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    vi.advanceTimersByTime(15_000);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    vi.advanceTimersByTime(5_000);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
  });

  it("measures the TTL with the monotonic clock, not the wall clock", async () => {
    const { handle, onEvent } = setup({ toleranceSec: 10 });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });

    // Jump the wall clock far ahead without advancing monotonic time.
    vi.setSystemTime(NOW_MS + 3_600_000);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
  });

  it.each([
    ["rejects its promise", (error: Error) => () => Promise.reject(error)],
    [
      "throws synchronously",
      (error: Error) => () => {
        throw error;
      },
    ],
  ])("rolls back the id when onEvent %s, then allows a retry", async (_label, makeFailure) => {
    const error = new Error("downstream failed");
    const onEvent = vi.fn<OnEvent>().mockImplementationOnce(makeFailure(error)).mockResolvedValue(undefined);
    const handle = createWebhookHandler(SECRET, onEvent);

    await expect(handle(eventRequest("evt_1"))).rejects.toBe(error);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("reports duplicates for requests that overlap a failing attempt, then allows a retry", async () => {
    const gate = deferred();
    const error = new Error("downstream failed");
    const onEvent = vi.fn<OnEvent>().mockImplementationOnce(() => gate.promise).mockResolvedValue(undefined);
    const handle = createWebhookHandler(SECRET, onEvent);

    const first = handle(eventRequest("evt_1"));
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    gate.reject(error);
    await expect(first).rejects.toBe(error);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("tracks the original id even if onEvent mutates the event", async () => {
    const onEvent = vi.fn<OnEvent>(async (event) => {
      event.id = "mutated";
    });
    const handle = createWebhookHandler(SECRET, onEvent, { maxEntries: 1, toleranceSec: 10 });

    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });

    // Once evt_1 expires, its slot must be free and evt_1 itself must run again.
    vi.advanceTimersByTime(20_000);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    vi.advanceTimersByTime(20_000);
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledTimes(3);
  });

  it("rolls back the original id even if onEvent mutates the event before failing", async () => {
    const error = new Error("downstream failed");
    const onEvent = vi
      .fn<OnEvent>()
      .mockImplementationOnce(async (event) => {
        event.id = "mutated";
        throw error;
      })
      .mockResolvedValue(undefined);
    const handle = createWebhookHandler(SECRET, onEvent, { maxEntries: 1 });

    await expect(handle(eventRequest("evt_1"))).rejects.toBe(error);
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });
});

describe("result objects", () => {
  it("returns a fresh rejected result so mutating one cannot affect later rejections", async () => {
    const { handle } = setup({ maxEntries: 1 });
    const invalid = { rawBody: FIXTURE_BODY, timestamp: NOW_SEC, signature: "0".repeat(64) };

    const first = await handle(invalid);
    (first as { status: string }).status = "processed";
    await expect(handle(invalid)).resolves.toEqual({ status: "rejected" });

    // The capacity rejection path must not share an object either.
    await handle(eventRequest("evt_1"));
    const full1 = await handle(eventRequest("evt_2"));
    const full2 = await handle(eventRequest("evt_3"));
    expect(full1).toEqual({ status: "rejected" });
    expect(full1).not.toBe(full2);
    expect(full1).not.toBe(first);
  });
});
describe("store capacity", () => {
  it("rejects new ids at capacity without calling onEvent or evicting live ids", async () => {
    const { handle, onEvent } = setup({ maxEntries: 2 });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "processed" });
    await expect(handle(eventRequest("evt_3"))).resolves.toEqual({ status: "rejected" });
    expect(onEvent).toHaveBeenCalledTimes(2);

    // Duplicates still win over the capacity check, so nothing was evicted.
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("counts in-flight ids toward capacity", async () => {
    const gate = deferred();
    const { handle, onEvent } = setup({ maxEntries: 1 }, () => gate.promise);
    const first = handle(eventRequest("evt_1"));
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "rejected" });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "duplicate" });
    expect(onEvent).toHaveBeenCalledOnce();
    gate.resolve();
    await expect(first).resolves.toEqual({ status: "processed" });
  });

  it("frees capacity when completed ids expire", async () => {
    const { handle } = setup({ maxEntries: 1, toleranceSec: 10 });
    await expect(handle(eventRequest("evt_1"))).resolves.toEqual({ status: "processed" });
    vi.advanceTimersByTime(19_999);
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "rejected" });
    vi.advanceTimersByTime(1);
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "processed" });
  });

  it("frees capacity when onEvent fails and the id is rolled back", async () => {
    const error = new Error("downstream failed");
    const onEvent = vi.fn<OnEvent>().mockRejectedValueOnce(error).mockResolvedValue(undefined);
    const handle = createWebhookHandler(SECRET, onEvent, { maxEntries: 1 });
    await expect(handle(eventRequest("evt_1"))).rejects.toBe(error);
    await expect(handle(eventRequest("evt_2"))).resolves.toEqual({ status: "processed" });
  });
});
