import crypto from "node:crypto";

export interface WebhookRequest {
  rawBody: string;
  signature: string;
  timestamp: number; // unix seconds
}

export interface WebhookEvent {
  id: string;
  type: string;
  payload: unknown;
}

export function createWebhookHandler(
  secret: string,
  onEvent: (event: WebhookEvent) => Promise<void>,
) {
  const seen = new Set<string>();

  return async function handle(req: WebhookRequest): Promise<{ status: "processed" | "duplicate" | "rejected" }> {
    const expected = crypto
      .createHmac("sha256", secret)
      .update(`${req.timestamp}.${req.rawBody}`)
      .digest("hex");

    if (req.signature !== expected) {
      return { status: "rejected" };
    }

    const event = JSON.parse(req.rawBody) as WebhookEvent;
    if (seen.has(event.id)) {
      return { status: "duplicate" };
    }

    seen.add(event.id);
    await onEvent(event);
    return { status: "processed" };
  };
}