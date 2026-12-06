# AGENTS.md

## Tech stack
- TypeScript 6 (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`), ESM (`"type": "module"`)
- Node.js built-ins only at runtime (e.g. `node:crypto`); no runtime dependencies
- Vitest 5 for tests (`src/**/*.test.ts`)
- ESLint 10 with `typescript-eslint` strict config
- Package manager: pnpm (`pnpm-lock.yaml`)

## Layout
- `src/webhook/handler.ts`: `createWebhookHandler` (signature check, replay protection, idempotency)
- Tests live next to the code as `*.test.ts` under `src/`

## Verification (run all before finishing)
```sh
pnpm typecheck   # tsc --noEmit
pnpm lint        # eslint .
pnpm test        # vitest run
```
All three must pass. Do not disable rules, add `@ts-ignore`, or loosen `tsconfig.json` to make them pass.

## Scope: minimal diff
- Change only what the task needs. No unrelated refactors, renames, or formatting changes.
- Keep the existing public API (`createWebhookHandler`, `WebhookRequest`, `WebhookEvent`) compatible unless told otherwise.
- Do not add dependencies without asking.

## Testing: cover edge cases
Every behavior change needs tests for its edge cases, not just the happy path. For the webhook handler that means at least:
- Invalid, missing, or wrong-length signature; `rawBody` as string and as `Buffer`
- Timestamp exactly at, just inside, and just outside `toleranceSec` (past and future); use fake timers
- Duplicate `eventId`, including concurrent in-flight requests (`onEvent` runs exactly once)
- `onEvent` throwing: idempotency record is rolled back and a retry succeeds
- Idempotency store bounds: TTL expiry and/or max-size eviction
- Malformed JSON body

## Git
- Never commit, push, or create branches/PRs automatically. Leave changes uncommitted for the user to review.
