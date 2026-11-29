<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->
## Project rules (H8 Result Ledger)

Stack: Next.js App Router, TypeScript, pg with parameterised SQL, @noble/ed25519 3.x.
One task at a time. Show a plan and file list before editing.
Never invent crypto. Use only lib/canonical, lib/crypto, lib/payload, lib/ledger, lib/audit.
Never UPDATE or DELETE ledger_entries in app code.
Public keys come only from trusted-keys.json. Never print or commit secrets.
Never read, print or edit .env.local or anything in keys/.
No mocks, hard-coded students or fake success states.
No new dependency or weakened test without asking.
After each change: run tests and build, then explain the diff to a first-year.
Never run destructive database commands. Ask before every terminal command.