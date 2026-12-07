# Relay WhatsApp Platform Preview

A separate, standalone frontend prototype for a future multi-business WhatsApp messaging SaaS. It is intentionally isolated from the existing 8 Market Days marketplace administration dashboard. 8 Market Days is represented as the initial workspace in the preview.

## Run locally

From the repository root:

```powershell
npm install
npm run whatsapp:dev
```

The app runs at `http://localhost:5174`. Build the standalone frontend with:

```powershell
npm run whatsapp:build
```

## What's in this preview

- Overview with sample messaging metrics and setup progress.
- Inbox with sample conversations and local-only draft replies.
- Contacts and WhatsApp template views.
- A developer tools page showing the intended API shape.
- A WhatsApp connection dialog explaining the Meta onboarding prerequisites.
- Responsive layouts for smaller screens.

All counts, contacts, conversations, statuses, and charts are sample UI data. Replies entered in the inbox are kept only in the current page state; they are not sent to WhatsApp or persisted. The developer API example uses a reserved `.example` domain and is illustrative, not a live endpoint. Meta Embedded Signup, authentication, tenant isolation, message delivery, webhooks, API keys, billing, and durable storage are not implemented.

## Intended production architecture

- Use Meta's official WhatsApp Business Platform Cloud API; do not automate WhatsApp Web or use unofficial clients.
- Keep tenant, user, phone-number connection, template, contact, conversation, message, and audit records in a server-side database, with tenant ownership enforced on every query.
- Complete Meta Embedded Signup for each business and store access tokens encrypted server-side.
- Send outbound messages from the backend, validate webhook signatures, and process delivery/status webhooks idempotently.
- Issue scoped, revocable API keys; store only their hashes and reveal the raw key once.
- Add role-based access, consent and opt-out handling, rate limits, usage metering, retention controls, and audit logging before onboarding real businesses.

8 Market Days can be the first tenant, but should not share credentials or data with other businesses. The current marketplace admin dashboard and its backend remain separate.
