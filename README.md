# mbt-webhooks-example

Local receiver + GraphQL subscriber for end-to-end testing of MBT webhooks. The
harness:

1. Starts an Express receiver on a local port.
2. Opens a public [`localtunnel`](https://github.com/localtunnel/localtunnel)
   URL pointing at it.
3. Calls the GraphiQL/GraphQL endpoint at
   `https://api.mortgagebroker.tools` to create a `WebhookSubscription`
   pointing at the tunnel URL.
4. Verifies the `X-Webhook-Signature` on every inbound delivery — honouring
   the `alg=` tag (typically `sha512`), or falling back to trying both
   `sha512` and `sha256` if no tag is present, against `raw_body`,
   `canonical_json` (sorted-keys, no-whitespace), and timestamped variants of
   each. Reports which combination (if any) matches.
5. Deletes the subscription on `Ctrl+C` (best-effort via introspection).

## Install

```bash
git clone <this repo>
cd mbt-webhooks-example
npm install
```

Node 18+ is required (uses the built-in `fetch`).

If you'd rather have `lt` on your `PATH` for ad-hoc tunnels:

```bash
npm install -g localtunnel
```

## Quick start

```bash
# Smallest invocation — subscribes to all three PDF topics with CANONICAL_JSON
# and an auto-generated secret.
node index.js --token "$MBT_TOKEN"
```

The token is a Bearer JWT for `api.mortgagebroker.tools`. Either pass
`--token` or export `MBT_TOKEN` in the shell.

## Testing each PDF topic

The default topic list is exactly the three PDF topics requested:

```
CASE_PDF_CREATED, CASE_RESULTS, CRITERIA_PDF_CREATED
```

To narrow to one topic:

```bash
node index.js --token "$MBT_TOKEN" --topics CASE_PDF_CREATED
node index.js --token "$MBT_TOKEN" --topics CASE_RESULTS
node index.js --token "$MBT_TOKEN" --topics CRITERIA_PDF_CREATED
```

After it prints `Subscription created:` go and trigger the relevant
event in the dashboard / API (generate a case PDF, run a sourcing search,
generate a criteria PDF). The harness logs the body, headers, and a signature
verdict.

## Testing both signature methods

```bash
# Default — sorted-keys canonical JSON over the parsed body
node index.js --token "$MBT_TOKEN" --signature-method CANONICAL_JSON

# Raw bytes of the HTTP body
node index.js --token "$MBT_TOKEN" --signature-method RAW_BODY
```

(`RAW_BODY` corresponds to `webhook_subscriptions.signature_method = 'raw_body'`;
`CANONICAL_JSON` corresponds to `'legacy'`.)

The receiver computes and prints both expected signatures regardless of which
method the subscription was created with, so you can spot a misconfigured
sender immediately.

## All flags

```
--token, -t <jwt>             Bearer token (required; or MBT_TOKEN env var)
--secret, -s <secret>         Webhook signing secret (default: 32 random bytes hex)
--topics <T1,T2,...>          Comma-separated topic list
--topic <T>                   Add a single topic (repeatable)
--signature-method <method>   CANONICAL_JSON | RAW_BODY  (default: CANONICAL_JSON)
--port, -p <n>                Local port (default: 3535)
--subdomain <s>               Preferred localtunnel subdomain (best-effort)
--external-url <url>          Skip localtunnel; register this public URL instead
--api-url <url>               GraphQL endpoint (default: https://api.mortgagebroker.tools/graphql)
--mutation <name>             Override the introspected mutation name
--keep                        Don't delete the subscription on exit
```

Recognised env vars: `MBT_TOKEN`, `MBT_WEBHOOK_SECRET`, `MBT_API_URL`.

## When localtunnel returns 408

The free `loca.lt` edge frequently times out on POST traffic — you'll see a
408 in the sender's logs with `x-localtunnel-agent-ips` in the response
headers, which means the lt cloud responded *for* you and never reached your
Express server. The fix is a more reliable tunnel:

```bash
# Option 1: ngrok (most reliable, free tier needs a one-time authtoken)
ngrok http 3535
# copy the https URL it prints

# Option 2: cloudflared (no signup, ephemeral tunnel)
cloudflared tunnel --url http://localhost:3535
```

Then run the harness with `--external-url` so it skips localtunnel and
registers the URL you actually want:

```bash
node index.js --token "$MBT_TOKEN" --external-url https://abcd-1234.ngrok-free.app
```

## Signature header format

The current MBT senders use:

```
X-Webhook-Timestamp: 1778159640
X-Webhook-Signature: v1=<base64>,alg=sha512
```

The harness parses the `v1=`/`t=`/`alg=` segments, decodes hex *or* base64,
and tries every reasonable signed-input combination (`raw_body`,
`canonical_json`, `<timestamp>.<raw_body>`, `<timestamp><raw_body>`, …) so the
log tells you exactly which one the server signed. If none match, the secret
on the receiver doesn't match the secret on `webhook_subscriptions.secret` —
you can read that back via GraphiQL using the subscription id printed at
startup.

## Notes

- The harness introspects the schema to find a mutation that returns
  `WebhookSubscription` and accepts `url` + `topics`, so it adapts to whatever
  the actual mutation name turns out to be (`webhookSubscriptionCreate`,
  `createWebhookSubscription`, etc.). Use `--mutation` to override.
- Cleanup is best-effort: if the schema doesn't expose a delete mutation, the
  harness prints the subscription id so you can remove it manually via
  `https://api.mortgagebroker.tools/graphiql`.
