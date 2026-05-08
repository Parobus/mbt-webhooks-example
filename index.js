#!/usr/bin/env node
'use strict';

const crypto = require('crypto');
const express = require('express');
const localtunnel = require('localtunnel');

const ALL_PDF_TOPICS = ['CASE_PDF_CREATED', 'CASE_RESULTS', 'CRITERIA_PDF_CREATED'];
const VALID_SIGNATURE_METHODS = ['CANONICAL_JSON', 'RAW_BODY'];

const HELP = `
MBT webhook test harness.

Usage:
  node index.js --token <BEARER> [options]

Options:
  --token, -t <jwt>             Bearer token for the API (required; or set MBT_TOKEN)
  --secret, -s <secret>         Webhook signing secret (auto-generated if omitted)
  --topics <T1,T2,...>          Comma-separated topic list. Default: ${ALL_PDF_TOPICS.join(',')}
  --topic <T>                   Add a single topic (repeatable)
  --signature-method <method>   ${VALID_SIGNATURE_METHODS.join(' | ')} (default: CANONICAL_JSON)
  --port, -p <n>                Local port (default: 3535)
  --subdomain <s>               Preferred localtunnel subdomain (best-effort)
  --external-url <url>          Skip localtunnel; register this public URL instead
                                  (use with ngrok / cloudflared / your own tunnel)
  --api-url <url>               GraphQL endpoint (default: https://api.mortgagebroker.tools/graphql; or MBT_API_URL)
  --mutation <name>             Override the introspected mutation name
  --keep                        Don't delete the subscription on exit
  --help, -h                    Show this help
`;

function parseArgs(argv) {
  const args = {
    topics: [],
    signatureMethod: 'CANONICAL_JSON',
    port: 3535,
    apiUrl: process.env.MBT_API_URL || 'https://api.mortgagebroker.tools/graphql',
    keep: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) {
        console.error(`Missing value for ${a}`);
        process.exit(2);
      }
      return v;
    };
    switch (a) {
      case '--token': case '-t': args.token = next(); break;
      case '--secret': case '-s': args.secret = next(); break;
      case '--topic': args.topics.push(next()); break;
      case '--topics': args.topics.push(...next().split(',').map(s => s.trim()).filter(Boolean)); break;
      case '--signature-method': args.signatureMethod = next().toUpperCase(); break;
      case '--port': case '-p': args.port = Number(next()); break;
      case '--subdomain': args.subdomain = next(); break;
      case '--api-url': args.apiUrl = next(); break;
      case '--external-url': args.externalUrl = next(); break;
      case '--mutation': args.mutationOverride = next(); break;
      case '--keep': args.keep = true; break;
      case '-h': case '--help': args.help = true; break;
      default:
        console.error(`Unknown argument: ${a}`);
        console.error(HELP);
        process.exit(2);
    }
  }
  return args;
}

// RFC 8785-ish canonical JSON: keys sorted, no whitespace. Matches the
// "legacy" signing path on webhook_subscriptions.signature_method.
function canonicalJSON(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJSON).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalJSON(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}

function hmac(algo, secret, payload) {
  return crypto.createHmac(algo, secret).update(payload).digest();
}

function tryDecode(value) {
  if (!value) return null;
  if (/^[a-fA-F0-9]+$/.test(value) && value.length % 2 === 0) {
    return { encoding: 'hex', buf: Buffer.from(value, 'hex') };
  }
  // Base64 / base64url
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  try {
    const buf = Buffer.from(padded, 'base64');
    if (buf.length > 0) return { encoding: 'base64', buf };
  } catch (_) { /* ignore */ }
  return null;
}

function safeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// Header forms seen in the wild:
//   v1=<base64>,alg=sha512
//   t=1700000000,v1=<hex>
//   sha256=<hex>
//   <hex>
function parseSignatureHeader(header) {
  const out = { sigs: [], alg: null, t: null };
  if (!header) return out;
  const parts = String(header).split(',').map(s => s.trim()).filter(Boolean);
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) {
      const dec = tryDecode(part);
      if (dec) out.sigs.push({ tag: null, ...dec });
      continue;
    }
    const tag = part.slice(0, eq).toLowerCase();
    const value = part.slice(eq + 1);
    if (tag === 'alg') { out.alg = value.toLowerCase(); continue; }
    if (tag === 't' || tag === 'timestamp') { out.t = value; continue; }
    const dec = tryDecode(value);
    if (dec) out.sigs.push({ tag, ...dec });
  }
  return out;
}

function unwrapType(t) {
  if (!t) return 'String';
  if (t.kind === 'NON_NULL') return unwrapType(t.ofType) + '!';
  if (t.kind === 'LIST') return '[' + unwrapType(t.ofType) + ']';
  return t.name || 'String';
}

async function gql(apiUrl, token, query, variables) {
  const res = await fetch(apiUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ query, variables }),
  });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch (_) {
    throw new Error(`Non-JSON response from ${apiUrl} (HTTP ${res.status}): ${text.slice(0, 500)}`);
  }
  if (body.errors) {
    throw new Error(`GraphQL errors: ${JSON.stringify(body.errors, null, 2)}`);
  }
  return body.data;
}

const INTROSPECT_MUTATIONS = `{
  __schema {
    mutationType {
      fields {
        name
        args {
          name
          type {
            kind name
            ofType { kind name ofType { kind name ofType { kind name } } }
          }
        }
        type { kind name ofType { kind name } }
      }
    }
  }
}`;

function returnTypeName(field) {
  return field.type.name || field.type.ofType?.name || null;
}

async function findSubscribeMutation(apiUrl, token, override) {
  const data = await gql(apiUrl, token, INTROSPECT_MUTATIONS);
  const fields = data.__schema.mutationType.fields;

  if (override) {
    const m = fields.find(f => f.name === override);
    if (!m) throw new Error(`No mutation named "${override}" found in schema.`);
    return m;
  }

  const required = ['url', 'topics'];
  const candidate = fields.find(f =>
    returnTypeName(f) === 'WebhookSubscription' &&
    required.every(name => f.args.some(a => a.name === name))
  );
  if (candidate) return candidate;

  // Fall back to anything returning WebhookSubscription so the user gets a
  // helpful error rather than a silent miss.
  const loose = fields.find(f => returnTypeName(f) === 'WebhookSubscription');
  if (loose) return loose;

  throw new Error('Could not locate a mutation returning WebhookSubscription. Pass --mutation to override.');
}

async function findDeleteMutation(apiUrl, token) {
  const data = await gql(apiUrl, token, INTROSPECT_MUTATIONS);
  return data.__schema.mutationType.fields.find(f =>
    /webhookSubscription/i.test(f.name) &&
    /delete|destroy|remove/i.test(f.name) &&
    f.args.some(a => a.name === 'id')
  ) || null;
}

function buildSubscribeMutation(field, topicArg) {
  // Only forward args we know how to populate.
  const knownArgs = ['active', 'secret', 'signatureMethod', 'topics', 'url'];
  const present = field.args.filter(a => knownArgs.includes(a.name));
  const decl = present.map(a => `$${a.name}: ${unwrapType(a.type)}`).join(', ');
  const call = present.map(a => `${a.name}: $${a.name}`).join(', ');
  return `mutation Subscribe(${decl}) {
  ${field.name}(${call}) {
    id
    url
    topics
    active
    signatureMethod
  }
}`;
}

function logRequest(req, secret, signatureMethod, count) {
  const rawBody = req.body instanceof Buffer ? req.body.toString('utf8') : '';
  let parsed = null;
  try { parsed = JSON.parse(rawBody); } catch (_) { /* non-JSON payload */ }

  const sigHeader = req.headers['x-webhook-signature'] || req.headers['x-mbt-signature'] || '';
  const tsHeader = req.headers['x-webhook-timestamp'] || req.headers['x-mbt-timestamp'] || '';
  const parsedSig = parseSignatureHeader(sigHeader);
  const timestamp = parsedSig.t || tsHeader || null;

  // Candidate signed-input shapes — try every combination so we report what
  // actually matches, not just what we hope matches. Identical strings get
  // collapsed under their combined names so a payload whose JSON happens to
  // already be canonical doesn't produce two confusing MATCH lines.
  const candidates = [
    { name: 'raw_body', data: rawBody },
  ];
  if (parsed !== null) candidates.push({ name: 'canonical_json', data: canonicalJSON(parsed) });
  if (timestamp) {
    candidates.push({ name: `${timestamp}.raw_body`, data: `${timestamp}.${rawBody}` });
    candidates.push({ name: `${timestamp}|raw_body`, data: `${timestamp}|${rawBody}` });
    candidates.push({ name: `${timestamp}raw_body`, data: `${timestamp}${rawBody}` });
    if (parsed !== null) {
      candidates.push({ name: `${timestamp}.canonical_json`, data: `${timestamp}.${canonicalJSON(parsed)}` });
    }
  }
  const inputs = [];
  const byData = new Map();
  for (const c of candidates) {
    if (byData.has(c.data)) {
      byData.get(c.data).names.push(c.name);
    } else {
      const entry = { names: [c.name], data: c.data };
      byData.set(c.data, entry);
      inputs.push(entry);
    }
  }

  const algos = parsedSig.alg ? [parsedSig.alg] : ['sha512', 'sha256'];

  console.log(`\n=== Webhook #${count} ===`);
  console.log(`${req.method} ${req.url}`);
  console.log('Headers:');
  for (const [k, v] of Object.entries(req.headers)) console.log(`  ${k}: ${v}`);
  console.log(`Body (${rawBody.length} bytes):`);
  console.log(rawBody);
  console.log('Signature check:');
  console.log(`  header: ${sigHeader || '(none)'}`);
  if (timestamp) console.log(`  timestamp: ${timestamp}`);

  if (parsedSig.sigs.length === 0) {
    console.log('  result: no decodable signature found in header');
    return;
  }

  let matched = false;
  for (const sig of parsedSig.sigs) {
    for (const algo of algos) {
      for (const input of inputs) {
        let expected;
        try { expected = hmac(algo, secret, input.data); } catch (_) { continue; }
        if (safeEqual(expected, sig.buf)) {
          matched = true;
          const label = input.names.length === 1
            ? input.names[0]
            : input.names.join(' == ') + ' (byte-identical)';
          console.log(`  result: MATCH — ${algo} over "${label}", encoded as ${sig.encoding}` +
                      (sig.tag ? ` (tag=${sig.tag})` : ''));
        }
      }
    }
  }
  if (!matched) {
    console.log('  result: MISMATCH — none of the candidate inputs reproduce the signature');
    console.log('  tried: algos=[' + algos.join(',') + '] inputs=[' + inputs.flatMap(i => i.names).join(', ') + ']');
    console.log('  hint: check that --secret matches webhook_subscriptions.secret on the server (id printed above)');
  }
  if (signatureMethod && signatureMethod !== 'CANONICAL_JSON' && signatureMethod !== 'RAW_BODY') {
    console.log(`  (subscription was created with signatureMethod=${signatureMethod})`);
  }
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(HELP);
    return;
  }

  args.token = args.token || process.env.MBT_TOKEN;
  args.secret = args.secret || process.env.MBT_WEBHOOK_SECRET || crypto.randomBytes(32).toString('hex');

  if (!args.token) {
    console.error('A bearer token is required. Pass --token <jwt> or set MBT_TOKEN.');
    console.error(HELP);
    process.exit(2);
  }
  if (!VALID_SIGNATURE_METHODS.includes(args.signatureMethod)) {
    console.error(`Invalid --signature-method ${args.signatureMethod}. Allowed: ${VALID_SIGNATURE_METHODS.join(', ')}`);
    process.exit(2);
  }
  if (args.topics.length === 0) args.topics = [...ALL_PDF_TOPICS];

  // 1. Local receiver
  const app = express();
  app.use(express.raw({ type: '*/*', limit: '50mb' }));
  let received = 0;
  app.all('*', (req, res) => {
    received += 1;
    try {
      logRequest(req, args.secret, args.signatureMethod, received);
    } catch (e) {
      console.error('Error logging request:', e);
    }
    res.status(200).json({ ok: true, received });
  });

  const server = await new Promise((resolve, reject) => {
    const s = app.listen(args.port);
    s.once('listening', () => resolve(s));
    s.once('error', reject);
  });
  console.log(`Receiver listening on http://localhost:${args.port}`);

  // 2. Public tunnel — either localtunnel, or a user-supplied URL pointing
  //    at this port (ngrok, cloudflared, your own reverse proxy, …).
  let tunnel = null;
  let publicUrl;
  if (args.externalUrl) {
    publicUrl = args.externalUrl.replace(/\/+$/, '');
    console.log(`External tunnel URL: ${publicUrl} (assumed to forward to localhost:${args.port})`);
  } else {
    tunnel = await localtunnel({ port: args.port, subdomain: args.subdomain });
    publicUrl = tunnel.url;
    console.log(`Tunnel URL: ${publicUrl}`);
    tunnel.on('error', e => console.error('Tunnel error:', e));
    tunnel.on('close', () => console.log('Tunnel closed'));
  }

  // 3. Subscribe via GraphQL
  console.log(`Discovering webhook mutation at ${args.apiUrl} ...`);
  const field = await findSubscribeMutation(args.apiUrl, args.token, args.mutationOverride);
  console.log(`Using mutation: ${field.name}`);

  const mutationDoc = buildSubscribeMutation(field);
  const variables = {
    active: true,
    secret: args.secret,
    signatureMethod: args.signatureMethod,
    topics: args.topics,
    url: publicUrl,
  };

  console.log('Subscribing with:', { ...variables, secret: '<hidden>' });
  let subscription;
  try {
    const data = await gql(args.apiUrl, args.token, mutationDoc, variables);
    subscription = data[field.name];
    console.log('Subscription created:', subscription);
  } catch (e) {
    console.error('Subscribe failed:', e.message);
    server.close();
    if (tunnel) tunnel.close();
    process.exit(1);
  }

  console.log('\n--- Ready ---');
  console.log(`Tunnel:           ${publicUrl}`);
  console.log(`Secret:           ${args.secret}`);
  console.log(`Signature method: ${args.signatureMethod}`);
  console.log(`Topics:           ${args.topics.join(', ')}`);
  console.log('\nTrigger webhooks (e.g. generate a case PDF or run a search) and signatures will be verified below.');
  console.log('Press Ctrl+C to stop and (unless --keep) delete the subscription.');

  let cleaningUp = false;
  const cleanup = async (code = 0) => {
    if (cleaningUp) return;
    cleaningUp = true;
    console.log('\nShutting down...');
    if (subscription && subscription.id && !args.keep) {
      try {
        const del = await findDeleteMutation(args.apiUrl, args.token);
        if (del) {
          const idType = unwrapType(del.args.find(a => a.name === 'id').type);
          const doc = `mutation($id: ${idType}) { ${del.name}(id: $id) { id } }`;
          await gql(args.apiUrl, args.token, doc, { id: subscription.id });
          console.log(`Deleted subscription ${subscription.id}`);
        } else {
          console.log(`No delete mutation found — leaving subscription ${subscription.id} active. Remove via GraphiQL.`);
        }
      } catch (e) {
        console.error(`Could not auto-delete subscription ${subscription.id}: ${e.message}`);
      }
    } else if (subscription && args.keep) {
      console.log(`--keep set; leaving subscription ${subscription.id} active.`);
    }
    try { if (tunnel) tunnel.close(); } catch (_) {}
    try { server.close(); } catch (_) {}
    process.exit(code);
  };

  process.on('SIGINT', () => cleanup(0));
  process.on('SIGTERM', () => cleanup(0));
}

main().catch(e => {
  console.error(e.stack || e.message || e);
  process.exit(1);
});
