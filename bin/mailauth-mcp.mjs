#!/usr/bin/env node
/**
 * mailauth-mcp — Zero-dependency Model Context Protocol (MCP) server for MailAuth Kit.
 * Lets AI coding assistants (Claude Desktop, Cursor, Windsurf, Antigravity) audit live
 * SPF 10-lookup trees, DKIM selectors, DMARC, BIMI, MTA-STS, and DNSBL status.
 *
 * Transport: MCP stdio (newline-delimited JSON-RPC 2.0)
 */

import { createInterface } from 'node:readline';

const BASE_URL = (process.env.MAILAUTH_API_BASE || 'https://mailauthkit.com').replace(/\/+$/, '');
const SERVER_INFO = { name: 'mailauth-mcp', version: '1.0.0' };
const PROTOCOL_VERSION = '2024-11-05';

const TOOLS = [
  {
    name: 'check_email_dns',
    description:
      'Run a live public DNS deliverability audit (SPF recursive 10-lookup count, DKIM selector keys, DMARC alignment/grade, MX/ESP detection, BIMI, MTA-STS, and DNSBL status) for an email sending domain via MailAuth Kit.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Sending domain to check (e.g. stripe.com or yourdomain.com)'
        },
        esp: {
          type: 'string',
          description:
            'Optional ESP slug to probe provider-specific DKIM selectors (e.g. google-workspace, microsoft-365, postmark, resend, sendgrid, klaviyo, mailgun, fastmail, brevo)'
        },
        selector: {
          type: 'string',
          description: 'Optional custom DKIM selector to probe (e.g. google, selector1, s1, k1)'
        }
      },
      required: ['domain']
    }
  },
  {
    name: 'check_bulk_domains',
    description:
      'Audit up to 5 sending domains concurrently via MailAuth Kit and return a side-by-side SPF/DKIM/DMARC summary table.',
    inputSchema: {
      type: 'object',
      properties: {
        domains: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 5,
          description: 'Up to 5 domains to audit (e.g. ["example.com", "mail.example.com"])'
        },
        esp: {
          type: 'string',
          description: 'Optional ESP slug applied across all checked domains'
        }
      },
      required: ['domains']
    }
  },
  {
    name: 'get_vendor_spf_costs',
    description:
      'Fetch the live DoH-verified RFC 7208 SPF DNS lookup costs for 23 major email and SaaS include records (Freshdesk, Zoho, Mailgun, HubSpot, SendGrid, Google Workspace, Microsoft 365, Shopify, etc.) from MailAuth Kit.',
    inputSchema: {
      type: 'object',
      properties: {
        filter: {
          type: 'string',
          description: 'Optional vendor name or include substring to filter results'
        }
      }
    }
  }
];

function cleanDomain(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^.*@/, '')
    .replace(/[/?#].*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.+$/, '');
}

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: {
      Accept: 'application/json',
      'User-Agent': 'mailauth-mcp/1.0.0 (+https://mailauthkit.com)'
    }
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(`MailAuth Kit API returned HTTP ${res.status}`);
  }
  return data;
}

function formatSingleReport(domain, report) {
  const spf = report.spf || {};
  const dmarc = report.dmarc || {};
  const dkim = report.dkim || {};
  const dnsbl = report.dnsbl || {};
  const fixes = Array.isArray(report.fixes) ? report.fixes : [];

  const lines = [
    `# Email DNS Audit: ${report.domain || domain}`,
    `- **Overall Score:** ${report.overallGrade || 'Unrated'} (${report.overallScore ?? 'N/A'}/100)${report.inconclusive ? ' *(partial/inconclusive DNS response)*' : ''}`,
    `- **SPF:** ${spf.status || 'unknown'} | Lookups: ${spf.lookupCount ?? '?'}/10${spf.permError ? ' **PERMERROR**' : ''}${spf.multipleRecords ? ' **DUPLICATE SPF TXT**' : ''} | Raw: \`${spf.rawRecord || 'none'}\``,
    `- **DKIM:** ${dkim.status || 'unknown'} | Found selectors: ${(dkim.foundSelectors || []).map((s) => s.selector).join(', ') || 'none probed/found'}`,
    `- **DMARC:** ${dmarc.status || 'unknown'} | Policy: \`p=${dmarc.policy || 'missing'}\` | Grade: ${dmarc.grade || 'N/A'} | Raw: \`${dmarc.rawRecord || 'none'}\``,
    `- **DNSBL:** ${dnsbl.status || 'unknown'}${dnsbl.inconclusive ? ' *(public-resolver check unverified — confirm directly on Spamhaus)*' : ''}`
  ];

  if (fixes.length > 0) {
    lines.push('', '## Priority Findings');
    for (const fix of fixes.slice(0, 6)) {
      lines.push(`- **[${String(fix.severity || 'info').toUpperCase()}] ${fix.title}:** ${fix.description || fix.summary || ''}`);
    }
  }

  lines.push(
    '',
    `Interactive SPF tree & printable client handover report: ${BASE_URL}/?domain=${encodeURIComponent(report.domain || domain)}`
  );

  return lines.join('\n');
}

async function handleToolCall(name, args = {}) {
  if (name === 'check_email_dns') {
    const domain = cleanDomain(args.domain);
    if (!domain) {
      return { isError: true, content: [{ type: 'text', text: 'Please provide a valid domain name (e.g. stripe.com).' }] };
    }
    const qs = new URLSearchParams({ domain });
    if (args.esp) qs.set('esp', String(args.esp).trim());
    if (args.selector) qs.set('selector', String(args.selector).trim());
    const report = await fetchJson(`${BASE_URL}/api/check?${qs.toString()}`);
    return { content: [{ type: 'text', text: formatSingleReport(domain, report) }] };
  }

  if (name === 'check_bulk_domains') {
    const rawList = Array.isArray(args.domains) ? args.domains : [];
    const domains = [...new Set(rawList.map(cleanDomain).filter(Boolean))].slice(0, 5);
    if (!domains.length) {
      return { isError: true, content: [{ type: 'text', text: 'Provide 1 to 5 valid domains in the domains array.' }] };
    }
    const results = await Promise.all(
      domains.map(async (domain) => {
        const qs = new URLSearchParams({ domain });
        if (args.esp) qs.set('esp', String(args.esp).trim());
        try {
          const data = await fetchJson(`${BASE_URL}/api/check?${qs.toString()}`);
          return { domain, ok: true, data };
        } catch (err) {
          return { domain, ok: false, error: err instanceof Error ? err.message : String(err) };
        }
      })
    );
    const rows = [
      '| Domain | Grade | Score | SPF Lookups | DMARC Policy | Live Report |',
      '| :--- | :---: | :---: | :---: | :---: | :--- |'
    ];
    for (const r of results) {
      if (!r.ok) {
        rows.push(`| ${r.domain} | Error | — | — | — | ${r.error} |`);
      } else {
        const d = r.data;
        rows.push(
          `| ${d.domain} | ${d.overallGrade} | ${d.overallScore}/100 | ${d.spf?.lookupCount ?? '?'}/10${d.spf?.permError ? ' (PermError)' : ''} | ${d.dmarc?.policy || 'missing'} | ${BASE_URL}/?domain=${encodeURIComponent(d.domain)} |`
        );
      }
    }
    rows.push('', `Audit up to 100 domains with printable client PDFs: ${BASE_URL}/bulk-audit`);
    return { content: [{ type: 'text', text: rows.join('\n') }] };
  }

  if (name === 'get_vendor_spf_costs') {
    const data = await fetchJson(`${BASE_URL}/spf-tracker.json`);
    const filter = String(args.filter || '').trim().toLowerCase();
    const entries = (data.entries || []).filter((e) => {
      if (!filter) return true;
      return (
        String(e.name || '').toLowerCase().includes(filter) ||
        String(e.includeHost || '').toLowerCase().includes(filter)
      );
    });
    const rows = [
      `# Live ESP SPF Lookup Costs (Verified ${String(data.verifiedAt || '').slice(0, 10)})`,
      '',
      '| Vendor | Include Host | Lookups | Notes |',
      '| :--- | :--- | :---: | :--- |'
    ];
    for (const e of entries) {
      rows.push(`| ${e.name} | \`include:${e.includeHost}\` | ${e.lookupsWhenIncluded ?? '?'} | ${e.note || ''} |`);
    }
    rows.push('', `Full interactive simulator & RSS changelog: ${BASE_URL}/spf-tracker`);
    return { content: [{ type: 'text', text: rows.join('\n') }] };
  }

  return { isError: true, content: [{ type: 'text', text: `Unknown tool: ${name}` }] };
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  // Notifications without id do not receive responses
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return;
  }

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO
      }
    });
    return;
  }

  if (method === 'ping') {
    send({ jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (method === 'tools/call') {
    try {
      const result = await handleToolCall(params?.name, params?.arguments);
      send({ jsonrpc: '2.0', id, result });
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }]
        }
      });
    }
    return;
  }

  if (id !== undefined) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    });
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    void handleMessage(parsed);
  } catch {
    // Ignore malformed lines
  }
});
