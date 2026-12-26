# mailauth-mcp

Zero-dependency **Model Context Protocol (MCP)** server for live **SPF 10-lookup tracing**, **DKIM selector probing**, **DMARC alignment grading**, **DNSBL checks**, and **23-vendor live SPF lookup costs** — powered by [MailAuth Kit](https://mailauthkit.com).

## Tools Exposed

1. **`check_email_dns`** — Live public DNS audit (`domain`, optional `esp` and `selector`) returning SPF recursive lookup count, DKIM keys, DMARC policy, DNSBL status, priority findings, and a direct link to the interactive MailAuth Kit report.
2. **`check_bulk_domains`** — Concurrently audit up to 5 sending domains in one call and return a Markdown summary table.
3. **`get_vendor_spf_costs`** — Query live DoH-verified RFC 7208 SPF lookup costs for 23 major ESP/SaaS includes (Freshdesk, Zoho Mail, Mailgun, HubSpot, SendGrid, Google Workspace, Microsoft 365, Shopify, etc.).

## Quick Setup

### Claude Desktop / Cursor / Windsurf / Antigravity

Requires Node.js 18 or later and npm. Until the npm registry package is published, install the pinned GitHub v1.0.0 archive directly; no account or global installation is needed.

Add to your MCP config JSON:

```json
{
  "mcpServers": {
    "mailauth-kit": {
      "command": "npm",
      "args": ["exec", "--yes", "--ignore-scripts", "--package=https://codeload.github.com/Jack-Xiao/mailauth-mcp/tar.gz/refs/tags/v1.0.0", "--", "mailauth-mcp"]
    }
  }
}
```

## Example Prompts

- *"Audit SPF, DKIM, and DMARC for `yourdomain.com` using Postmark and tell me if we are close to the 10-lookup limit."*
- *"Check our 5 secondary outreach domains at once and highlight any missing DMARC records."*
- *"How many SPF DNS lookups do Freshdesk, HubSpot, and Google Workspace consume right now?"*

## Related Free Web Tools

- [Live DNS Deliverability Workbench](https://mailauthkit.com/)
- [Live 23-Vendor ESP SPF Lookup Tracker](https://mailauthkit.com/spf-tracker)
- [SMTP Bounce Error Dictionary (550 5.7.515, 550-5.7.26)](https://mailauthkit.com/errors)
- [Browser-Local Email Header Analyzer](https://mailauthkit.com/header-analyzer)
- [Browser-Local DMARC RUA XML Viewer](https://mailauthkit.com/dmarc-xml-viewer)

## License

MIT
