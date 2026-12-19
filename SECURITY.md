# Security Policy

**Publisher:** Red Peak Software LLC  
**Product:** TraceKeel (`moonshot-tracekeel`)

## Reporting a Vulnerability (RFC 9116)

If you discover a vulnerability in TraceKeel (transcript parsers, redactor, live MCP threat detectors, HTML report sanitizer, CI gate, or stdio MCP server), please report it privately before public disclosure.

- **Security Contact:** `mailto:support@redpeaksoftware.com`
- **Preferred Languages:** `en`
- **Governing Law:** State of Wyoming, United States (see [LEGAL-NOTICE.md](LEGAL-NOTICE.md))

### What to Include
- Affected file, parser, rule ID, or CLI flag
- Minimal synthetic reproduction transcript (never send live secrets, customer transcripts, or PII)
- Expected vs. actual security impact

### Response & Coordinated Disclosure
- **Acknowledgment:** Within 2 business days
- **Initial Triage:** Within 5 business days
- **Disclosure Window:** Coordinated 90-day disclosure after receipt, or earlier once a fix is published
- **Authorized Research Only:** Test exclusively against your own local copy of TraceKeel using synthetic fixtures; never access third-party systems or transcripts without authorization.

## Security Architecture & Trust Boundaries

- **Zero-Upload Local Execution:** Both the Python CLI/CI gate and the standalone HTML Flight Recorder (`connect-src 'none'`) analyze transcripts strictly locally with zero outbound network calls.
- **Secret Redaction Contract:** Raw secret values are redacted before leaving the analyzer; only non-reversible 32-bit FNV-1a fingerprints are retained for cross-event taint correlation.
- **HTML & Markdown Safety:** Reports use strict Content Security Policy headers and escape untrusted filenames, tool names, and log payloads to prevent script injection and Markdown spoofing.

## Disclaimer

TraceKeel is provided **"AS IS"** as a defensive security-audit tool for authorized use only. Users remain responsible for securing CI runners, protecting raw transcripts, and validating security findings.
