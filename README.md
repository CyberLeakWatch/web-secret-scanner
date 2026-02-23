# Web Secret Scanner

Detect leaked API keys, DSNs, internal endpoints, and sensitive configuration data exposed in production web applications.

## What it finds

- **Cloud keys**: AWS, Google API, Firebase configs
- **Blockchain/Web3**: Alchemy, Infura RPC keys
- **Payment**: Stripe live/test keys
- **Error monitoring**: Sentry DSNs (cloud + self-hosted)
- **Analytics**: Segment, Datadog, Mixpanel, Amplitude, Hotjar tokens
- **Communication**: Twilio SIDs, Mailgun keys, Intercom IDs
- **Infrastructure**: Staging/dev URLs, private APIs, GraphQL/WebSocket endpoints, RPC nodes
- **30+ patterns** total

## Usage

```bash
# Scan a single target
python web_secret_scanner.py https://example.com

# Deep scan (fetches and scans JS bundles too)
python web_secret_scanner.py https://example.com --deep

# Multiple targets
python web_secret_scanner.py https://target1.com https://target2.com --deep

# JSON output for automation
python web_secret_scanner.py https://example.com --deep --json
```

## Requirements

- Python 3.8+
- `curl` in PATH

## How it works

1. Fetches the target URL's HTML
2. Runs 30+ regex patterns against the HTML source
3. Enumerates linked JS bundles from `<script src="...">` tags
4. (With `--deep`) Fetches each JS bundle and scans for secrets
5. Reports findings with deduplication

## Responsible Disclosure

This tool is intended for **authorized security testing only**. Always follow responsible disclosure practices:

1. Report findings to the affected organization's security team
2. Allow reasonable time for remediation before public disclosure
3. Never exploit discovered credentials

## License

MIT
