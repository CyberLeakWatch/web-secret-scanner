#!/usr/bin/env python3
"""
Web Secret Scanner - Detect leaked secrets in production web applications.

Scans HTML pages and JavaScript bundles for hardcoded API keys, DSNs,
internal endpoints, and other sensitive configuration data commonly
exposed in client-side code.

Usage:
    python web_secret_scanner.py https://example.com
    python web_secret_scanner.py https://example.com --deep
    python web_secret_scanner.py url1 url2 url3 --deep --json

Author: CyberLeakWatch
License: MIT
"""
import re
import sys
import json
import subprocess
from typing import Dict, List, Optional

# 30+ regex patterns for common secret types
PATTERNS = {
    # Cloud Provider Keys
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",

    # Blockchain / Web3
    "Alchemy Key": r"alchemy\.com[/\\]+v2[/\\]+([a-zA-Z0-9_-]{20,})",
    "Infura Key": r"infura\.io[/\\]+v3[/\\]+([a-f0-9]{20,})",

    # Payment Providers
    "Stripe Live PK": r"pk_live_[a-zA-Z0-9]{20,}",
    "Stripe Test PK": r"pk_test_[a-zA-Z0-9]{20,}",
    "Stripe Live SK": r"sk_live_[a-zA-Z0-9]{20,}",

    # Error Monitoring
    "Sentry DSN": r"https://[a-f0-9]+@[a-z0-9.]+\.sentry\.io/\d+",
    "Sentry DSN (self-hosted)": r"https://[a-f0-9]+@[a-z0-9.-]+(?<!sentry\.io)/\d+",

    # Firebase
    "Firebase DB": r"[a-z0-9-]+\.firebaseio\.com",

    # Analytics & Tracking
    "Segment Write Key": r"writeKey[\"':=\s]+[\"']([A-Za-z0-9]{20,})",
    "Datadog Client Token": r"clientToken[\"':=\s]+[\"']([a-z0-9]{30,})",
    "Mixpanel Token": r"mixpanel[\"':=\s]+[\"']([a-f0-9]{32})",
    "Amplitude API Key": r"amplitude[^}]*apiKey[\"':=\s]+[\"']([a-f0-9]{32})",
    "Hotjar ID": r"hjid[\"':=\s]+(\d{6,})",

    # Communication
    "Twilio Account SID": r"AC[A-Fa-f0-9]{32}",
    "Mailgun Key": r"key-[a-f0-9]{32}",
    "Intercom App ID": r"intercomSettings[^}]*app_id[\"':=\s]+[\"']([a-z0-9]{6,})",

    # Feature Flags
    "LaunchDarkly Client ID": r"clientSideID[\"':=\s]+[\"']([a-f0-9-]{20,})",

    # Maps & Geo
    "Mapbox Token": r"pk\.[a-zA-Z0-9]{60,}",

    # Search
    "Algolia Key": r"[\"']([a-f0-9]{20,})[\"'][,\s]*//?\s*algolia",

    # Realtime
    "Pusher Key": r"key[\"':=\s]+[\"']([a-f0-9]{20})[\"']",

    # Infrastructure Leaks
    "Staging/Dev URL": r"https?://[a-z0-9.-]*(staging|stg|dev|test|internal|admin|preprod|sandbox)[a-z0-9./-]*",
    "Private API": r"https?://api-(internal|private|admin)[a-z0-9./-]*",
    "RPC Endpoint": r"https?://[a-z0-9.-]+\.(rpc|node)[a-z0-9./-]*",
    "GraphQL Endpoint": r"https?://[a-z0-9.-]*/graphql",
    "WebSocket Endpoint": r"wss?://[a-z0-9.-]+[/a-z0-9.-]*",

    # APM / Monitoring
    "ByteDance APM": r"apmplus[a-z.]*\.com",
}

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def fetch(url: str, timeout: int = 15) -> str:
    """Fetch URL content via curl."""
    try:
        r = subprocess.run(
            ["curl", "-s", "-L", "-A", UA, "--max-time", str(timeout), url],
            capture_output=True, text=True, errors="ignore"
        )
        return r.stdout
    except FileNotFoundError:
        print("[ERROR] curl not found. Install curl or add it to PATH.")
        sys.exit(1)


def scan_content(content: str, label: str = "") -> Dict[str, List[str]]:
    """Scan text content for secret patterns. Returns dict of findings."""
    found = {}
    for name, pattern in PATTERNS.items():
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            unique = list(set(matches))[:10]
            found[name] = unique
    return found


def scan_html(url: str) -> Dict:
    """Scan a URL's HTML for secrets and enumerate JS bundles."""
    html = fetch(url)
    if not html:
        return {"url": url, "error": "Failed to fetch", "findings": {}}

    findings = scan_content(html, url)
    js_files = re.findall(r'src=["\'](/?[^"\']*\.js[^"\']*)', html)

    return {
        "url": url,
        "html_size": len(html),
        "findings": findings,
        "js_bundles": js_files[:20],
    }


def scan_js_bundles(base_url: str, js_paths: List[str], limit: int = 8) -> Dict[str, List[str]]:
    """Fetch and scan JS bundles for deeper secrets."""
    all_found = {}

    for js_path in js_paths[:limit]:
        if js_path.startswith("//"):
            url = "https:" + js_path
        elif js_path.startswith("/"):
            url = base_url.rstrip("/") + js_path
        elif js_path.startswith("http"):
            url = js_path
        else:
            url = base_url.rstrip("/") + "/" + js_path

        print(f"  Scanning JS: {url[:80]}...")
        js_content = fetch(url)
        if not js_content or len(js_content) < 100:
            print(f"    [SKIP] Too small ({len(js_content)} bytes)")
            continue

        print(f"    Size: {len(js_content):,} bytes")
        bundle_findings = scan_content(js_content)
        for name, values in bundle_findings.items():
            key = f"{name} (JS)"
            if key not in all_found:
                all_found[key] = []
            all_found[key].extend(values)
            for v in values:
                print(f"    [FOUND] {name}: {v}")

    return all_found


def print_report(result: Dict, deep_findings: Optional[Dict] = None):
    """Print human-readable scan report."""
    print(f"\n{'='*60}")
    print(f"TARGET: {result['url']}")
    if "error" in result:
        print(f"  [ERROR] {result['error']}")
        return
    print(f"HTML size: {result['html_size']:,} bytes")
    print(f"JS bundles found: {len(result.get('js_bundles', []))}")
    print(f"{'='*60}")

    findings = result.get("findings", {})
    if findings:
        for name, values in findings.items():
            for v in values:
                print(f"  [FOUND] {name}: {v}")
    else:
        print("  [CLEAN] No secrets in HTML")

    if deep_findings:
        print(f"\n  --- JS Bundle Analysis ---")
        if not deep_findings:
            print("  [CLEAN] No secrets in JS bundles")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    deep = "--deep" in sys.argv
    output_json = "--json" in sys.argv

    targets = args if args else [
        "https://example.com",
    ]

    all_results = {}
    for url in targets:
        result = scan_html(url)
        print_report(result)

        deep_findings = {}
        if deep and result.get("js_bundles"):
            deep_findings = scan_js_bundles(url, result["js_bundles"])
            result["findings"].update(deep_findings)

        all_results[url] = result

    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"{'='*60}")
    for url, r in all_results.items():
        count = len(r.get("findings", {}))
        status = "FINDINGS" if count else "CLEAN"
        print(f"  {url}: {status} ({count} patterns)")

    if output_json:
        # Serialize findings for programmatic use
        serializable = {}
        for url, r in all_results.items():
            serializable[url] = {
                "html_size": r.get("html_size", 0),
                "findings_count": len(r.get("findings", {})),
                "findings": r.get("findings", {}),
                "js_bundles_count": len(r.get("js_bundles", [])),
            }
        print(f"\n--- JSON OUTPUT ---")
        print(json.dumps(serializable, indent=2))


if __name__ == "__main__":
    main()
