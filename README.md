# mini-project-1
Master Reconnaissance Automation Pipeline
Bash

#!/usr/bin/env bash
# ==============================================================================
# Project: Minor Project Assessment - Networking, Linux & Reconnaissance
# Author:  A. K. Pandey
# Usage:   ./recon_pipeline.sh <TARGET_DOMAIN> <TARGET_IP>
# Example: ./recon_pipeline.sh example.com 192.168.1.50
# ==============================================================================

set -euo pipefail

# --- Input Validation ---
if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <TARGET_DOMAIN> <TARGET_IP>"
    echo "Example: $0 example.com 192.168.1.50"
    exit 1
fi

TARGET_DOMAIN="$1"
TARGET_IP="$2"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUT_DIR="recon_${TARGET_DOMAIN}_${TIMESTAMP}"
WORDLIST="/usr/share/wordlists/dirb/common.txt"

mkdir -p "$OUT_DIR"
echo "[*] Output directory created: $OUT_DIR"

# ==============================================================================
# PHASE 1: Networking & Linux Fundamentals (Q1 & Q5 Phase 1)
# ==============================================================================
echo -e "\n[+] PHASE 1: Network Configuration & Connectivity Verification"
{
    echo "=== 1. Network Interfaces & IP Configuration ==="
    ip -brief addr show
    echo ""
    ip addr show

    echo -e "\n=== 2. Routing Table & Default Gateway ==="
    ip route show

    echo -e "\n=== 3. DNS Resolver Configuration ==="
    cat /etc/resolv.conf

    echo -e "\n=== 4. Gateway & Target Reachability (ICMP Ping) ==="
    GATEWAY=$(ip route | awk '/default/ {print $3; exit}')
    echo "Detected Gateway: $GATEWAY"
    ping -c 4 "$GATEWAY"
    echo ""
    ping -c 4 "$TARGET_IP"
} | tee "$OUT_DIR/01_network_info.txt"

# ==============================================================================
# PHASE 2: Passive Technology & Header Fingerprinting (Q2 & Q5 Phase 2)
# ==============================================================================
echo -e "\n[+] PHASE 2: HTTP Banner & Technology Fingerprinting"
{
    echo "=== HTTP Response Headers (Target IP) ==="
    curl -sI -L --max-time 10 "http://${TARGET_IP}" || true

    echo -e "\n=== HTTP Response Headers (Target Domain) ==="
    curl -sI -L --max-time 10 "http://${TARGET_DOMAIN}" || true
} | tee "$OUT_DIR/02_tech_headers.txt"

# ==============================================================================
# PHASE 3: Web Directory & File Enumeration with Gobuster (Q3 & Q5 Phase 3)
# ==============================================================================
echo -e "\n[+] PHASE 3: Gobuster Directory & File Enumeration"
if [[ -f "$WORDLIST" ]]; then
    gobuster dir \
        -u "http://${TARGET_IP}/" \
        -w "$WORDLIST" \
        -x php,txt,bak,html,zip,env \
        -t 25 \
        --timeout 10s \
        -o "$OUT_DIR/03_gobuster_dirs.txt"
else
    echo "[!] Wordlist not found at $WORDLIST. Install dirb or seclists."
fi

# ==============================================================================
# PHASE 4: Subdomain Discovery & DNS Resolution (Q4 & Q5 Phase 4)
# ==============================================================================
echo -e "\n[+] PHASE 4: Passive Subdomain Enumeration (Subfinder) & Validation (DNSx)"

# 4.1 Passive discovery + deduplication
subfinder -d "$TARGET_DOMAIN" -all -silent | sort -u > "$OUT_DIR/04_subdomains_raw.txt"
RAW_COUNT=$(wc -l < "$OUT_DIR/04_subdomains_raw.txt")
echo "[*] Total unique subdomains discovered: $RAW_COUNT"

# 4.2 Active DNS resolution (A, AAAA, CNAME records)
cat "$OUT_DIR/04_subdomains_raw.txt" | dnsx \
    -silent \
    -a \
    -cname \
    -resp \
    -o "$OUT_DIR/04_subdomains_resolved_full.txt"

# 4.3 Separate Live (Resolvable) vs. Unresolved Subdomains
awk '{print $1}' "$OUT_DIR/04_subdomains_resolved_full.txt" | sort -u > "$OUT_DIR/04_live_subdomains.txt"
comm -23 "$OUT_DIR/04_subdomains_raw.txt" "$OUT_DIR/04_live_subdomains.txt" > "$OUT_DIR/04_unresolved_subdomains.txt"

LIVE_COUNT=$(wc -l < "$OUT_DIR/04_live_subdomains.txt")
DEAD_COUNT=$(wc -l < "$OUT_DIR/04_unresolved_subdomains.txt")

echo "[*] Live (Resolvable) Subdomains:   $LIVE_COUNT  -> $OUT_DIR/04_live_subdomains.txt"
echo "[*] Unresolved (Stale) Subdomains:  $DEAD_COUNT  -> $OUT_DIR/04_unresolved_subdomains.txt"


Python Post-Processing & Security Analyzer

#!/usr/bin/env python3
"""
Reconnaissance Artifact Analyzer
Parses Gobuster directory scans and Subfinder/DNSx outputs to prioritize
security findings using the 'What -> Why -> Next Steps' framework.
"""

import re
import sys
from pathlib import Path

HIGH_VALUE_PATHS = {
    "admin": "Administrative authentication interface; test for default credentials or auth bypass.",
    "login": "User login endpoint; assess brute-force protections and session handling.",
    "backup": "Potential archive or source backup; risk of credential/source code disclosure.",
    ".env": "Environment configuration file; high likelihood of exposed API keys and DB passwords.",
    ".git": "Exposed Git repository; allows full source code reconstruction.",
    "upload": "File upload endpoint; inspect for unrestricted file upload or directory listing.",
    "config": "Application configuration artifact; verify access controls.",
    "server-status": "Apache status page; leaks active client requests and internal URLs.",
    "api": "API endpoint/documentation; test for BOLA/IDOR and unauthenticated methods."
}

HIGH_VALUE_SUBDOMAINS = {
    "dev": "Development environment; frequently lacks WAF and runs debug configurations.",
    "staging": "Pre-production staging server; often mirrors prod data with weaker controls.",
    "test": "QA/Testing instance; prone to outdated dependencies and default accounts.",
    "api": "Backend API gateway; primary target for authorization and injection testing.",
    "admin": "Internal management portal; high-impact target for credential attacks.",
    "vpn": "Remote access gateway; check for known appliance CVEs.",
    "mail": "Mail server infrastructure; assess for SPF/DMARC gaps and webmail portals."
}


def analyze_gobuster(filepath: Path) -> None:
    print("\n" + "=" * 72)
    print("GOBUSTER DIRECTORY & FILE ENUMERATION ANALYSIS")
    print("=" * 72)

    if not filepath.exists():
        print(f"[!] File not found: {filepath}")
        return

    pattern = re.compile(r"^(/\S+)\s+\(Status:\s+(\d{3})\)\s+\[Size:\s+(\d+)\]")
    findings = []

    with filepath.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = pattern.search(line.strip())
            if match:
                path, status, size = match.groups()
                findings.append((path, int(status), int(size)))

    if not findings:
        print("[-] No valid Gobuster entries parsed.")
        return

    # Detect soft-404 anomalies (identical response sizes across many paths)
    size_counts = {}
    for _, _, size in findings:
        size_counts[size] = size_counts.get(size, 0) + 1

    for size, count in size_counts.items():
        if count > 10:
            print(f"[!] WARNING: Potential Soft-404 detected — {count} paths returned identical Size: {size} bytes.")
            print(f"    Re-run Gobuster with: --exclude-length {size}\n")

    print(f"{'PATH':<25} {'STATUS':<8} {'SIZE':<10} {'SECURITY RELEVANCE'}")
    print("-" * 72)
    for path, status, size in findings:
        reason = "Standard web asset; review manually if non-public."
        for keyword, desc in HIGH_VALUE_PATHS.items():
            if keyword in path.lower():
                reason = f"[HIGH PRIORITY] {desc}"
                break
        if status == 403:
            reason += " (403 confirms existence; check HTTP method tampering/bypass)."
        print(f"{path:<25} {status:<8} {size:<10} {reason}")


def analyze_dnsx(resolved_file: Path, unresolved_file: Path) -> None:
    print("\n" + "=" * 72)
    print("SUBDOMAIN RESOLUTION & ATTACK SURFACE ANALYSIS")
    print("=" * 72)

    if resolved_file.exists():
        print("\n[+] LIVE (RESOLVABLE) SUBDOMAINS:")
        with resolved_file.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                entry = line.strip()
                if not entry:
                    continue
                priority_note = ""
                for kw, desc in HIGH_VALUE_SUBDOMAINS.items():
                    if entry.startswith(f"{kw}.") or f".{kw}." in entry:
                        priority_note = f" -> [PRIORITY] {desc}"
                        break
                # Check for third-party CNAMEs (potential takeover check)
                if "CNAME" in entry or ("[" in entry and not re.search(r"\[\d+\.\d+\.\d+\.\d+\]", entry)):
                    priority_note += " -> [CHECK CNAME] Verify external service claim to rule out Subdomain Takeover."
                print(f"  * {entry}{priority_note}")

    if unresolved_file.exists():
        unresolved = [line.strip() for line in unresolved_file.open() if line.strip()]
        print(f"\n[+] UNRESOLVED SUBDOMAINS ({len(unresolved)} total):")
        print("  * Why they matter: Historical records from Certificate Transparency logs that no longer")
        print("    resolve to an IP. Check DNS history/CNAME records for dangling cloud pointers.")
        for sub in unresolved[:10]:
            print(f"    - {sub}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 analyze_recon.py <OUT_DIR>")
        sys.exit(1)

    out_dir = Path(sys.argv[1])
    analyze_gobuster(out_dir / "03_gobuster_dirs.txt")
    analyze_dnsx(out_dir / "04_subdomains_resolved_full.txt", out_dir / "04_unresolved_subdomains.txt")



echo -e "\n[✓] Reconnaissance Complete. All artifacts saved in $OUT_DIR/"
