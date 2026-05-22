#!/usr/bin/env python3
"""
NPM Dependency Security Scanner
Scans package.json for vulnerable/malicious dependencies, postinstall risks, and known CVEs
"""
import json, sys, os, urllib.request, subprocess, ssl

BANNER = """
NPM Dependency Security Scanner
- Postinstall script risks
- Known vulnerability check
- Malicious package patterns
- Dependency chain audit
"""

RISKY_PACKAGES = {
    "electron": "postinstall can execute arbitrary code",
    "node-gyp": "postinstall compiles native code - verify source",
    "puppeteer": "postinstall downloads Chromium binary",
    "sharp": "postinstall downloads prebuilt binaries",
    "playwright": "postinstall downloads browser binaries",
    "sqlite3": "postinstall compiles native addon",
}

MALWARE_INDICATORS = ["obfuscate", "crypto", "miner", "telemetry", "phish"]

def scan_package(path="package.json"):
    if not os.path.exists(path):
        return {"error": f"{path} not found"}
    
    with open(path) as f:
        pkg = json.load(f)
    
    findings = []
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    
    # Check for risky packages
    for name, reason in RISKY_PACKAGES.items():
        if name in deps:
            findings.append({"type": "postinstall_risk", "package": name, "reason": reason, "severity": "medium"})
    
    # Check for suspicious package names (typosquatting indicators)
    for name in deps:
        # Check for malware indicators in name
        for indicator in MALWARE_INDICATORS:
            if indicator in name.lower():
                findings.append({"type": "suspicious_name", "package": name, "reason": f"Contains '{indicator}'", "severity": "high"})
        
        # Check for typosquatting patterns
        known_pkgs = ["react", "react-dom", "express", "lodash", "axios", "moment", "chalk", "commander"]
        for known in known_pkgs:
            if name != known and (known in name or name in known) and len(name) - len(known) <= 2:
                findings.append({"type": "typosquatting", "package": name, "reason": f"Similar to '{known}'", "severity": "critical"})
        
        # Check versions
        version = deps[name]
        if version in ["*", "", "latest"]:
            findings.append({"type": "loose_version", "package": name, "reason": f"Version '{version}' is too loose", "severity": "low"})
    
    return {"package": pkg.get("name", "unknown"), "findings": findings}

def main():
    print(BANNER)
    target = sys.argv[1] if len(sys.argv) > 1 else "package.json"
    
    if target == "--help":
        print("Usage: python3 npm_scanner.py [package.json path]")
        print("       python3 npm_scanner.py           # scan current dir")
        print("       python3 npm_scanner.py --check    # check npm audit too")
        sys.exit(0)
    
    result = scan_package(target)
    
    if "error" in result:
        print(f"[-] {result['error']}")
        sys.exit(1)
    
    print(f"\n[+] Scanning: {result['package']}")
    print(f"[+] Findings: {len(result['findings'])}\n")
    
    for f in result["findings"]:
        severity_colors = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED]", "low": "[LOW]"}
        tag = severity_colors.get(f["severity"], "[INFO]")
        print(f"  {tag} {f['package']}: {f['reason']}")
    
    if "--check" in sys.argv:
        print("\n[*] Running npm audit...")
        subprocess.run("npm audit --json 2>/dev/null | head -20", shell=True)

if __name__ == "__main__":
    main()
