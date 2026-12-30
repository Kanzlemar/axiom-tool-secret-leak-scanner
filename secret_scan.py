from typing import Any, Dict, List

def scan_for_secrets(text: str) -> Dict[str, Any]:
    raw = str(text or "")
    if not raw.strip():
        return {"ok": False, "error": "empty_text", "findings": [], "clean": True}
    prefix_rules = (("github_pat", "github_pat_", 24), ("github_token", "ghp_", 24), ("openrouter_key", "sk-or-v1-", 24), ("groq_key", "gsk_", 24), ("openai_key", "sk-", 24), ("google_api_key", "AIza", 24), ("aws_access_key", "AKIA", 16))
    findings: List[Dict[str, Any]] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        if "BEGIN PRIVATE KEY" in line or "BEGIN RSA PRIVATE KEY" in line or "BEGIN EC PRIVATE KEY" in line:
            findings.append({"rule": "pem_private_key", "line": lineno, "severity": "critical", "preview": "PEM_PRIVATE_KEY_HEADER"})
        tokens = line.replace(chr(34), " ").replace(chr(39), " ").replace("=", " ").replace(":", " ").replace(",", " ").split()
        for tok in tokens:
            for rule_name, pref, min_len in prefix_rules:
                if tok.startswith(pref) and len(tok) >= min_len:
                    if not any(ph in tok.lower() for ph in ("example", "dummy", "placeholder", "your_", "xxxx")):
                        findings.append({"rule": rule_name, "line": lineno, "severity": "critical", "preview": tok[:8] + "...REDACTED"})
                    break
    return {"ok": True, "finding_count": len(findings), "clean": len(findings) == 0, "findings": findings[:20]}
