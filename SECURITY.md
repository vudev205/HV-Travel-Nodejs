# Security Policy — HV-Travel Node.js

## Supported Versions

| Version | Supported | Security Audit Status |
| --- | --- | --- |
| `1.x` (Node.js `>= 18.0.0`, `mongodb >= 7.10.0`) | Yes | Active maintenance (`npm audit` 0 vulnerabilities) |

## Reporting a Vulnerability

HV Travel welcomes responsible security disclosures.

- **Security Contact:** `security@hvtravel.vn` (or Hotline 24/7: `1900 1808`)
- **Public Disclosure Policy:** `/privacy-security` and `/.well-known/security.txt` (RFC 9116)
- **Do NOT** open public GitHub issues for unpatched security vulnerabilities.

### Response SLA
- **Acknowledgment:** Within 2 hours (Critical/High) or 24 hours (Medium/Low).
- **Triage & Containment:** Within 4 hours for Critical incidents (active exploitation, credential exposure, data tampering).
- **Patch & Verification:** Security fix verified via `npm audit --audit-level=moderate` and `npm test`, followed by post-incident review.

## Automated Security Verification

```bash
# 1. Check dependency vulnerabilities (fails on moderate/high/critical)
npm run security:audit

# 2. Run full OWASP Top 10 & 10-Criteria automated test suite
npm test

# 3. Export & verify database backup with SHA-256 + restore dry-run
npm run backup
```

See [docs/SECURITY_GOVERNANCE.md](docs/SECURITY_GOVERNANCE.md) for the complete Information Security Policy, Incident Response Plan (IRP), 3-2-1 Backup Strategy, Cloud WAF/CDN/Anti-DDoS Deployment Guide, and Security Awareness Training Program.
