# certaudit

**SSL/TLS Certificate Analyzer** — Comprehensive TLS posture auditing for any domain. Certificate chain validation, protocol version detection, cipher strength analysis, expiry countdown, issuer info, SAN coverage, and A+ to F security grading.

Zero dependencies. Pure Python stdlib. Single file.

## Why?

SSL certificate issues are one of the top causes of outages and security incidents:
- Expired certificates take down production services
- Weak ciphers leave traffic vulnerable to decryption
- Missing forward secrecy means compromised keys expose past traffic
- Deprecated protocols (TLS 1.0/1.1) fail compliance audits

Tools like `testssl.sh` are comprehensive but heavy (bash, OpenSSL dependency). Online scanners (SSL Labs, ssllabs.com) require sending your domains to third parties. No lightweight pure-Python CLI existed for quick TLS auditing with grading, CI integration, and batch scanning.

**certaudit** fills that gap.

## Install

```bash
# Download
curl -O https://raw.githubusercontent.com/kriskimmerle/certaudit/main/certaudit.py
chmod +x certaudit.py

# Or clone
git clone https://github.com/kriskimmerle/certaudit.git
cd certaudit
python3 certaudit.py --help
```

No dependencies needed. Works with Python 3.7+.

## Usage

### Basic Audit

```bash
certaudit github.com
```

```
certaudit v1.0.0 — SSL/TLS Certificate Analyzer

Target: github.com:443
Grade:  A+ (100/100)

── Certificate ──
  Subject: commonName=github.com
  Issuer:  countryName=GB, organizationName=Sectigo Limited, ...
  Valid:   Jan  6 00:00:00 2026 GMT → Apr  5 23:59:59 2026 GMT
  Expiry:  63 days remaining
  SANs:    github.com, www.github.com

── Protocol ──
  Negotiated: TLSv1.2

── Cipher ──
  Name: ECDHE-ECDSA-CHACHA20-POLY1305
  Bits: 256

Summary: 0 critical, 0 warnings, 1 info, 3 good
```

### Verbose Mode

```bash
certaudit example.com --verbose
```

Shows all findings with actionable recommendations.

### JSON Output

```bash
certaudit example.com --json
certaudit example.com --json | jq '.grade'
```

Structured JSON with certificate details, protocol info, cipher data, and all findings. Perfect for automation.

### CI Mode

```bash
# Fail if grade below B (default)
certaudit mysite.com --check

# Fail if grade below A
certaudit mysite.com --check A

# Returns exit code 1 on failure
```

### Protocol Version Testing

```bash
certaudit example.com --protocols --verbose
```

Tests which TLS versions the server supports (TLS 1.0, 1.1, 1.2, 1.3). Makes multiple connections — slower but more thorough.

### Batch Scanning

```bash
# Create a file with one domain per line
echo "github.com
google.com
example.com" > domains.txt

certaudit --batch domains.txt
certaudit --batch domains.txt --json
```

### Custom Port

```bash
certaudit myserver.com:8443
```

### Expiry Warning Threshold

```bash
# Warn if cert expires within 14 days
certaudit example.com --days 14
```

## Grading System

| Grade | Score | Meaning |
|-------|-------|---------|
| A+ | 95-100 | Excellent — strong TLS configuration |
| A | 90-94 | Great — minor improvements possible |
| B | 80-89 | Good — some recommendations |
| C | 70-79 | Fair — notable issues |
| D | 60-69 | Poor — significant problems |
| F | 0-59 | Failing — critical issues |

### What's Checked

**Certificate:**
- Validity (expired, expiring soon)
- Self-signed detection
- Hostname match
- Subject Alternative Names (SANs)
- Wildcard certificate detection

**Protocol:**
- Negotiated version (TLS 1.2/1.3 = good, TLS 1.0/1.1 = bad)
- Legacy protocol support (with `--protocols` flag)

**Cipher:**
- Weak cipher detection (RC4, DES, 3DES, NULL, EXPORT)
- Key size validation (128-bit minimum, 256-bit preferred)
- Forward secrecy (ECDHE/DHE key exchange)

**Chain:**
- Chain completeness (missing intermediates)
- Unusual chain length

## CI/CD Integration

### GitHub Actions

```yaml
name: TLS Audit
on:
  schedule:
    - cron: '0 6 * * *'  # Daily at 6 AM
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Download certaudit
        run: curl -O https://raw.githubusercontent.com/kriskimmerle/certaudit/main/certaudit.py

      - name: Audit production TLS
        run: python3 certaudit.py mysite.com --check A

      - name: Audit all domains
        run: python3 certaudit.py --batch domains.txt --json > results.json

      - name: Upload results
        uses: actions/upload-artifact@v4
        with:
          name: tls-audit
          path: results.json
```

### Cron Job

```bash
# Check cert daily, alert on issues
0 6 * * * python3 /path/to/certaudit.py mysite.com --check A || echo "TLS audit failed" | mail -s "TLS Alert" admin@example.com
```

## CLI Reference

```
certaudit [OPTIONS] HOST

Arguments:
  HOST                Hostname to audit (e.g., example.com or example.com:8443)

Options:
  -v, --verbose       Show detailed findings with recommendations
  --json              JSON output for automation
  --check [GRADE]     CI mode: exit 1 if grade below GRADE (default: B)
  --batch FILE        Audit multiple domains from file (one per line)
  --protocols, -p     Test supported protocol versions (slower)
  --timeout SECONDS   Connection timeout (default: 10)
  --days N            Expiry warning threshold in days (default: 30)
  --version           Show version
  -h, --help          Show help
```

## Limitations

- Protocol version probing depends on the Python `ssl` module and underlying SSL library (LibreSSL on macOS may not support TLS 1.3 probing)
- Cannot extract detailed certificate chain info on Python < 3.10
- Only tests the default cipher negotiated (doesn't enumerate all supported ciphers)
- No OCSP stapling or CRL check
- No STARTTLS support (SMTP, IMAP, etc.)

## License

MIT
