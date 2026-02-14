# Certificate Troubleshooting Guide

Common SSL/TLS certificate issues and how to diagnose them with certaudit.

## Quick Diagnostics

```bash
# Check a website's certificate
certaudit example.com

# Check with custom port
certaudit example.com:8443

# Check certificate file
certaudit --file /path/to/cert.pem

# Check all certificates in a directory
certaudit --scan /etc/ssl/certs/

# JSON output for automation
certaudit example.com --json
```

## Common Issues

### 1. Certificate Expired

**Symptom:**
```
❌ Certificate expired
   Valid until: 2024-12-01
   Expired: 45 days ago
```

**Diagnosis:**
```bash
certaudit example.com
```

**Fix:**
```bash
# For Let's Encrypt
certbot renew

# Check renewal succeeded
certaudit example.com
```

**Prevention:**
- Set up auto-renewal (cron job or systemd timer)
- Monitor expiry dates (certaudit --check with alerting)
- Use shorter cert lifetimes (90 days max)

### 2. Certificate Not Yet Valid

**Symptom:**
```
⚠️ Certificate not yet valid
   Valid from: 2025-03-01 00:00:00 UTC
   Current time: 2025-02-15 10:30:00 UTC
```

**Cause:**
- Server time is wrong (clock drift)
- Certificate deployed too early

**Fix:**
```bash
# Check server time
timedatectl status

# Sync time
ntpdate pool.ntp.org

# Or use chrony/systemd-timesyncd
systemctl restart systemd-timesyncd
```

### 3. Hostname Mismatch

**Symptom:**
```
❌ Hostname mismatch
   Certificate: *.example.com
   Requested: subdomain.other-domain.com
```

**Diagnosis:**
```bash
certaudit subdomain.example.com --verbose
# Shows all SANs (Subject Alternative Names)
```

**Fix:**
- Obtain certificate with correct hostname/SANs
- Use wildcard cert if appropriate (`*.example.com`)
- Add missing SANs to certificate request

```bash
# Let's Encrypt with multiple SANs
certbot certonly --domains example.com,www.example.com,api.example.com
```

### 4. Self-Signed Certificate

**Symptom:**
```
⚠️ Self-signed certificate
   Issuer: CN=localhost
   Subject: CN=localhost
```

**When it's okay:**
- Development/testing environments
- Internal services with custom CA

**When it's a problem:**
- Public-facing production services
- Client won't accept self-signed certs

**Fix:**
```bash
# Get a real certificate (free via Let's Encrypt)
certbot certonly --standalone -d example.com

# Or use your organization's CA
openssl req -new -key private.key -out request.csr
# Submit CSR to CA
```

### 5. Weak Signature Algorithm

**Symptom:**
```
⚠️ Weak signature algorithm: sha1WithRSAEncryption
   Recommended: sha256WithRSAEncryption or better
```

**Fix:**
Generate new certificate with SHA-256:
```bash
# OpenSSL
openssl req -new -sha256 -key private.key -out request.csr

# Let's Encrypt (uses SHA-256 by default)
certbot renew --force-renewal
```

### 6. Short Key Length

**Symptom:**
```
⚠️ Key size too small: 1024 bits
   Recommended: 2048 bits minimum (4096 for long-lived certs)
```

**Fix:**
```bash
# Generate new 2048-bit key
openssl genrsa -out private.key 2048

# Or 4096-bit for extra security
openssl genrsa -out private.key 4096

# Generate new CSR with new key
openssl req -new -key private.key -out request.csr
```

### 7. Missing Intermediate Certificates

**Symptom:**
Browser shows "NET::ERR_CERT_AUTHORITY_INVALID" but certificate seems valid.

**Diagnosis:**
```bash
certaudit example.com --check-chain
```

**Fix:**
Ensure your web server sends the full certificate chain:

```nginx
# Nginx
ssl_certificate /path/to/fullchain.pem;  # NOT cert.pem
ssl_certificate_key /path/to/privkey.pem;
```

```apache
# Apache
SSLCertificateFile /path/to/cert.pem
SSLCertificateKeyFile /path/to/privkey.pem
SSLCertificateChainFile /path/to/chain.pem
```

### 8. Certificate Expiring Soon

**Symptom:**
```
⚠️ Certificate expires soon
   Valid until: 2025-03-15
   Days remaining: 28
```

**Automated Monitoring:**
```bash
# Check daily (cron)
0 2 * * * certaudit example.com --check-expiry 30 || echo "Cert expiring!" | mail -s "Certificate Alert" admin@example.com

# Or use systemd timer
cat > /etc/systemd/system/certaudit.service << 'EOF'
[Unit]
Description=Certificate Audit

[Service]
Type=oneshot
ExecStart=/usr/local/bin/certaudit example.com --check-expiry 30
EOF

cat > /etc/systemd/system/certaudit.timer << 'EOF'
[Unit]
Description=Daily Certificate Check

[Timer]
OnCalendar=daily

[Install]
WantedBy=timers.target
EOF

systemctl enable --now certaudit.timer
```

### 9. Revoked Certificate

**Symptom:**
```
❌ Certificate revoked
   Revocation date: 2025-02-01
   Reason: keyCompromise
```

**Fix:**
Immediately replace the certificate:
```bash
# Revoke current cert
certbot revoke --cert-path /path/to/cert.pem

# Get new certificate
certbot certonly --standalone -d example.com

# Deploy new cert and reload server
systemctl reload nginx
```

### 10. Multiple Certificates for Same Domain

**Symptom:**
Server responds with different certificates on different connections.

**Diagnosis:**
```bash
# Check multiple times
for i in {1..5}; do
    certaudit example.com --json | jq '.serial_number'
done
```

**Fix:**
- Remove duplicate/old certificates from server config
- Ensure only one certificate is active per domain
- Check for multiple virtual hosts with conflicting SSL configs

## Debugging Commands

### View Certificate Details

```bash
# View remote certificate
certaudit example.com --verbose

# View local file
openssl x509 -in cert.pem -text -noout

# Check certificate dates
openssl x509 -in cert.pem -noout -dates

# Check SANs
openssl x509 -in cert.pem -noout -ext subjectAltName
```

### Test SSL/TLS Configuration

```bash
# Test TLS connection
openssl s_client -connect example.com:443 -servername example.com

# Check supported protocols
nmap --script ssl-enum-ciphers -p 443 example.com

# Or use certaudit
certaudit example.com --check-protocols
```

### Verify Certificate Chain

```bash
# Manual verification
openssl verify -CAfile ca-bundle.crt cert.pem

# Verify against system trust store
openssl verify cert.pem

# Check chain completeness
certaudit example.com --check-chain
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Certificate Check

on:
  schedule:
    - cron: '0 0 * * *'  # Daily

jobs:
  check-certs:
    runs-on: ubuntu-latest
    steps:
      - name: Install certaudit
        run: pip install certaudit
      
      - name: Check production certificate
        run: |
          certaudit example.com --check-expiry 30
```

### Monitoring Integration

```bash
# Prometheus exporter format
certaudit example.com --prometheus > /var/lib/prometheus/node-exporter/certaudit.prom

# Nagios/Icinga check
certaudit example.com --nagios
```

## Best Practices

1. **Monitor expiry**: Check certificates daily, alert at 30 days
2. **Auto-renew**: Use certbot or acme.sh with auto-renewal
3. **Strong keys**: Minimum 2048-bit RSA (or 256-bit ECDSA)
4. **Modern algorithms**: SHA-256 or SHA-512, not SHA-1
5. **Full chain**: Always serve intermediate certificates
6. **OCSP stapling**: Enable for better revocation checking
7. **Test regularly**: Run certaudit in CI/CD pipeline
8. **Keep backups**: Store certificates and keys securely

## Getting Help

- [certaudit GitHub Issues](https://github.com/kriskimmerle/certaudit/issues)
- [Let's Encrypt Community](https://community.letsencrypt.org/)
- [Mozilla SSL Config Generator](https://ssl-config.mozilla.org/)
- [SSL Labs Server Test](https://www.ssllabs.com/ssltest/)
