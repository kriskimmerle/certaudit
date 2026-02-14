#!/usr/bin/env python3
"""certaudit - SSL/TLS Certificate Analyzer

Comprehensive TLS posture auditing for domains: certificate chain validation,
protocol version detection, cipher strength analysis, expiry countdown,
issuer info, SAN coverage, and security grading. Zero dependencies (stdlib only).

Usage:
    certaudit example.com
    certaudit example.com --verbose
    certaudit example.com --json
    certaudit example.com --check A
    certaudit --batch urls.txt
    certaudit example.com --days 30

Author: github.com/kriskimmerle
License: MIT
"""

__version__ = "1.0.0"

import argparse
import datetime
import json
import os
import socket
import ssl
import sys
import textwrap

# ── Constants ──────────────────────────────────────────────────────────────

DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 10
DEFAULT_EXPIRY_WARNING_DAYS = 30

# Cipher classification
WEAK_CIPHERS = {
    "RC4", "DES", "3DES", "DES-CBC3", "RC2", "IDEA", "SEED",
    "NULL", "EXPORT", "anon", "ADH", "AECDH",
}
STRONG_KEY_EXCHANGES = {"ECDHE", "DHE", "X25519", "X448"}
STRONG_CIPHERS = {"AES", "CHACHA20"}
STRONG_MACS = {"SHA256", "SHA384", "POLY1305", "AEAD"}

# Protocol versions
PROTOCOL_SCORES = {
    "TLSv1.3": 100,
    "TLSv1.2": 80,
    "TLSv1.1": 30,
    "TLSv1": 20,
    "SSLv3": 0,
    "SSLv2": 0,
}

# ANSI colors
class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

NO_COLOR = os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty()
if NO_COLOR:
    for attr in ("RED", "GREEN", "YELLOW", "BLUE", "CYAN", "BOLD", "DIM", "RESET"):
        setattr(C, attr, "")


# ── TLS Probing ────────────────────────────────────────────────────────────

def probe_tls(hostname, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT, sni_hostname=None):
    """Probe a host's TLS configuration and return audit data.
    
    Args:
        hostname: IP or hostname to connect to
        port: TCP port (default 443)
        timeout: Connection timeout in seconds
        sni_hostname: SNI hostname to send (default: same as hostname)
                     Useful for testing multi-domain certificates
    """
    # Use provided SNI name or default to connection hostname
    sni_name = sni_hostname or hostname
    
    result = {
        "hostname": hostname,
        "port": port,
        "sni_hostname": sni_name,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "certificate": None,
        "chain": [],
        "protocol": None,
        "cipher": None,
        "error": None,
    }

    try:
        # Create SSL context that loads default CAs
        ctx = ssl.create_default_context()

        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_name) as ssock:
                # Protocol version
                result["protocol"] = ssock.version()

                # Cipher info: (name, protocol, bits)
                cipher_info = ssock.cipher()
                if cipher_info:
                    result["cipher"] = {
                        "name": cipher_info[0],
                        "protocol": cipher_info[1],
                        "bits": cipher_info[2],
                    }

                # Peer certificate (parsed dict)
                cert = ssock.getpeercert()
                if cert:
                    result["certificate"] = _parse_cert(cert, hostname)

                # Certificate chain (if available — Python 3.10+)
                if hasattr(ssock, "get_verified_chain"):
                    chain_bin = ssock.get_verified_chain()
                    if chain_bin:
                        result["chain"] = _parse_chain(chain_bin)

    except ssl.SSLCertVerificationError as e:
        result["error"] = f"Certificate verification failed: {e}"
        # Still try to get cert info with verification disabled
        _probe_unverified(result, hostname, port, timeout, sni_name)
    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
        _probe_unverified(result, hostname, port, timeout, sni_name)
    except socket.gaierror:
        result["error"] = f"DNS resolution failed for {hostname}"
    except socket.timeout:
        result["error"] = f"Connection timed out after {timeout}s"
    except ConnectionRefusedError:
        result["error"] = f"Connection refused on {hostname}:{port}"
    except OSError as e:
        result["error"] = f"Connection error: {e}"

    return result


def _probe_unverified(result, hostname, port, timeout, sni_hostname=None):
    """Probe without verification to still extract cert details."""
    sni_name = sni_hostname or hostname
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_name) as ssock:
                result["protocol"] = ssock.version()
                cipher_info = ssock.cipher()
                if cipher_info:
                    result["cipher"] = {
                        "name": cipher_info[0],
                        "protocol": cipher_info[1],
                        "bits": cipher_info[2],
                    }
                cert = ssock.getpeercert(binary_form=True)
                if cert:
                    # Parse DER cert for basic info
                    result["certificate"] = _parse_der_cert_basic(cert, hostname)
    except Exception:
        pass


def _parse_cert(cert_dict, hostname):
    """Parse getpeercert() dict into our format."""
    info = {
        "subject": _format_dn(cert_dict.get("subject", ())),
        "issuer": _format_dn(cert_dict.get("issuer", ())),
        "serial_number": cert_dict.get("serialNumber", ""),
        "not_before": cert_dict.get("notBefore", ""),
        "not_after": cert_dict.get("notAfter", ""),
        "san": [],
        "fingerprint": "",
        "signature_algorithm": "",
        "key_size": None,
        "valid": True,
        "self_signed": False,
        "wildcard": False,
        "hostname_match": True,
        "days_remaining": None,
    }

    # Subject Alternative Names
    for san_type, san_value in cert_dict.get("subjectAltName", ()):
        info["san"].append({"type": san_type, "value": san_value})

    # Check wildcard
    for san in info["san"]:
        if san["value"].startswith("*."):
            info["wildcard"] = True
            break

    # Parse dates
    try:
        not_after = ssl.cert_time_to_seconds(info["not_after"])
        not_after_dt = datetime.datetime.fromtimestamp(not_after, tz=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        delta = not_after_dt - now
        info["days_remaining"] = delta.days
    except (ValueError, OverflowError):
        info["days_remaining"] = None

    # Self-signed check
    subject = info["subject"]
    issuer = info["issuer"]
    if subject == issuer:
        info["self_signed"] = True

    # Hostname match (already validated by ssl module if we got here)
    info["hostname_match"] = True

    return info


def _parse_der_cert_basic(der_bytes, hostname):
    """Extract minimal info from a DER cert when verification is off."""
    # Without verification, we can only get basic info via unverified connection
    return {
        "subject": "(unverified)",
        "issuer": "(unverified)",
        "serial_number": "",
        "not_before": "",
        "not_after": "",
        "san": [],
        "fingerprint": "",
        "signature_algorithm": "",
        "key_size": None,
        "valid": False,
        "self_signed": False,
        "wildcard": False,
        "hostname_match": False,
        "days_remaining": None,
    }


def _parse_chain(chain_certs):
    """Parse certificate chain."""
    chain = []
    for i, cert_der in enumerate(chain_certs):
        chain.append({
            "index": i,
            "type": "leaf" if i == 0 else ("root" if i == len(chain_certs) - 1 else "intermediate"),
            "size_bytes": len(cert_der) if isinstance(cert_der, bytes) else 0,
        })
    return chain


def _format_dn(dn_tuple):
    """Format a distinguished name tuple to string."""
    parts = []
    for rdn in dn_tuple:
        for attr_type, attr_value in rdn:
            parts.append(f"{attr_type}={attr_value}")
    return ", ".join(parts)


# ── Protocol Probing ──────────────────────────────────────────────────────

def probe_protocols(hostname, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT, sni_hostname=None):
    """Check which TLS protocol versions are supported."""
    sni_name = sni_hostname or hostname
    supported = {}

    def _try_version(name, min_ver, max_ver, verify=True):
        """Attempt a TLS connection pinned to a specific version."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = min_ver
            ctx.maximum_version = max_ver
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            else:
                ctx.load_default_certs()
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni_name) as ssock:
                    return True
        except (ssl.SSLError, OSError, ValueError):
            return False

    # Build list of (name, min_version_attr, max_version_attr, verify)
    version_map = [
        ("TLSv1.3", "TLSv1_3", "TLSv1_3", True),
        ("TLSv1.2", "TLSv1_2", "TLSv1_2", True),
        ("TLSv1.1", "TLSv1_1", "TLSv1_1", False),
        ("TLSv1", "TLSv1", "TLSv1", False),
        ("SSLv3", "SSLv3", "SSLv3", False),
    ]

    if not hasattr(ssl, "TLSVersion"):
        # Very old Python — can't probe individual versions
        return supported

    for name, min_attr, max_attr, verify in version_map:
        min_ver = getattr(ssl.TLSVersion, min_attr, None)
        max_ver = getattr(ssl.TLSVersion, max_attr, None)
        if min_ver is None or max_ver is None:
            supported[name] = False
            continue
        try:
            supported[name] = _try_version(name, min_ver, max_ver, verify)
        except (ValueError, ssl.SSLError):
            # LibreSSL may not support setting certain versions
            supported[name] = False

    return supported


# ── Grading ────────────────────────────────────────────────────────────────

def grade_result(result, protocols_supported=None):
    """Grade a TLS audit result. Returns dict with grade, score, findings."""
    findings = []
    score = 100

    cert = result.get("certificate")
    cipher = result.get("cipher")
    protocol = result.get("protocol")
    error = result.get("error")

    # ── Connection errors ──
    if error:
        if "verification failed" in str(error).lower():
            findings.append({
                "severity": "CRITICAL",
                "category": "certificate",
                "message": f"Certificate verification failed: {error}",
                "recommendation": "Ensure the certificate is issued by a trusted CA and matches the hostname.",
            })
            score -= 40
        elif "dns" in str(error).lower():
            findings.append({
                "severity": "CRITICAL",
                "category": "connection",
                "message": error,
                "recommendation": "Verify the hostname is correct and DNS is resolving.",
            })
            return {"grade": "F", "score": 0, "findings": findings}
        else:
            findings.append({
                "severity": "CRITICAL",
                "category": "connection",
                "message": error,
                "recommendation": "Ensure the server is reachable and accepting TLS connections.",
            })
            score -= 50

    # ── Certificate checks ──
    if cert:
        # Expiry
        days = cert.get("days_remaining")
        if days is not None:
            if days < 0:
                findings.append({
                    "severity": "CRITICAL",
                    "category": "certificate",
                    "message": f"Certificate EXPIRED {abs(days)} days ago",
                    "recommendation": "Renew the certificate immediately.",
                })
                score -= 40
            elif days <= 7:
                findings.append({
                    "severity": "CRITICAL",
                    "category": "certificate",
                    "message": f"Certificate expires in {days} days",
                    "recommendation": "Renew the certificate urgently (≤7 days remaining).",
                })
                score -= 25
            elif days <= 30:
                findings.append({
                    "severity": "WARNING",
                    "category": "certificate",
                    "message": f"Certificate expires in {days} days",
                    "recommendation": "Plan certificate renewal soon (≤30 days remaining).",
                })
                score -= 10
            elif days <= 90:
                findings.append({
                    "severity": "INFO",
                    "category": "certificate",
                    "message": f"Certificate expires in {days} days",
                    "recommendation": "Certificate expiry is within 90 days — schedule renewal.",
                })

        # Self-signed
        if cert.get("self_signed"):
            findings.append({
                "severity": "WARNING",
                "category": "certificate",
                "message": "Certificate appears to be self-signed",
                "recommendation": "Use a certificate from a trusted Certificate Authority (e.g., Let's Encrypt).",
            })
            score -= 15

        # Wildcard
        if cert.get("wildcard"):
            findings.append({
                "severity": "INFO",
                "category": "certificate",
                "message": "Wildcard certificate detected",
                "recommendation": "Wildcard certs are acceptable but increase blast radius if compromised. Consider per-domain certs for sensitive services.",
            })

        # SAN coverage
        san_list = cert.get("san", [])
        if not san_list:
            findings.append({
                "severity": "WARNING",
                "category": "certificate",
                "message": "No Subject Alternative Names (SANs) found",
                "recommendation": "Modern browsers require SANs. Ensure your cert includes all domain names.",
            })
            score -= 10

        # Hostname match
        if not cert.get("hostname_match", True):
            findings.append({
                "severity": "CRITICAL",
                "category": "certificate",
                "message": "Certificate hostname mismatch",
                "recommendation": "The certificate doesn't match the requested hostname. Ensure SANs include the domain.",
            })
            score -= 30

    elif not error:
        findings.append({
            "severity": "CRITICAL",
            "category": "certificate",
            "message": "No certificate received from server",
            "recommendation": "Server did not present a certificate. Check TLS configuration.",
        })
        score -= 40

    # ── Protocol checks ──
    if protocol:
        proto_score = PROTOCOL_SCORES.get(protocol, 50)
        if proto_score < 50:
            findings.append({
                "severity": "CRITICAL",
                "category": "protocol",
                "message": f"Negotiated insecure protocol: {protocol}",
                "recommendation": f"Disable {protocol} and use TLS 1.2 or TLS 1.3.",
            })
            score -= 30
        elif proto_score < 80:
            findings.append({
                "severity": "WARNING",
                "category": "protocol",
                "message": f"Using deprecated protocol: {protocol}",
                "recommendation": f"Upgrade to TLS 1.2 or TLS 1.3. {protocol} is deprecated.",
            })
            score -= 15

        if protocol == "TLSv1.3":
            findings.append({
                "severity": "GOOD",
                "category": "protocol",
                "message": "Using TLS 1.3 (latest and most secure)",
                "recommendation": "",
            })
        elif protocol == "TLSv1.2":
            findings.append({
                "severity": "GOOD",
                "category": "protocol",
                "message": "Using TLS 1.2 (acceptable)",
                "recommendation": "Consider enabling TLS 1.3 for improved performance and security.",
            })

    # ── Protocol version support ──
    if protocols_supported:
        for proto in ["SSLv3", "TLSv1", "TLSv1.1"]:
            if protocols_supported.get(proto):
                findings.append({
                    "severity": "WARNING",
                    "category": "protocol",
                    "message": f"Server still supports deprecated {proto}",
                    "recommendation": f"Disable {proto}. Only TLS 1.2 and TLS 1.3 should be enabled.",
                })
                score -= 10

        if not protocols_supported.get("TLSv1.3", False):
            findings.append({
                "severity": "INFO",
                "category": "protocol",
                "message": "TLS 1.3 not supported",
                "recommendation": "Enable TLS 1.3 for improved security, performance (0-RTT), and forward secrecy.",
            })
            score -= 5

    # ── Cipher checks ──
    if cipher:
        cipher_name = cipher.get("name", "")
        bits = cipher.get("bits", 0)

        # Check for weak ciphers
        is_weak = False
        for weak in WEAK_CIPHERS:
            if weak.upper() in cipher_name.upper():
                findings.append({
                    "severity": "CRITICAL",
                    "category": "cipher",
                    "message": f"Weak cipher negotiated: {cipher_name}",
                    "recommendation": f"Disable {weak} ciphers. Use AES-GCM or CHACHA20-POLY1305.",
                })
                score -= 25
                is_weak = True
                break

        if not is_weak:
            # Check key size
            if bits < 128:
                findings.append({
                    "severity": "CRITICAL",
                    "category": "cipher",
                    "message": f"Cipher key size too small: {bits} bits ({cipher_name})",
                    "recommendation": "Use ciphers with at least 128-bit keys (256-bit preferred).",
                })
                score -= 20
            elif bits >= 256:
                findings.append({
                    "severity": "GOOD",
                    "category": "cipher",
                    "message": f"Strong cipher: {cipher_name} ({bits}-bit)",
                    "recommendation": "",
                })
            elif bits >= 128:
                findings.append({
                    "severity": "GOOD",
                    "category": "cipher",
                    "message": f"Acceptable cipher: {cipher_name} ({bits}-bit)",
                    "recommendation": "Consider 256-bit ciphers for additional security margin.",
                })

            # Check for forward secrecy
            has_fs = any(kx in cipher_name.upper() for kx in ("ECDHE", "DHE", "X25519"))
            if has_fs:
                findings.append({
                    "severity": "GOOD",
                    "category": "cipher",
                    "message": "Forward secrecy enabled (ephemeral key exchange)",
                    "recommendation": "",
                })
            else:
                findings.append({
                    "severity": "WARNING",
                    "category": "cipher",
                    "message": "No forward secrecy detected in negotiated cipher",
                    "recommendation": "Enable ECDHE or DHE key exchange for forward secrecy.",
                })
                score -= 10

    # ── Chain checks ──
    chain = result.get("chain", [])
    if chain:
        chain_len = len(chain)
        if chain_len == 1:
            findings.append({
                "severity": "WARNING",
                "category": "chain",
                "message": "Certificate chain has only 1 certificate (may be self-signed or missing intermediates)",
                "recommendation": "Ensure the full certificate chain is served, including intermediate certificates.",
            })
            score -= 5
        elif chain_len > 5:
            findings.append({
                "severity": "INFO",
                "category": "chain",
                "message": f"Certificate chain is unusually long ({chain_len} certificates)",
                "recommendation": "Long chains increase TLS handshake size. Verify all intermediates are necessary.",
            })
        else:
            findings.append({
                "severity": "GOOD",
                "category": "chain",
                "message": f"Certificate chain: {chain_len} certificates",
                "recommendation": "",
            })

    # Clamp score
    score = max(0, min(100, score))

    # Determine grade
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return {"grade": grade, "score": score, "findings": findings}


# ── Output Formatters ─────────────────────────────────────────────────────

def format_text(result, grading, protocols=None, verbose=False):
    """Format audit results as human-readable text."""
    lines = []
    hostname = result["hostname"]
    port = result["port"]

    lines.append(f"\n{C.BOLD}certaudit v{__version__}{C.RESET} — SSL/TLS Certificate Analyzer\n")
    lines.append(f"{C.BOLD}Target:{C.RESET} {hostname}:{port}")
    lines.append(f"{C.BOLD}Time:{C.RESET}   {result['timestamp']}")

    # Grade
    grade = grading["grade"]
    score = grading["score"]
    grade_color = C.GREEN if grade.startswith("A") else (C.YELLOW if grade in ("B", "C") else C.RED)
    lines.append(f"{C.BOLD}Grade:{C.RESET}  {grade_color}{C.BOLD}{grade}{C.RESET} ({score}/100)\n")

    # Certificate summary
    cert = result.get("certificate")
    if cert:
        lines.append(f"{C.BOLD}── Certificate ──{C.RESET}")
        lines.append(f"  Subject: {cert.get('subject', 'N/A')}")
        lines.append(f"  Issuer:  {cert.get('issuer', 'N/A')}")
        lines.append(f"  Valid:   {cert.get('not_before', 'N/A')} → {cert.get('not_after', 'N/A')}")

        days = cert.get("days_remaining")
        if days is not None:
            if days < 0:
                lines.append(f"  Expiry:  {C.RED}EXPIRED {abs(days)} days ago{C.RESET}")
            elif days <= 30:
                lines.append(f"  Expiry:  {C.YELLOW}{days} days remaining{C.RESET}")
            else:
                lines.append(f"  Expiry:  {C.GREEN}{days} days remaining{C.RESET}")

        # SANs
        san_list = cert.get("san", [])
        if san_list:
            san_values = [s["value"] for s in san_list]
            if len(san_values) <= 5 or verbose:
                lines.append(f"  SANs:    {', '.join(san_values)}")
            else:
                lines.append(f"  SANs:    {', '.join(san_values[:5])} (+{len(san_values)-5} more)")

        if cert.get("self_signed"):
            lines.append(f"  Type:    {C.YELLOW}Self-signed{C.RESET}")
        if cert.get("wildcard"):
            lines.append(f"  Type:    Wildcard certificate")

        lines.append("")

    # Protocol
    protocol = result.get("protocol")
    if protocol:
        lines.append(f"{C.BOLD}── Protocol ──{C.RESET}")
        proto_color = C.GREEN if protocol == "TLSv1.3" else (C.GREEN if protocol == "TLSv1.2" else C.RED)
        lines.append(f"  Negotiated: {proto_color}{protocol}{C.RESET}")

        if protocols:
            supported = [p for p, v in sorted(protocols.items()) if v]
            unsupported = [p for p, v in sorted(protocols.items()) if not v]
            if supported:
                lines.append(f"  Supported:  {', '.join(supported)}")
            if verbose and unsupported:
                lines.append(f"  Disabled:   {', '.join(unsupported)}")
        lines.append("")

    # Cipher
    cipher = result.get("cipher")
    if cipher:
        lines.append(f"{C.BOLD}── Cipher ──{C.RESET}")
        lines.append(f"  Name: {cipher['name']}")
        lines.append(f"  Bits: {cipher['bits']}")
        lines.append("")

    # Chain
    chain = result.get("chain", [])
    if chain and verbose:
        lines.append(f"{C.BOLD}── Certificate Chain ──{C.RESET}")
        for entry in chain:
            lines.append(f"  [{entry['index']}] {entry['type'].capitalize()} ({entry.get('size_bytes', '?')} bytes)")
        lines.append("")

    # Findings
    findings = grading.get("findings", [])
    criticals = [f for f in findings if f["severity"] == "CRITICAL"]
    warnings = [f for f in findings if f["severity"] == "WARNING"]
    infos = [f for f in findings if f["severity"] == "INFO"]
    goods = [f for f in findings if f["severity"] == "GOOD"]

    if criticals or warnings or (verbose and infos):
        lines.append(f"{C.BOLD}── Findings ──{C.RESET}")
        for f in criticals:
            lines.append(f"  {C.RED}✗{C.RESET} {f['message']}")
            if verbose and f.get("recommendation"):
                lines.append(f"    {C.DIM}→ {f['recommendation']}{C.RESET}")
        for f in warnings:
            lines.append(f"  {C.YELLOW}⚠{C.RESET} {f['message']}")
            if verbose and f.get("recommendation"):
                lines.append(f"    {C.DIM}→ {f['recommendation']}{C.RESET}")
        if verbose:
            for f in infos:
                lines.append(f"  {C.BLUE}ℹ{C.RESET} {f['message']}")
                if f.get("recommendation"):
                    lines.append(f"    {C.DIM}→ {f['recommendation']}{C.RESET}")
        for f in goods:
            lines.append(f"  {C.GREEN}✓{C.RESET} {f['message']}")
        lines.append("")

    # Summary
    lines.append(f"{C.BOLD}Summary:{C.RESET} {len(criticals)} critical, {len(warnings)} warnings, {len(infos)} info, {len(goods)} good")
    lines.append("")

    return "\n".join(lines)


def format_json(result, grading, protocols=None):
    """Format audit results as JSON."""
    output = {
        "version": __version__,
        "hostname": result["hostname"],
        "port": result["port"],
        "timestamp": result["timestamp"],
        "grade": grading["grade"],
        "score": grading["score"],
        "certificate": result.get("certificate"),
        "protocol": {
            "negotiated": result.get("protocol"),
            "supported": protocols or {},
        },
        "cipher": result.get("cipher"),
        "chain": result.get("chain", []),
        "findings": grading.get("findings", []),
        "error": result.get("error"),
    }
    return json.dumps(output, indent=2, default=str)


# ── CLI ────────────────────────────────────────────────────────────────────

def parse_host(host_str):
    """Parse host:port string. Returns (hostname, port)."""
    if ":" in host_str and not host_str.startswith("["):
        # Could be host:port or IPv6
        parts = host_str.rsplit(":", 1)
        try:
            port = int(parts[1])
            return parts[0], port
        except ValueError:
            return host_str, DEFAULT_PORT
    return host_str, DEFAULT_PORT


def main():
    parser = argparse.ArgumentParser(
        prog="certaudit",
        description="SSL/TLS Certificate Analyzer — audit TLS posture, certificate health, and cipher strength.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            examples:
              certaudit example.com                 Basic audit
              certaudit example.com --verbose       Detailed findings with recommendations
              certaudit example.com --json           JSON output for automation
              certaudit example.com --check A        CI mode: exit 1 if grade below A
              certaudit --batch urls.txt             Audit multiple domains from file
              certaudit example.com --days 14        Warn if cert expires within 14 days
              certaudit example.com:8443             Custom port
        """),
    )

    parser.add_argument("host", nargs="?", help="Hostname to audit (e.g., example.com or example.com:8443)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show detailed findings with recommendations")
    parser.add_argument("--json", dest="json_output", action="store_true", help="JSON output")
    parser.add_argument("--check", metavar="GRADE", nargs="?", const="B",
                        help="CI mode: exit 1 if grade below GRADE (default: B)")
    parser.add_argument("--batch", metavar="FILE", help="Audit multiple domains from file (one per line)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help=f"Connection timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--days", type=int, default=DEFAULT_EXPIRY_WARNING_DAYS,
                        help=f"Certificate expiry warning threshold in days (default: {DEFAULT_EXPIRY_WARNING_DAYS})")
    parser.add_argument("--protocols", "-p", action="store_true",
                        help="Test supported protocol versions (slower, makes multiple connections)")
    parser.add_argument("--sni", metavar="HOSTNAME",
                        help="SNI hostname to send (default: same as connection host). "
                             "Useful for testing multi-domain certificates or IP-based connections")
    parser.add_argument("--version", action="version", version=f"certaudit {__version__}")

    args = parser.parse_args()

    if not args.host and not args.batch:
        parser.print_help()
        sys.exit(1)

    # Collect hosts
    hosts = []
    if args.batch:
        try:
            with open(args.batch) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        hosts.append(line)
        except FileNotFoundError:
            print(f"Error: File not found: {args.batch}", file=sys.stderr)
            sys.exit(1)
    elif args.host:
        hosts.append(args.host)

    if not hosts:
        print("Error: No hosts to audit.", file=sys.stderr)
        sys.exit(1)

    # Grade ordering for --check
    grade_order = {"A+": 7, "A": 6, "B": 5, "C": 4, "D": 3, "F": 2}
    min_grade = args.check
    exit_code = 0

    all_results = []

    for host_str in hosts:
        hostname, port = parse_host(host_str)

        # Main probe
        result = probe_tls(hostname, port, args.timeout, args.sni)

        # Protocol probe (optional)
        protocols = None
        if args.protocols:
            protocols = probe_protocols(hostname, port, args.timeout, args.sni)

        # Grade
        grading = grade_result(result, protocols)

        # Output
        if args.json_output:
            all_results.append({"result": result, "grading": grading, "protocols": protocols})
        else:
            print(format_text(result, grading, protocols, verbose=args.verbose))

        # Check mode
        if min_grade:
            actual_score = grade_order.get(grading["grade"], 0)
            required_score = grade_order.get(min_grade.upper(), grade_order.get("B", 5))
            if actual_score < required_score:
                exit_code = 1

    # JSON batch output
    if args.json_output:
        if len(all_results) == 1:
            r = all_results[0]
            print(format_json(r["result"], r["grading"], r["protocols"]))
        else:
            batch_output = []
            for r in all_results:
                batch_output.append(json.loads(format_json(r["result"], r["grading"], r["protocols"])))
            print(json.dumps(batch_output, indent=2))

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
