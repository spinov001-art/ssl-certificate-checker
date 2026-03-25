# SSL Certificate Checker

Check SSL/TLS certificates for expiration, weak ciphers, and misconfigurations.

## Quick Start

```bash
python checker.py example.com
python checker.py example.com api.example.com --json
python checker.py --file domains.txt --days-warn 30
```

## What It Checks

- Certificate expiration (days remaining)
- Certificate chain validity
- Weak cipher suites (RC4, DES, 3DES)
- TLS version support (flags TLS 1.0/1.1)
- Subject Alternative Names (SANs)
- Self-signed certificate detection
- Certificate Authority info

## Example Output

```
SSL Certificate Check — example.com
=====================================
  Status: VALID
  Issuer: Let's Encrypt Authority X3
  Expires: 2026-06-15 (82 days remaining)
  TLS Version: TLSv1.3
  Cipher: TLS_AES_256_GCM_SHA384
  SANs: example.com, www.example.com
  Grade: A
```

## Related

- [Security Headers Checker](https://github.com/spinov001-art/security-headers-checker)
- [CORS Scanner](https://github.com/spinov001-art/cors-misconfiguration-scanner)
- [awesome-devsec-tools](https://github.com/spinov001-art/awesome-devsec-tools)

## License

MIT
