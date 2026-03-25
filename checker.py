#!/usr/bin/env python3
"""SSL Certificate Checker."""
import ssl
import socket
import sys
import json
import argparse
from datetime import datetime

def check_ssl(hostname, port=443):
    result = {'hostname': hostname, 'port': port, 'error': None}
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                # Parse dates
                not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                days_left = (not_after - datetime.utcnow()).days
                
                # Extract info
                issuer = dict(x[0] for x in cert.get('issuer', []))
                subject = dict(x[0] for x in cert.get('subject', []))
                sans = [v for t, v in cert.get('subjectAltName', []) if t == 'DNS']
                
                result.update({
                    'valid': True,
                    'issuer': issuer.get('organizationName', issuer.get('commonName', 'Unknown')),
                    'subject': subject.get('commonName', 'Unknown'),
                    'not_before': not_before.isoformat(),
                    'not_after': not_after.isoformat(),
                    'days_remaining': days_left,
                    'tls_version': version,
                    'cipher_name': cipher[0] if cipher else 'Unknown',
                    'cipher_bits': cipher[2] if cipher else 0,
                    'sans': sans,
                    'serial': cert.get('serialNumber', ''),
                })
                
                # Grade
                grade = 'A'
                warnings = []
                if days_left < 7:
                    grade = 'F'
                    warnings.append('Expires in less than 7 days!')
                elif days_left < 30:
                    grade = 'C'
                    warnings.append('Expires soon')
                if version in ('TLSv1', 'TLSv1.1'):
                    grade = 'D'
                    warnings.append(f'Weak TLS version: {version}')
                if cipher and any(w in cipher[0].lower() for w in ['rc4', 'des', '3des', 'null']):
                    grade = 'D'
                    warnings.append(f'Weak cipher: {cipher[0]}')
                
                result['grade'] = grade
                result['warnings'] = warnings
                
    except ssl.SSLCertVerificationError as e:
        result['valid'] = False
        result['error'] = f'Certificate verification failed: {e}'
        result['grade'] = 'F'
    except Exception as e:
        result['error'] = str(e)
        result['grade'] = 'F'
    
    return result

def main():
    p = argparse.ArgumentParser()
    p.add_argument('hosts', nargs='*')
    p.add_argument('--file')
    p.add_argument('--json', action='store_true', dest='json_out')
    p.add_argument('--days-warn', type=int, default=30)
    args = p.parse_args()
    
    hosts = list(args.hosts)
    if args.file:
        with open(args.file) as f:
            hosts += [l.strip() for l in f if l.strip()]
    
    if not hosts:
        print('Usage: python checker.py example.com')
        sys.exit(1)
    
    results = [check_ssl(h) for h in hosts]
    
    if args.json_out:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"\nSSL Check — {r['hostname']}")
            print('=' * 40)
            if r.get('error') and not r.get('valid', True):
                print(f"  ERROR: {r['error']}")
            else:
                print(f"  Status: {'VALID' if r.get('valid') else 'INVALID'}")
                print(f"  Issuer: {r.get('issuer', 'N/A')}")
                print(f"  Expires: {r.get('not_after', 'N/A')[:10]} ({r.get('days_remaining', '?')} days)")
                print(f"  TLS: {r.get('tls_version', 'N/A')} | Cipher: {r.get('cipher_name', 'N/A')}")
                if r.get('sans'):
                    print(f"  SANs: {', '.join(r['sans'][:5])}")
                if r.get('warnings'):
                    for w in r['warnings']:
                        print(f"  [WARNING] {w}")
            print(f"  Grade: {r.get('grade', '?')}")

if __name__ == '__main__':
    main()
