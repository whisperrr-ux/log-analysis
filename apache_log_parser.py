#!/usr/bin/env python3
"""
apache_log_parser.py - Apache/Nginx access log analyzer

Parses web server access logs and identifies suspicious patterns.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
import gzip
from collections import defaultdict
from urllib.parse import unquote

# Common log format patterns
LOG_PATTERNS = {
    'combined': re.compile(
        r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"'
    ),
    'common': re.compile(
        r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+|-)'
    ),
}

# Suspicious patterns
SUSPICIOUS_PATTERNS = [
    (re.compile(r'(?:union|select|insert|update|delete|drop|exec|execute)\s', re.I), 'SQL Injection'),
    (re.compile(r'<script|javascript:|on\w+\s*=', re.I), 'XSS Attempt'),
    (re.compile(r'\.\./', re.I), 'Path Traversal'),
    (re.compile(r'/etc/passwd|/etc/shadow|/proc/self', re.I), 'LFI Attempt'),
    (re.compile(r'cmd\.exe|powershell|/bin/sh|/bin/bash', re.I), 'Command Injection'),
    (re.compile(r'\.php\?.*=http|\.php\?.*=ftp', re.I), 'RFI Attempt'),
    (re.compile(r'/wp-admin|/wp-login|/xmlrpc\.php', re.I), 'WordPress Scan'),
    (re.compile(r'/phpmyadmin|/pma|/mysql', re.I), 'PhpMyAdmin Scan'),
    (re.compile(r'\.git/|\.svn/|\.env', re.I), 'Sensitive File Access'),
    (re.compile(r'/admin|/manager|/console', re.I), 'Admin Panel Scan'),
]

SCANNER_SIGNATURES = [
    'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'gobuster', 'dirbuster',
    'wpscan', 'nuclei', 'httpx', 'curl/', 'wget/', 'python-requests'
]

def open_log_file(filepath):
    if filepath.endswith('.gz'):
        return gzip.open(filepath, 'rt', errors='ignore')
    return open(filepath, 'r', errors='ignore')

def parse_line(line):
    """Parse a single log line"""
    for fmt, pattern in LOG_PATTERNS.items():
        match = pattern.match(line)
        if match:
            groups = match.groups()
            request = groups[3] if len(groups) > 3 else ''
            request_parts = request.split(' ', 2)
            
            return {
                'ip': groups[0],
                'user': groups[1] if groups[1] != '-' else None,
                'timestamp': groups[2],
                'request': request,
                'method': request_parts[0] if request_parts else '',
                'path': request_parts[1] if len(request_parts) > 1 else '',
                'status': int(groups[4]) if groups[4].isdigit() else 0,
                'size': int(groups[5]) if groups[5].isdigit() else 0,
                'referer': groups[6] if len(groups) > 6 else '',
                'user_agent': groups[7] if len(groups) > 7 else '',
            }
    return None

def analyze_logs(filepath, max_lines=None):
    """Analyze log file"""
    stats = {
        'total_requests': 0,
        'by_status': defaultdict(int),
        'by_method': defaultdict(int),
        'by_ip': defaultdict(int),
        'by_path': defaultdict(int),
        'suspicious': [],
        'scanners': [],
        'errors': [],
        'top_ips': [],
        'top_paths': [],
    }
    
    ip_requests = defaultdict(list)
    
    try:
        with open_log_file(filepath) as f:
            for i, line in enumerate(f):
                if max_lines and i >= max_lines:
                    break
                
                entry = parse_line(line.strip())
                if not entry:
                    continue
                
                stats['total_requests'] += 1
                stats['by_status'][entry['status']] += 1
                stats['by_method'][entry['method']] += 1
                stats['by_ip'][entry['ip']] += 1
                stats['by_path'][entry['path']] += 1
                
                ip_requests[entry['ip']].append(entry)
                
                # Check for suspicious patterns
                decoded_path = unquote(entry['path'])
                for pattern, attack_type in SUSPICIOUS_PATTERNS:
                    if pattern.search(decoded_path) or pattern.search(entry['request']):
                        stats['suspicious'].append({
                            'type': attack_type,
                            'ip': entry['ip'],
                            'path': entry['path'][:200],
                            'timestamp': entry['timestamp']
                        })
                        break
                
                # Check for scanner signatures
                ua = entry.get('user_agent', '').lower()
                for sig in SCANNER_SIGNATURES:
                    if sig in ua:
                        stats['scanners'].append({
                            'ip': entry['ip'],
                            'scanner': sig,
                            'user_agent': entry['user_agent'][:100]
                        })
                        break
                
                # Track errors
                if entry['status'] >= 400:
                    if len(stats['errors']) < 100:
                        stats['errors'].append({
                            'status': entry['status'],
                            'ip': entry['ip'],
                            'path': entry['path'][:100]
                        })
                        
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
    
    # Top IPs and paths
    stats['top_ips'] = sorted(stats['by_ip'].items(), key=lambda x: x[1], reverse=True)[:20]
    stats['top_paths'] = sorted(stats['by_path'].items(), key=lambda x: x[1], reverse=True)[:20]
    stats['by_status'] = dict(stats['by_status'])
    stats['by_method'] = dict(stats['by_method'])
    
    return stats

def print_stats(stats):
    print(f"\n{'='*60}")
    print(f"Web Server Log Analysis")
    print('='*60)
    print(f"\nTotal Requests: {stats['total_requests']:,}")
    
    print(f"\n[Status Codes]")
    for status, count in sorted(stats['by_status'].items()):
        print(f"  {status}: {count:,}")
    
    print(f"\n[Top 10 IPs]")
    for ip, count in stats['top_ips'][:10]:
        print(f"  {ip}: {count:,}")
    
    if stats['suspicious']:
        print(f"\n[Suspicious Requests] ({len(stats['suspicious'])})")
        seen = set()
        for s in stats['suspicious'][:15]:
            key = (s['type'], s['ip'])
            if key not in seen:
                print(f"  [{s['type']}] {s['ip']} - {s['path'][:60]}")
                seen.add(key)
    
    if stats['scanners']:
        print(f"\n[Scanner Activity]")
        seen = set()
        for s in stats['scanners'][:10]:
            if s['ip'] not in seen:
                print(f"  {s['ip']} - {s['scanner']}")
                seen.add(s['ip'])

def main():
    parser = argparse.ArgumentParser(description="Apache/Nginx log analyzer")
    parser.add_argument("logfile", help="Log file to analyze")
    parser.add_argument("--max", type=int, help="Max lines to process")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    print(f"[*] Analyzing: {args.logfile}", file=sys.stderr)
    stats = analyze_logs(args.logfile, args.max)
    
    if args.json:
        # Clean up for JSON
        stats.pop('by_ip', None)
        stats.pop('by_path', None)
        output = json.dumps(stats, indent=2, default=str)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_stats(stats)

if __name__ == "__main__":
    main()
