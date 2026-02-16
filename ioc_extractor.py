#!/usr/bin/env python3
"""
ioc_extractor.py - Indicator of Compromise extractor

Extracts IOCs (IPs, domains, URLs, hashes, emails) from text, logs, or files.
Supports defanging/refanging and various output formats.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
from collections import defaultdict
from pathlib import Path

# IOC Patterns
PATTERNS = {
    'ipv4': re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    ),
    'ipv6': re.compile(
        r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b'
    ),
    'domain': re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,})\b'
    ),
    'url': re.compile(
        r'https?://[^\s<>"\'}\])]+'
    ),
    'email': re.compile(
        r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'
    ),
    'md5': re.compile(
        r'\b[a-fA-F0-9]{32}\b'
    ),
    'sha1': re.compile(
        r'\b[a-fA-F0-9]{40}\b'
    ),
    'sha256': re.compile(
        r'\b[a-fA-F0-9]{64}\b'
    ),
    'sha512': re.compile(
        r'\b[a-fA-F0-9]{128}\b'
    ),
    'cve': re.compile(
        r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE
    ),
    'registry_key': re.compile(
        r'\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR|HKCC)\\[^\s"\'<>]+',
        re.IGNORECASE
    ),
    'file_path_windows': re.compile(
        r'\b[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*'
    ),
    'file_path_unix': re.compile(
        r'(?:^|[\s"\'(])(/(?:[^/\s"\')<>]+/)*[^/\s"\')<>]+)'
    ),
    'bitcoin': re.compile(
        r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'
    ),
    'mac_address': re.compile(
        r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b'
    ),
}

# Common false positives to filter
FALSE_POSITIVES = {
    'ipv4': ['0.0.0.0', '127.0.0.1', '255.255.255.255', '255.255.255.0'],
    'domain': ['example.com', 'test.com', 'localhost', 'domain.com'],
    'email': ['test@test.com', 'example@example.com', 'user@domain.com'],
}

# TLDs to exclude (common false positives in code)
EXCLUDE_TLDS = ['.exe', '.dll', '.sys', '.tmp', '.log', '.txt', '.js', '.css', '.html']

def refang(text):
    """Convert defanged IOCs back to normal"""
    # Common defanging patterns
    text = text.replace('[.]', '.')
    text = text.replace('(dot)', '.')
    text = text.replace('[dot]', '.')
    text = text.replace('hxxp', 'http')
    text = text.replace('hXXp', 'http')
    text = text.replace('[:]', ':')
    text = text.replace('[at]', '@')
    text = text.replace('(@)', '@')
    text = re.sub(r'\[/?at\]', '@', text, flags=re.IGNORECASE)
    return text

def defang(text):
    """Defang IOCs for safe sharing"""
    text = text.replace('http://', 'hxxp://')
    text = text.replace('https://', 'hxxps://')
    text = text.replace('.', '[.]')
    text = text.replace('@', '[@]')
    return text

def is_valid_ip(ip):
    """Validate IP address"""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    for part in parts:
        try:
            num = int(part)
            if num < 0 or num > 255:
                return False
        except ValueError:
            return False
    return True

def is_private_ip(ip):
    """Check if IP is private/internal"""
    parts = [int(p) for p in ip.split('.')]
    # 10.0.0.0/8
    if parts[0] == 10:
        return True
    # 172.16.0.0/12
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    # 192.168.0.0/16
    if parts[0] == 192 and parts[1] == 168:
        return True
    # 169.254.0.0/16 (link-local)
    if parts[0] == 169 and parts[1] == 254:
        return True
    return False

def extract_iocs(text, ioc_types=None, include_private=False):
    """Extract IOCs from text"""
    # Refang the text first
    text = refang(text)
    
    results = defaultdict(set)
    
    types_to_extract = ioc_types if ioc_types else PATTERNS.keys()
    
    for ioc_type in types_to_extract:
        if ioc_type not in PATTERNS:
            continue
        
        pattern = PATTERNS[ioc_type]
        matches = pattern.findall(text)
        
        for match in matches:
            # Handle tuple results from some patterns
            if isinstance(match, tuple):
                match = match[0]
            
            match = match.strip()
            
            # Skip empty matches
            if not match:
                continue
            
            # Type-specific validation
            if ioc_type == 'ipv4':
                if not is_valid_ip(match):
                    continue
                if not include_private and is_private_ip(match):
                    continue
                if match in FALSE_POSITIVES.get('ipv4', []):
                    continue
            
            elif ioc_type == 'domain':
                # Filter out file extensions
                if any(match.lower().endswith(ext) for ext in EXCLUDE_TLDS):
                    continue
                if match.lower() in FALSE_POSITIVES.get('domain', []):
                    continue
                # Skip if looks like a version number
                if re.match(r'^\d+\.\d+\.\d+$', match):
                    continue
            
            elif ioc_type == 'email':
                if match.lower() in FALSE_POSITIVES.get('email', []):
                    continue
            
            elif ioc_type == 'url':
                # Clean up URL
                match = match.rstrip('.,;:)]>')
            
            results[ioc_type].add(match)
    
    # Convert sets to sorted lists
    return {k: sorted(list(v)) for k, v in results.items()}

def extract_from_file(filepath, ioc_types=None, include_private=False):
    """Extract IOCs from a file"""
    try:
        with open(filepath, 'r', errors='ignore') as f:
            text = f.read()
        return extract_iocs(text, ioc_types, include_private)
    except Exception as e:
        print(f"[!] Error reading {filepath}: {e}", file=sys.stderr)
        return {}

def merge_results(results_list):
    """Merge multiple result dictionaries"""
    merged = defaultdict(set)
    for results in results_list:
        for ioc_type, iocs in results.items():
            merged[ioc_type].update(iocs)
    return {k: sorted(list(v)) for k, v in merged.items()}

def print_results(results, defanged=False):
    """Print extracted IOCs"""
    total = sum(len(v) for v in results.values())
    
    print(f"\n{'='*60}")
    print(f"Extracted IOCs ({total} total)")
    print('='*60)
    
    for ioc_type in ['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256', 'cve', 'bitcoin']:
        if ioc_type in results and results[ioc_type]:
            print(f"\n[{ioc_type.upper()}] ({len(results[ioc_type])})")
            for ioc in results[ioc_type][:50]:
                if defanged:
                    ioc = defang(ioc)
                print(f"  {ioc}")
            if len(results[ioc_type]) > 50:
                print(f"  ... and {len(results[ioc_type])-50} more")
    
    # Show other types
    other_types = [t for t in results.keys() if t not in ['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256', 'cve', 'bitcoin']]
    for ioc_type in other_types:
        if results[ioc_type]:
            print(f"\n[{ioc_type.upper()}] ({len(results[ioc_type])})")
            for ioc in results[ioc_type][:20]:
                print(f"  {ioc}")

def main():
    parser = argparse.ArgumentParser(
        description="Extract Indicators of Compromise from text or files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
IOC Types:
  ipv4, ipv6, domain, url, email, md5, sha1, sha256, sha512,
  cve, registry_key, file_path_windows, file_path_unix, bitcoin, mac_address

Examples:
  python ioc_extractor.py -f malware_report.txt
  python ioc_extractor.py -t "Check 192.168.1.1 and evil[.]com"
  python ioc_extractor.py -f logs/*.txt --types ipv4,domain
  echo "hxxp://evil[.]com/malware" | python ioc_extractor.py --stdin
        """
    )
    parser.add_argument("-f", "--files", nargs='+', help="Files to analyze")
    parser.add_argument("-t", "--text", help="Text string to analyze")
    parser.add_argument("--stdin", action="store_true", help="Read from stdin")
    parser.add_argument("--types", help="IOC types to extract (comma-separated)")
    parser.add_argument("--include-private", action="store_true", help="Include private/internal IPs")
    parser.add_argument("--defang", action="store_true", help="Defang output IOCs")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    # Parse IOC types
    ioc_types = None
    if args.types:
        ioc_types = [t.strip() for t in args.types.split(',')]
    
    results = {}
    
    # Process text input
    if args.text:
        results = extract_iocs(args.text, ioc_types, args.include_private)
    
    # Process files
    elif args.files:
        all_results = []
        for pattern in args.files:
            path = Path(pattern)
            if '*' in pattern:
                for f in path.parent.glob(path.name):
                    print(f"[*] Processing: {f}", file=sys.stderr)
                    all_results.append(extract_from_file(str(f), ioc_types, args.include_private))
            else:
                print(f"[*] Processing: {pattern}", file=sys.stderr)
                all_results.append(extract_from_file(pattern, ioc_types, args.include_private))
        results = merge_results(all_results)
    
    # Process stdin
    elif args.stdin or not sys.stdin.isatty():
        text = sys.stdin.read()
        results = extract_iocs(text, ioc_types, args.include_private)
    
    else:
        parser.print_help()
        sys.exit(1)
    
    # Output
    if args.json:
        if args.defang:
            # Defang all IOCs
            defanged = {}
            for ioc_type, iocs in results.items():
                defanged[ioc_type] = [defang(ioc) for ioc in iocs]
            results = defanged
        
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
            print(f"[+] Results saved to: {args.output}", file=sys.stderr)
        else:
            print(output)
    else:
        print_results(results, args.defang)
        if args.output:
            with open(args.output, 'w') as f:
                for ioc_type, iocs in results.items():
                    f.write(f"# {ioc_type}\n")
                    for ioc in iocs:
                        if args.defang:
                            ioc = defang(ioc)
                        f.write(f"{ioc}\n")
                    f.write("\n")
            print(f"\n[+] Results saved to: {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
