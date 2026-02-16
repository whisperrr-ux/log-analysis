#!/usr/bin/env python3
"""
log_timeline.py - Multi-source log timeline generator

Combines logs from multiple sources into a unified timeline.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
from datetime import datetime
from pathlib import Path

TIMESTAMP_PATTERNS = [
    (re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})'), '%Y-%m-%dT%H:%M:%S'),
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'), '%Y-%m-%d %H:%M:%S'),
    (re.compile(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'), '%b %d %H:%M:%S'),
    (re.compile(r'(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})'), '%d/%b/%Y:%H:%M:%S'),
    (re.compile(r'(\d{10})'), 'epoch'),
]

def extract_timestamp(line, year=None):
    """Extract and parse timestamp from log line"""
    for pattern, fmt in TIMESTAMP_PATTERNS:
        match = pattern.search(line)
        if match:
            ts_str = match.group(1)
            try:
                if fmt == 'epoch':
                    return datetime.fromtimestamp(int(ts_str))
                dt = datetime.strptime(ts_str, fmt)
                if dt.year == 1900 and year:
                    dt = dt.replace(year=year)
                return dt
            except:
                continue
    return None

def parse_log_file(filepath, source_name=None, year=None, max_lines=None):
    """Parse a log file into timeline entries"""
    entries = []
    source = source_name or Path(filepath).name
    
    try:
        with open(filepath, 'r', errors='ignore') as f:
            for i, line in enumerate(f):
                if max_lines and i >= max_lines:
                    break
                
                line = line.strip()
                if not line:
                    continue
                
                ts = extract_timestamp(line, year)
                if ts:
                    entries.append({
                        'timestamp': ts,
                        'source': source,
                        'message': line[:500]
                    })
    except Exception as e:
        print(f"[!] Error reading {filepath}: {e}", file=sys.stderr)
    
    return entries

def create_timeline(log_files, year=None, max_per_file=None):
    """Create unified timeline from multiple log files"""
    all_entries = []
    
    for filepath in log_files:
        print(f"[*] Processing: {filepath}", file=sys.stderr)
        entries = parse_log_file(filepath, year=year, max_lines=max_per_file)
        all_entries.extend(entries)
        print(f"    {len(entries)} entries", file=sys.stderr)
    
    # Sort by timestamp
    all_entries.sort(key=lambda x: x['timestamp'])
    
    return all_entries

def filter_timeline(entries, start=None, end=None, keywords=None):
    """Filter timeline entries"""
    filtered = entries
    
    if start:
        start_dt = datetime.fromisoformat(start)
        filtered = [e for e in filtered if e['timestamp'] >= start_dt]
    
    if end:
        end_dt = datetime.fromisoformat(end)
        filtered = [e for e in filtered if e['timestamp'] <= end_dt]
    
    if keywords:
        keyword_list = [k.lower() for k in keywords.split(',')]
        filtered = [e for e in filtered if any(k in e['message'].lower() for k in keyword_list)]
    
    return filtered

def print_timeline(entries, limit=None):
    """Print timeline"""
    print(f"\n{'='*80}")
    print(f"Timeline ({len(entries)} entries)")
    print('='*80)
    
    display = entries[:limit] if limit else entries
    
    for entry in display:
        ts = entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        src = entry['source'][:15].ljust(15)
        msg = entry['message'][:100]
        print(f"[{ts}] {src} | {msg}")
    
    if limit and len(entries) > limit:
        print(f"\n... and {len(entries) - limit} more entries")

def main():
    parser = argparse.ArgumentParser(description="Multi-source log timeline generator")
    parser.add_argument("logs", nargs='+', help="Log files to combine")
    parser.add_argument("-y", "--year", type=int, help="Year for timestamps without year")
    parser.add_argument("--start", help="Start time (ISO format)")
    parser.add_argument("--end", help="End time (ISO format)")
    parser.add_argument("-k", "--keywords", help="Filter by keywords (comma-separated)")
    parser.add_argument("-n", "--limit", type=int, help="Limit output entries")
    parser.add_argument("--max-per-file", type=int, help="Max lines per file")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    timeline = create_timeline(args.logs, args.year, args.max_per_file)
    timeline = filter_timeline(timeline, args.start, args.end, args.keywords)
    
    print(f"[*] Timeline: {len(timeline)} entries", file=sys.stderr)
    
    if args.json:
        output = json.dumps([
            {**e, 'timestamp': e['timestamp'].isoformat()}
            for e in timeline
        ], indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_timeline(timeline, args.limit)
        if args.output:
            with open(args.output, 'w') as f:
                for e in timeline:
                    f.write(f"{e['timestamp'].isoformat()}|{e['source']}|{e['message']}\n")
            print(f"\n[+] Saved to: {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
