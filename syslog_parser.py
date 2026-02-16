#!/usr/bin/env python3
"""
syslog_parser.py - Syslog analyzer with severity filtering

Parses syslog files and filters by facility, severity, and keywords.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
import gzip
from collections import defaultdict
from datetime import datetime

FACILITIES = {
    0: 'kern', 1: 'user', 2: 'mail', 3: 'daemon', 4: 'auth', 5: 'syslog',
    6: 'lpr', 7: 'news', 8: 'uucp', 9: 'cron', 10: 'authpriv', 11: 'ftp',
    16: 'local0', 17: 'local1', 18: 'local2', 19: 'local3',
    20: 'local4', 21: 'local5', 22: 'local6', 23: 'local7'
}

SEVERITIES = {
    0: 'emerg', 1: 'alert', 2: 'crit', 3: 'err',
    4: 'warning', 5: 'notice', 6: 'info', 7: 'debug'
}

SYSLOG_PATTERN = re.compile(
    r'^(?:<(\d+)>)?(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$'
)

def parse_priority(pri):
    """Parse syslog priority into facility and severity"""
    if pri is None:
        return None, None
    pri = int(pri)
    facility = pri >> 3
    severity = pri & 7
    return FACILITIES.get(facility, str(facility)), SEVERITIES.get(severity, str(severity))

def parse_syslog_line(line, year=None):
    """Parse a syslog line"""
    match = SYSLOG_PATTERN.match(line.strip())
    if not match:
        return None
    
    priority, timestamp, host, program, pid, message = match.groups()
    facility, severity = parse_priority(priority)
    
    # Parse timestamp
    if year is None:
        year = datetime.now().year
    try:
        ts = datetime.strptime(f"{year} {timestamp}", "%Y %b %d %H:%M:%S")
    except:
        ts = None
    
    return {
        'timestamp': ts.isoformat() if ts else timestamp,
        'host': host,
        'program': program.strip(),
        'pid': pid,
        'facility': facility,
        'severity': severity,
        'message': message
    }

def analyze_syslog(filepath, filters=None, max_lines=None):
    """Analyze syslog file"""
    entries = []
    stats = {
        'total': 0,
        'by_severity': defaultdict(int),
        'by_facility': defaultdict(int),
        'by_program': defaultdict(int),
        'by_host': defaultdict(int)
    }
    
    filters = filters or {}
    
    opener = gzip.open if filepath.endswith('.gz') else open
    
    try:
        with opener(filepath, 'rt', errors='ignore') as f:
            for i, line in enumerate(f):
                if max_lines and i >= max_lines:
                    break
                
                entry = parse_syslog_line(line)
                if not entry:
                    continue
                
                stats['total'] += 1
                if entry['severity']:
                    stats['by_severity'][entry['severity']] += 1
                if entry['facility']:
                    stats['by_facility'][entry['facility']] += 1
                stats['by_program'][entry['program']] += 1
                stats['by_host'][entry['host']] += 1
                
                # Apply filters
                if filters.get('severity'):
                    sev_levels = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
                    max_sev = filters['severity']
                    if entry['severity'] not in sev_levels[:sev_levels.index(max_sev)+1]:
                        continue
                
                if filters.get('facility') and entry['facility'] != filters['facility']:
                    continue
                
                if filters.get('program') and filters['program'].lower() not in entry['program'].lower():
                    continue
                
                if filters.get('keyword') and filters['keyword'].lower() not in entry['message'].lower():
                    continue
                
                entries.append(entry)
                
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
    
    stats['by_severity'] = dict(stats['by_severity'])
    stats['by_facility'] = dict(stats['by_facility'])
    stats['by_program'] = dict(sorted(stats['by_program'].items(), key=lambda x: x[1], reverse=True)[:20])
    stats['by_host'] = dict(stats['by_host'])
    
    return entries, stats

def print_results(entries, stats, limit=50):
    print(f"\n{'='*60}")
    print(f"Syslog Analysis ({stats['total']} total entries)")
    print('='*60)
    
    print(f"\n[By Severity]")
    for sev in ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']:
        if sev in stats['by_severity']:
            print(f"  {sev}: {stats['by_severity'][sev]}")
    
    print(f"\n[Top Programs]")
    for prog, count in list(stats['by_program'].items())[:10]:
        print(f"  {prog}: {count}")
    
    print(f"\n[Filtered Entries] ({len(entries)})")
    for e in entries[:limit]:
        sev = f"[{e['severity']}]".ljust(10) if e['severity'] else ''
        print(f"  {e['timestamp']} {sev}{e['program']}: {e['message'][:80]}")
    
    if len(entries) > limit:
        print(f"  ... and {len(entries) - limit} more")

def main():
    parser = argparse.ArgumentParser(description="Syslog analyzer")
    parser.add_argument("logfile", help="Syslog file to analyze")
    parser.add_argument("-s", "--severity", choices=['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'],
                       help="Maximum severity level to include")
    parser.add_argument("-f", "--facility", help="Filter by facility")
    parser.add_argument("-p", "--program", help="Filter by program")
    parser.add_argument("-k", "--keyword", help="Filter by keyword")
    parser.add_argument("-y", "--year", type=int, help="Year for timestamps")
    parser.add_argument("--max", type=int, help="Max lines to process")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    filters = {
        'severity': args.severity,
        'facility': args.facility,
        'program': args.program,
        'keyword': args.keyword
    }
    
    print(f"[*] Analyzing: {args.logfile}", file=sys.stderr)
    entries, stats = analyze_syslog(args.logfile, filters, args.max)
    
    if args.json:
        output = json.dumps({'stats': stats, 'entries': entries}, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print_results(entries, stats)

if __name__ == "__main__":
    main()
