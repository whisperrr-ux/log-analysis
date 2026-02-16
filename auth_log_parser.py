#!/usr/bin/env python3
"""
auth_log_parser.py - Linux authentication log analyzer

Parses /var/log/auth.log and /var/log/secure for security events.
Detects failed logins, brute force attempts, and suspicious activity.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
import gzip
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# Patterns for different log formats
PATTERNS = {
    'failed_password': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+)\s+from\s+(\S+)'
    ),
    'accepted_password': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[\d+\]:\s+Accepted (\S+) for (\S+)\s+from\s+(\S+)'
    ),
    'invalid_user': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[\d+\]:\s+Invalid user (\S+)\s+from\s+(\S+)'
    ),
    'connection_closed': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sshd\[\d+\]:\s+Connection closed by\s+(\S+)'
    ),
    'sudo': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sudo:\s+(\S+)\s+:.*COMMAND=(.+)'
    ),
    'sudo_failed': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+sudo:\s+(\S+)\s+:.*authentication failure'
    ),
    'su': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+su\[\d+\]:\s+(Successful|FAILED) su for (\S+) by (\S+)'
    ),
    'session_opened': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(?:sshd|systemd-logind)\[\d+\]:\s+(?:pam_unix.*)?session opened for user (\S+)'
    ),
    'session_closed': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(?:sshd|systemd-logind)\[\d+\]:\s+(?:pam_unix.*)?session closed for user (\S+)'
    ),
}

def open_log_file(filepath):
    """Open log file, handling gzip compression"""
    if filepath.endswith('.gz'):
        return gzip.open(filepath, 'rt', errors='ignore')
    return open(filepath, 'r', errors='ignore')

def parse_timestamp(ts_str, year=None):
    """Parse log timestamp"""
    if year is None:
        year = datetime.now().year
    
    try:
        # Format: "Jan  1 00:00:00" or "Jan 1 00:00:00"
        ts_str = ' '.join(ts_str.split())  # Normalize whitespace
        dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
        return dt.isoformat()
    except:
        return ts_str

def parse_log_file(filepath, year=None):
    """Parse authentication log file"""
    events = []
    
    try:
        with open_log_file(filepath) as f:
            for line in f:
                line = line.strip()
                
                # Try each pattern
                for event_type, pattern in PATTERNS.items():
                    match = pattern.search(line)
                    if match:
                        groups = match.groups()
                        timestamp = parse_timestamp(groups[0], year)
                        
                        event = {
                            'timestamp': timestamp,
                            'host': groups[1],
                            'type': event_type,
                            'raw': line[:200]
                        }
                        
                        # Extract event-specific data
                        if event_type == 'failed_password':
                            event['username'] = groups[2]
                            event['source_ip'] = groups[3]
                        
                        elif event_type == 'accepted_password':
                            event['method'] = groups[2]
                            event['username'] = groups[3]
                            event['source_ip'] = groups[4]
                        
                        elif event_type == 'invalid_user':
                            event['username'] = groups[2]
                            event['source_ip'] = groups[3]
                        
                        elif event_type == 'sudo':
                            event['username'] = groups[2]
                            event['command'] = groups[3]
                        
                        elif event_type == 'sudo_failed':
                            event['username'] = groups[2]
                        
                        elif event_type == 'su':
                            event['success'] = groups[2] == 'Successful'
                            event['target_user'] = groups[3]
                            event['source_user'] = groups[4]
                        
                        elif event_type in ['session_opened', 'session_closed']:
                            event['username'] = groups[2]
                        
                        events.append(event)
                        break
                        
    except Exception as e:
        print(f"[!] Error parsing {filepath}: {e}", file=sys.stderr)
    
    return events

def analyze_events(events, brute_force_threshold=5):
    """Analyze parsed events for security issues"""
    analysis = {
        'total_events': len(events),
        'summary': defaultdict(int),
        'failed_logins': defaultdict(list),
        'successful_logins': [],
        'brute_force_attempts': [],
        'sudo_commands': [],
        'suspicious_activity': []
    }
    
    failed_by_ip = defaultdict(list)
    failed_by_user = defaultdict(list)
    
    for event in events:
        event_type = event['type']
        analysis['summary'][event_type] += 1
        
        if event_type == 'failed_password':
            ip = event.get('source_ip', 'unknown')
            user = event.get('username', 'unknown')
            
            failed_by_ip[ip].append(event)
            failed_by_user[user].append(event)
            
            analysis['failed_logins'][ip].append({
                'timestamp': event['timestamp'],
                'username': user
            })
        
        elif event_type == 'accepted_password':
            analysis['successful_logins'].append({
                'timestamp': event['timestamp'],
                'username': event.get('username'),
                'source_ip': event.get('source_ip'),
                'method': event.get('method')
            })
        
        elif event_type == 'sudo':
            analysis['sudo_commands'].append({
                'timestamp': event['timestamp'],
                'username': event.get('username'),
                'command': event.get('command')
            })
            
            # Check for suspicious sudo commands
            suspicious_cmds = ['rm -rf', 'dd if=', 'mkfs', 'chmod 777', 
                            'curl | sh', 'wget | sh', '/etc/shadow']
            cmd = event.get('command', '').lower()
            for sus in suspicious_cmds:
                if sus in cmd:
                    analysis['suspicious_activity'].append({
                        'type': 'suspicious_sudo',
                        'timestamp': event['timestamp'],
                        'details': event
                    })
                    break
        
        elif event_type == 'invalid_user':
            ip = event.get('source_ip', 'unknown')
            failed_by_ip[ip].append(event)
    
    # Detect brute force attempts
    for ip, attempts in failed_by_ip.items():
        if len(attempts) >= brute_force_threshold:
            usernames = list(set(e.get('username', 'unknown') for e in attempts))
            analysis['brute_force_attempts'].append({
                'source_ip': ip,
                'attempt_count': len(attempts),
                'targeted_users': usernames[:10],
                'first_attempt': attempts[0]['timestamp'],
                'last_attempt': attempts[-1]['timestamp']
            })
    
    # Convert defaultdict for JSON serialization
    analysis['summary'] = dict(analysis['summary'])
    analysis['failed_logins'] = dict(analysis['failed_logins'])
    
    return analysis

def print_analysis(analysis):
    """Print analysis results"""
    print(f"\n{'='*60}")
    print("Authentication Log Analysis")
    print('='*60)
    
    print(f"\nTotal Events: {analysis['total_events']}")
    
    print(f"\n[Event Summary]")
    for event_type, count in sorted(analysis['summary'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {event_type}: {count}")
    
    if analysis['brute_force_attempts']:
        print(f"\n[Potential Brute Force Attacks] ({len(analysis['brute_force_attempts'])})")
        for bf in sorted(analysis['brute_force_attempts'], key=lambda x: x['attempt_count'], reverse=True)[:10]:
            print(f"  {bf['source_ip']}: {bf['attempt_count']} attempts")
            print(f"    Users: {', '.join(bf['targeted_users'][:5])}")
            print(f"    Period: {bf['first_attempt']} to {bf['last_attempt']}")
    
    if analysis['failed_logins']:
        print(f"\n[Top Failed Login Sources]")
        sorted_ips = sorted(analysis['failed_logins'].items(), key=lambda x: len(x[1]), reverse=True)[:10]
        for ip, attempts in sorted_ips:
            print(f"  {ip}: {len(attempts)} failures")
    
    if analysis['successful_logins']:
        print(f"\n[Successful Logins] ({len(analysis['successful_logins'])})")
        for login in analysis['successful_logins'][:15]:
            print(f"  {login['timestamp']} - {login['username']} from {login['source_ip']} ({login.get('method', 'unknown')})")
    
    if analysis['suspicious_activity']:
        print(f"\n[Suspicious Activity] ({len(analysis['suspicious_activity'])})")
        for sus in analysis['suspicious_activity'][:10]:
            print(f"  [{sus['type']}] {sus['timestamp']}")
            if sus['type'] == 'suspicious_sudo':
                print(f"    User: {sus['details'].get('username')}")
                print(f"    Command: {sus['details'].get('command', '')[:100]}")

def main():
    parser = argparse.ArgumentParser(
        description="Linux authentication log analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python auth_log_parser.py /var/log/auth.log
  python auth_log_parser.py /var/log/secure --json
  python auth_log_parser.py auth.log.1.gz --threshold 3
  python auth_log_parser.py /var/log/auth.log* --combine
        """
    )
    parser.add_argument("logfiles", nargs='+', help="Log file(s) to analyze")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="Brute force detection threshold (default: 5)")
    parser.add_argument("-y", "--year", type=int, help="Year for timestamps (default: current)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("-o", "--output", help="Output file")
    parser.add_argument("--raw", action="store_true", help="Output raw parsed events")
    
    args = parser.parse_args()
    
    # Parse all log files
    all_events = []
    for filepath in args.logfiles:
        # Handle glob patterns on Windows
        path = Path(filepath)
        if '*' in filepath:
            for f in path.parent.glob(path.name):
                print(f"[*] Parsing: {f}", file=sys.stderr)
                all_events.extend(parse_log_file(str(f), args.year))
        else:
            print(f"[*] Parsing: {filepath}", file=sys.stderr)
            all_events.extend(parse_log_file(filepath, args.year))
    
    print(f"[*] Total events parsed: {len(all_events)}", file=sys.stderr)
    
    if args.raw:
        output = json.dumps(all_events, indent=2, default=str)
    else:
        analysis = analyze_events(all_events, args.threshold)
        
        if args.json:
            output = json.dumps(analysis, indent=2, default=str)
        else:
            print_analysis(analysis)
            output = None
    
    if output:
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
            print(f"[+] Results saved to: {args.output}", file=sys.stderr)
        else:
            print(output)

if __name__ == "__main__":
    main()
