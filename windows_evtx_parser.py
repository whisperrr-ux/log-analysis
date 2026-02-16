#!/usr/bin/env python3
"""
windows_evtx_parser.py - Windows Event Log parser and analyzer

Parses Windows EVTX files and extracts security-relevant events.
Focuses on logon events, process creation, and other security indicators.

Author: ByteCreeper
Requirements: python-evtx (pip install python-evtx)

Note: For live Windows event log access, use wevtutil or PowerShell.
"""

import argparse
import sys
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from collections import defaultdict

try:
    import Evtx.Evtx as evtx
    import Evtx.Views as e_views
    EVTX_AVAILABLE = True
except ImportError:
    EVTX_AVAILABLE = False

# Important Security Event IDs
SECURITY_EVENTS = {
    # Logon Events
    4624: "Successful Logon",
    4625: "Failed Logon",
    4634: "Logoff",
    4647: "User-Initiated Logoff",
    4648: "Explicit Credentials Logon",
    4672: "Special Privileges Assigned",
    
    # Account Management
    4720: "User Account Created",
    4722: "User Account Enabled",
    4723: "Password Change Attempt",
    4724: "Password Reset Attempt",
    4725: "User Account Disabled",
    4726: "User Account Deleted",
    4728: "Member Added to Security Group",
    4732: "Member Added to Local Group",
    4756: "Member Added to Universal Group",
    
    # Process Events
    4688: "Process Creation",
    4689: "Process Exit",
    
    # Object Access
    4663: "Object Access Attempt",
    4670: "Permissions Changed",
    
    # Policy Changes
    4719: "System Audit Policy Changed",
    4739: "Domain Policy Changed",
    
    # System Events
    1102: "Audit Log Cleared",
    4616: "System Time Changed",
    4697: "Service Installed",
    
    # Scheduled Tasks
    4698: "Scheduled Task Created",
    4699: "Scheduled Task Deleted",
    4700: "Scheduled Task Enabled",
    4701: "Scheduled Task Disabled",
    4702: "Scheduled Task Updated",
}

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive",
    "11": "CachedInteractive",
}

def parse_evtx_file(filepath, event_ids=None, max_events=None):
    """Parse EVTX file and extract events"""
    if not EVTX_AVAILABLE:
        print("[!] python-evtx required: pip install python-evtx", file=sys.stderr)
        return []
    
    events = []
    
    try:
        with evtx.Evtx(filepath) as log:
            for i, record in enumerate(log.records()):
                if max_events and i >= max_events:
                    break
                
                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)
                    
                    # Extract basic info
                    ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
                    
                    system = root.find('e:System', ns)
                    if system is None:
                        continue
                    
                    event_id_elem = system.find('e:EventID', ns)
                    event_id = int(event_id_elem.text) if event_id_elem is not None else 0
                    
                    # Filter by event ID if specified
                    if event_ids and event_id not in event_ids:
                        continue
                    
                    time_elem = system.find('e:TimeCreated', ns)
                    timestamp = time_elem.get('SystemTime') if time_elem is not None else None
                    
                    computer_elem = system.find('e:Computer', ns)
                    computer = computer_elem.text if computer_elem is not None else None
                    
                    # Extract event data
                    event_data = {}
                    data_elem = root.find('e:EventData', ns)
                    if data_elem is not None:
                        for data in data_elem.findall('e:Data', ns):
                            name = data.get('Name', 'unnamed')
                            event_data[name] = data.text
                    
                    event = {
                        'event_id': event_id,
                        'timestamp': timestamp,
                        'computer': computer,
                        'description': SECURITY_EVENTS.get(event_id, 'Unknown'),
                        'data': event_data
                    }
                    
                    # Enrich specific events
                    if event_id == 4624 or event_id == 4625:
                        logon_type = event_data.get('LogonType', '')
                        event['logon_type'] = LOGON_TYPES.get(logon_type, logon_type)
                        event['username'] = event_data.get('TargetUserName')
                        event['domain'] = event_data.get('TargetDomainName')
                        event['source_ip'] = event_data.get('IpAddress')
                        event['workstation'] = event_data.get('WorkstationName')
                    
                    elif event_id == 4688:
                        event['process'] = event_data.get('NewProcessName')
                        event['command_line'] = event_data.get('CommandLine')
                        event['parent_process'] = event_data.get('ParentProcessName')
                        event['username'] = event_data.get('SubjectUserName')
                    
                    events.append(event)
                    
                except Exception as e:
                    continue
                    
    except Exception as e:
        print(f"[!] Error parsing EVTX: {e}", file=sys.stderr)
    
    return events

def parse_exported_xml(filepath, event_ids=None, max_events=None):
    """Parse exported Windows Event Log XML"""
    events = []
    
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        
        ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        for i, event_elem in enumerate(root.findall('.//e:Event', ns)):
            if max_events and i >= max_events:
                break
            
            try:
                system = event_elem.find('e:System', ns)
                event_id = int(system.find('e:EventID', ns).text)
                
                if event_ids and event_id not in event_ids:
                    continue
                
                timestamp = system.find('e:TimeCreated', ns).get('SystemTime')
                computer = system.find('e:Computer', ns).text
                
                event_data = {}
                data_elem = event_elem.find('e:EventData', ns)
                if data_elem is not None:
                    for data in data_elem.findall('e:Data', ns):
                        name = data.get('Name', 'unnamed')
                        event_data[name] = data.text
                
                events.append({
                    'event_id': event_id,
                    'timestamp': timestamp,
                    'computer': computer,
                    'description': SECURITY_EVENTS.get(event_id, 'Unknown'),
                    'data': event_data
                })
            except:
                continue
                
    except Exception as e:
        print(f"[!] Error parsing XML: {e}", file=sys.stderr)
    
    return events

def analyze_events(events):
    """Analyze events and generate statistics"""
    stats = {
        'total_events': len(events),
        'event_counts': defaultdict(int),
        'failed_logons': [],
        'successful_logons': [],
        'account_changes': [],
        'process_creation': [],
        'suspicious': []
    }
    
    for event in events:
        eid = event['event_id']
        stats['event_counts'][eid] += 1
        
        # Track failed logons
        if eid == 4625:
            stats['failed_logons'].append({
                'timestamp': event['timestamp'],
                'username': event.get('username'),
                'source_ip': event.get('source_ip'),
                'logon_type': event.get('logon_type')
            })
        
        # Track successful logons
        elif eid == 4624:
            stats['successful_logons'].append({
                'timestamp': event['timestamp'],
                'username': event.get('username'),
                'logon_type': event.get('logon_type'),
                'source_ip': event.get('source_ip')
            })
        
        # Track account changes
        elif eid in [4720, 4722, 4724, 4726, 4728, 4732]:
            stats['account_changes'].append({
                'timestamp': event['timestamp'],
                'event': event['description'],
                'data': event['data']
            })
        
        # Track process creation
        elif eid == 4688:
            proc = {
                'timestamp': event['timestamp'],
                'process': event.get('process'),
                'command_line': event.get('command_line'),
                'user': event.get('username')
            }
            stats['process_creation'].append(proc)
            
            # Check for suspicious processes
            suspicious_patterns = ['powershell', 'cmd.exe', 'wscript', 'cscript', 
                                  'mshta', 'certutil', 'bitsadmin', 'regsvr32']
            if proc['process']:
                proc_lower = proc['process'].lower()
                for pattern in suspicious_patterns:
                    if pattern in proc_lower:
                        stats['suspicious'].append(proc)
                        break
        
        # Suspicious events
        elif eid in [1102, 4616, 4719]:
            stats['suspicious'].append({
                'timestamp': event['timestamp'],
                'event_id': eid,
                'description': event['description'],
                'data': event['data']
            })
    
    return stats

def print_analysis(stats):
    """Print analysis results"""
    print(f"\n{'='*60}")
    print("Windows Event Log Analysis")
    print('='*60)
    
    print(f"\nTotal Events: {stats['total_events']}")
    
    print(f"\n[Event Counts]")
    for eid, count in sorted(stats['event_counts'].items(), key=lambda x: x[1], reverse=True)[:15]:
        desc = SECURITY_EVENTS.get(eid, 'Unknown')
        print(f"  {eid}: {count} ({desc})")
    
    if stats['failed_logons']:
        print(f"\n[Failed Logons] ({len(stats['failed_logons'])})")
        for fl in stats['failed_logons'][:10]:
            print(f"  {fl['timestamp']} - {fl['username']} from {fl['source_ip']} ({fl['logon_type']})")
        if len(stats['failed_logons']) > 10:
            print(f"  ... and {len(stats['failed_logons'])-10} more")
    
    if stats['account_changes']:
        print(f"\n[Account Changes] ({len(stats['account_changes'])})")
        for ac in stats['account_changes'][:10]:
            print(f"  {ac['timestamp']} - {ac['event']}")
    
    if stats['suspicious']:
        print(f"\n[Suspicious Activity] ({len(stats['suspicious'])})")
        for s in stats['suspicious'][:15]:
            if 'process' in s:
                print(f"  {s['timestamp']} - {s['process']} ({s['user']})")
            else:
                print(f"  {s['timestamp']} - Event {s['event_id']}: {s['description']}")

def main():
    parser = argparse.ArgumentParser(
        description="Windows Event Log parser and analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python windows_evtx_parser.py Security.evtx
  python windows_evtx_parser.py Security.evtx --events 4624,4625
  python windows_evtx_parser.py exported.xml --json -o analysis.json
  
To export Windows logs:
  wevtutil epl Security Security.evtx
  wevtutil qe Security /f:xml > security.xml
        """
    )
    parser.add_argument("logfile", help="EVTX or XML log file")
    parser.add_argument("-e", "--events", help="Filter by event IDs (comma-separated)")
    parser.add_argument("--max", type=int, help="Maximum events to process")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("-o", "--output", help="Output file")
    parser.add_argument("--raw", action="store_true", help="Output raw events (no analysis)")
    
    args = parser.parse_args()
    
    # Parse event IDs filter
    event_ids = None
    if args.events:
        event_ids = [int(e.strip()) for e in args.events.split(',')]
    
    # Parse log file
    filepath = args.logfile
    if filepath.lower().endswith('.evtx'):
        if not EVTX_AVAILABLE:
            print("[!] python-evtx required for EVTX files: pip install python-evtx", file=sys.stderr)
            sys.exit(1)
        print(f"[*] Parsing EVTX file: {filepath}", file=sys.stderr)
        events = parse_evtx_file(filepath, event_ids, args.max)
    else:
        print(f"[*] Parsing XML file: {filepath}", file=sys.stderr)
        events = parse_exported_xml(filepath, event_ids, args.max)
    
    print(f"[*] Parsed {len(events)} events", file=sys.stderr)
    
    if args.raw:
        output = json.dumps(events, indent=2, default=str)
    else:
        stats = analyze_events(events)
        
        if args.json:
            # Convert defaultdict for JSON
            stats['event_counts'] = dict(stats['event_counts'])
            output = json.dumps(stats, indent=2, default=str)
        else:
            print_analysis(stats)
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
