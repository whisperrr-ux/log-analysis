# Log Analysis Tools

Scripts for parsing and analyzing various log formats.

## Scripts

| Script | Description |
|--------|-------------|
| `windows_evtx_parser.py` | Windows Event Log (EVTX) parser and security event analyzer |
| `auth_log_parser.py` | Linux auth.log analyzer with brute force detection |
| `apache_log_parser.py` | Apache/Nginx access log analyzer with attack detection |
| `syslog_parser.py` | Syslog analyzer with severity/facility filtering |
| `log_timeline.py` | Multi-source log timeline generator |
| `ioc_extractor.py` | Extract IOCs (IPs, domains, hashes, etc.) from any text |

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Windows Event Logs
```bash
python windows_evtx_parser.py Security.evtx
python windows_evtx_parser.py Security.evtx --events 4624,4625 --json
```

### Linux Auth Logs
```bash
python auth_log_parser.py /var/log/auth.log
python auth_log_parser.py /var/log/auth.log --threshold 3
```

### Web Server Logs
```bash
python apache_log_parser.py /var/log/apache2/access.log
python apache_log_parser.py access.log --json
```

### Syslog
```bash
python syslog_parser.py /var/log/syslog
python syslog_parser.py /var/log/messages -s err
```

### Timeline
```bash
python log_timeline.py auth.log syslog apache.log
python log_timeline.py *.log --keywords "error,failed"
```

### IOC Extraction
```bash
python ioc_extractor.py -f malware_report.txt
python ioc_extractor.py -t "Check 192.168.1.1 and evil.com"
echo "hxxp://evil[.]com" | python ioc_extractor.py --stdin
```

## Platform Support

- Windows (native Python)
- WSL
- Linux (all distributions)
