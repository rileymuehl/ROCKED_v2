# ROCKED v2.0 Tools Integration Guide

## Quick Start

### 1. Module Imports

```python
from tools.sqli_scanner import SQLiScanner
from tools.web_fingerprint import WebFingerprinter
from tools.enumerator import Enumerator
from tools.vuln_lookup import VulnLookup
```

### 2. Initialize Tools

```python
sqli_scanner = SQLiScanner()
fingerprinter = WebFingerprinter()
enumerator = Enumerator()
vuln_lookup = VulnLookup()
```

### 3. Run Scans with Logging

```python
def log_callback(message, level='info'):
    # Handle logging (send to WebSocket, file, etc.)
    print(f"[{level.upper()}] {message}")

results = sqli_scanner.scan(
    url="http://target.com/page.php?id=1",
    log_callback=log_callback
)
```

---

## Flask Integration Example

### Setup in app.py

```python
from flask import Flask
from flask_socketio import SocketIO, emit
from tools.sqli_scanner import SQLiScanner
from tools.web_fingerprint import WebFingerprinter
from tools.enumerator import Enumerator
from tools.vuln_lookup import VulnLookup

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize tools
sqli_scanner = SQLiScanner()
fingerprinter = WebFingerprinter()
enumerator = Enumerator()
vuln_lookup = VulnLookup()

def emit_log(message, level='info', room=None):
    """Emit log via WebSocket."""
    socketio.emit('log', {
        'message': message,
        'level': level,
        'timestamp': datetime.now().isoformat()
    }, room=room)
```

### API Routes

#### SQL Injection Scan

```python
@app.route('/api/scan/sqli', methods=['POST'])
def scan_sqli():
    data = request.json
    url = data.get('url')
    methods = data.get('methods', {})

    def run_scan():
        emit_log(f"Starting SQLi scan on {url}", 'info')
        results = sqli_scanner.scan(url, methods,
            lambda msg, lvl: emit_log(msg, lvl))
        socketio.emit('scan_complete', {
            'type': 'sqli',
            'results': results
        })

    thread = threading.Thread(target=run_scan)
    thread.start()
    return jsonify({'status': 'started'})
```

#### Web Fingerprinting Scan

```python
@app.route('/api/scan/fingerprint', methods=['POST'])
def scan_fingerprint():
    data = request.json
    url = data.get('url')

    def run_scan():
        emit_log(f"Fingerprinting {url}", 'info')
        results = fingerprinter.scan(url,
            log_callback=lambda msg, lvl: emit_log(msg, lvl))
        socketio.emit('scan_complete', {
            'type': 'fingerprint',
            'results': results
        })

    thread = threading.Thread(target=run_scan)
    thread.start()
    return jsonify({'status': 'started'})
```

#### Enumeration Scan

```python
@app.route('/api/scan/enumerate', methods=['POST'])
def scan_enumerate():
    data = request.json
    target = data.get('target')
    scan_type = data.get('scan_type', 'all')
    options = data.get('options', {})

    def run_scan():
        emit_log(f"Starting enumeration on {target}", 'info')
        results = enumerator.scan(target, scan_type, options,
            lambda msg, lvl: emit_log(msg, lvl))
        socketio.emit('scan_complete', {
            'type': 'enum',
            'results': results
        })

    thread = threading.Thread(target=run_scan)
    thread.start()
    return jsonify({'status': 'started'})
```

#### Vulnerability Lookup

```python
@app.route('/api/scan/vulnerabilities', methods=['POST'])
def scan_vulnerabilities():
    data = request.json
    target = data.get('target')
    technologies = data.get('technologies', [])

    def run_scan():
        emit_log(f"Looking up vulnerabilities for {len(technologies)} technologies", 'info')
        results = vuln_lookup.scan(target, technologies,
            lambda msg, lvl: emit_log(msg, lvl))
        socketio.emit('scan_complete', {
            'type': 'vuln',
            'results': results
        })

    thread = threading.Thread(target=run_scan)
    thread.start()
    return jsonify({'status': 'started'})
```

---

## Integrated Workflow Example

### Full Reconnaissance

```python
def full_recon(target_url):
    """Perform complete reconnaissance."""

    all_results = {}

    # Step 1: Fingerprint
    print("Step 1: Fingerprinting...")
    fp_results = fingerprinter.scan(target_url,
        log_callback=print_log)
    all_results['fingerprint'] = fp_results

    # Step 2: Enumerate
    print("Step 2: Enumerating...")
    enum_results = enumerator.scan(target_url, 'all',
        log_callback=print_log)
    all_results['enumeration'] = enum_results

    # Step 3: Check Vulnerabilities
    print("Step 3: Checking vulnerabilities...")
    techs = fp_results.get('technologies', [])
    vuln_results = vuln_lookup.scan(target_url, techs,
        log_callback=print_log)
    all_results['vulnerabilities'] = vuln_results

    # Step 4: Test SQLi on enumerated parameters
    print("Step 4: Testing for SQLi...")
    sqli_results = []
    for endpoint in enum_results.get('directories', []):
        if '?' in endpoint.get('url', ''):
            result = sqli_scanner.scan(endpoint['url'],
                log_callback=print_log)
            sqli_results.append(result)
    all_results['sqli'] = sqli_results

    return all_results

# Usage
results = full_recon("http://target.com")
print(json.dumps(results, indent=2, default=str))
```

---

## WebSocket Client Integration

### JavaScript Integration

```javascript
// Connect to WebSocket
const socket = io();

// Listen for logs
socket.on('log', function(data) {
    console.log(`[${data.level}] ${data.message}`);
    addLogToUI(data);
});

// Listen for scan completion
socket.on('scan_complete', function(data) {
    console.log(`Scan completed: ${data.type}`);
    displayResults(data.results);
});

// Trigger SQL Injection Scan
function startSQLiScan(url) {
    fetch('/api/scan/sqli', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
            url: url,
            methods: {
                error_based: true,
                boolean_based: true,
                time_based: true,
                union_based: true
            }
        })
    });
}

// Trigger Fingerprinting
function startFingerprint(url) {
    fetch('/api/scan/fingerprint', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({url: url})
    });
}
```

---

## Configuration Options

### SQLiScanner Options

```python
scanner.scan(
    url="http://target.com/search.php?q=test",
    methods={
        'error_based': True,      # Enable error-based detection
        'boolean_based': True,    # Enable boolean-based detection
        'time_based': True,       # Enable time-based detection
        'union_based': True       # Enable union-based detection
    }
)
```

### WebFingerprinter Options

```python
fingerprinter.scan(
    url="http://target.com",
    options={
        'check_headers': True,
        'check_cookies': True,
        'detect_cms': True,
        'detect_frameworks': True
    }
)
```

### Enumerator Options

```python
enumerator.scan(
    target="example.com",
    scan_type='all',  # 'directory', 'subdomain', 'port', 'all'
    options={
        'wordlist_size': 'small',    # 'small', 'medium', 'large'
        'threads': 10,               # Number of worker threads
        'timeout': 5,                # Connection timeout in seconds
        'dns_resolution': True       # Enable DNS resolution
    }
)
```

### VulnLookup Options

```python
vuln_lookup.scan(
    target="http://example.com",
    technologies=[
        'Apache 2.4.41',
        'PHP 7.4',
        'WordPress 5.8'
    ]
)
```

---

## Error Handling

All modules include comprehensive error handling:

```python
try:
    results = scanner.scan(url, log_callback=log_callback)

    if 'error' in results:
        print(f"Scan error: {results['error']}")
    else:
        print(f"Vulnerabilities: {len(results['vulnerabilities'])}")

except Exception as e:
    print(f"Exception: {str(e)}")
```

---

## Performance Considerations

### SQLiScanner
- Average: 30-60 seconds per parameter
- Faster with fewer detection methods
- Time-based tests take longest

### WebFingerprinter
- Average: 5-10 seconds
- Depends on target response time
- No concurrency (intentional for safety)

### Enumerator
- Directory scan: 2-5 minutes (100+ directories)
- Subdomain scan: Highly variable (DNS dependent)
- Port scan: 1-3 minutes (50+ ports)
- Configurable threads for speedup/safety tradeoff

### VulnLookup
- Average: 1-5 seconds per technology
- NVD API rate limited (minimal impact with small lists)
- Local database queries are instant

---

## Logging Levels

All modules use standard logging levels:

- `debug`: Detailed diagnostic information
- `info`: General informational messages
- `warning`: Warning messages for suspicious findings
- `critical`: Critical security findings

---

## Saving Results

### To JSON File

```python
import json
from datetime import datetime

results = scanner.scan(url)

with open(f"scan_results_{datetime.now().isoformat()}.json", 'w') as f:
    json.dump(results, f, indent=2, default=str)
```

### To Database

```python
import sqlite3

conn = sqlite3.connect('rocked_results.db')
cursor = conn.cursor()

cursor.execute('''
    INSERT INTO scan_results (target, type, results, timestamp)
    VALUES (?, ?, ?, ?)
''', (target, scan_type, json.dumps(results), datetime.now().isoformat()))

conn.commit()
conn.close()
```

---

## Testing

Run the test suite:

```bash
cd /path/to/ROCKED_v2
python3 tools/test_modules.py
```

The test suite demonstrates:
1. SQLi scanner on vulnerable test site
2. Fingerprinting on real-world sites
3. Port enumeration
4. Vulnerability lookup
5. Integrated workflow

---

## Troubleshooting

### Connection Timeouts
- Increase timeout values in options
- Check target availability
- Verify network connectivity

### No Results Found
- Verify target URL/domain is valid
- Check if target is blocking scanners
- Try different wordlists/methods

### NVD API Errors
- Check internet connectivity
- Verify API is accessible (services.nvd.nist.gov)
- API may be rate-limited temporarily

### False Positives
- Review evidence in results
- Verify with manual testing
- Check for WAF blocking

---

## Best Practices

1. **Always get authorization** before scanning
2. **Use threading carefully** to avoid DOS
3. **Cache results** to reduce redundant requests
4. **Handle errors gracefully** in production
5. **Log all activities** for audit trails
6. **Rate limit** requests to avoid blocking
7. **Verify findings** before reporting
8. **Clean up resources** (close sockets, connections)

---

## License

For authorized security testing only.
Respect all laws and regulations in your jurisdiction.
