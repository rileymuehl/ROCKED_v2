# ROCKED v2.0 Tools Module Index

## Quick Reference

All tool modules are located in: `/sessions/intelligent-fervent-fermi/mnt/outputs/ROCKED_v2/tools/`

### Module Quick Links

| Module | File | Size | Lines | Purpose |
|--------|------|------|-------|---------|
| SQL Injection Scanner | `sqli_scanner.py` | 16 KB | 434 | Detect SQL injection vulnerabilities |
| Web Fingerprinter | `web_fingerprint.py` | 16 KB | 494 | Identify web technologies and configurations |
| Enumerator | `enumerator.py` | 16 KB | 436 | Enumerate directories, subdomains, ports |
| Vulnerability Lookup | `vuln_lookup.py` | 16 KB | 462 | Query CVE database and NVD API |

---

## Module Descriptions

### 1. SQL Injection Scanner (`sqli_scanner.py`)

Comprehensive SQL injection detection with multiple techniques.

**Class**: `SQLiScanner`

**Key Methods**:
- `scan(url, methods, log_callback)` - Main scanning function

**Detection Methods**:
- Error-based SQLi (14 payloads)
- Boolean-based SQLi (6 condition pairs)
- Time-based blind SQLi (8 payloads)
- Union-based SQLi (10 payloads)

**Quick Usage**:
```python
from tools.sqli_scanner import SQLiScanner
scanner = SQLiScanner()
results = scanner.scan("http://target.com/page.php?id=1")
```

---

### 2. Web Fingerprinter (`web_fingerprint.py`)

Identifies web technologies, CMS, frameworks, servers, and WAF.

**Class**: `WebFingerprinter`

**Key Methods**:
- `scan(url, options, log_callback)` - Main fingerprinting function

**Detection Capabilities**:
- Servers: Apache, Nginx, IIS, LiteSpeed, Tomcat
- CMS: WordPress, Drupal, Joomla, Magento, Shopify
- Frameworks: Laravel, Django, Rails, Spring, Express, Flask, ASP.NET, PHP
- WAF: CloudFlare, ModSecurity, AWS WAF, Akamai, Imperva, Sucuri, Wordfence
- JavaScript: React, Vue, Angular, jQuery, Bootstrap
- Libraries: jQuery, Bootstrap, Font Awesome, D3.js, etc.

**Quick Usage**:
```python
from tools.web_fingerprint import WebFingerprinter
fingerprinter = WebFingerprinter()
results = fingerprinter.scan("http://target.com")
```

---

### 3. Enumerator (`enumerator.py`)

Multi-purpose enumeration for directories, files, subdomains, and ports.

**Class**: `Enumerator`

**Key Methods**:
- `scan(target, scan_type, options, log_callback)` - Main enumeration function

**Enumeration Types**:
- Directories (100+ common paths)
- Files (30+ common files)
- Subdomains (50+ common subdomains)
- Ports (50+ common ports)

**Scan Types**:
- `'directory'` - Directory enumeration only
- `'subdomain'` - Subdomain discovery only
- `'port'` - Port scanning only
- `'all'` - Full enumeration

**Quick Usage**:
```python
from tools.enumerator import Enumerator
enumerator = Enumerator()
results = enumerator.scan("example.com", scan_type='all')
```

---

### 4. Vulnerability Lookup (`vuln_lookup.py`)

CVE and vulnerability database lookup with NVD API integration.

**Class**: `VulnLookup`

**Key Methods**:
- `scan(target, technologies, log_callback)` - Vulnerability lookup function
- `add_vulnerability()` - Add custom vulnerability to database

**Features**:
- NVD API integration
- SQLite local database
- CVSS score-based severity
- Version compatibility matching
- Batch lookups
- Product normalization

**Quick Usage**:
```python
from tools.vuln_lookup import VulnLookup
lookup = VulnLookup()
results = lookup.scan("target.com", ["Apache 2.4.41", "PHP 7.4"])
```

---

## Documentation Files

### 1. `tools/README.md` (5.8 KB)
Comprehensive module documentation:
- Module overview and architecture
- Feature lists
- Usage examples for each module
- Response format documentation
- Payload and signature lists
- Configuration options
- Performance notes

### 2. `TOOLS_INTEGRATION_GUIDE.md` (11 KB)
Complete integration documentation:
- Quick start guide
- Flask integration examples
- API route implementations
- WebSocket integration
- JavaScript client examples
- Configuration reference
- Error handling patterns
- Performance considerations
- Best practices

### 3. `TOOLS_CREATION_SUMMARY.md` (10 KB)
Detailed creation and verification documentation:
- Files created overview
- Architecture and design patterns
- Flask integration points
- Performance metrics
- Verification checklist
- File structure
- Dependencies list

### 4. `tools/test_modules.py` (281 lines)
Test suite with examples:
- `test_sqli_scanner()` - SQL injection testing
- `test_web_fingerprinter()` - Technology fingerprinting
- `test_enumerator()` - Directory/port enumeration
- `test_vuln_lookup()` - Vulnerability lookup
- `test_integration()` - Integrated workflow

---

## Integration with Flask

All modules integrate seamlessly with the Flask application in `app.py`:

```python
# In app.py
from tools.sqli_scanner import SQLiScanner
from tools.web_fingerprint import WebFingerprinter
from tools.enumerator import Enumerator
from tools.vuln_lookup import VulnLookup

# Initialize tools
sqli_scanner = SQLiScanner()
fingerprinter = WebFingerprinter()
enumerator = Enumerator()
vuln_lookup = VulnLookup()

# Use in routes
@app.route('/api/scan/sqli', methods=['POST'])
def scan_sqli():
    results = sqli_scanner.scan(url, log_callback=emit_log)
    return jsonify(results)
```

---

## Logging Pattern

All modules support real-time logging via callback:

```python
def my_log_callback(message, level='info'):
    """Levels: debug, info, warning, critical, error"""
    print(f"[{level.upper()}] {message}")

# Use with any module
results = scanner.scan(target, log_callback=my_log_callback)

# Or with Flask/SocketIO
def socketio_log(message, level='info'):
    socketio.emit('log', {'message': message, 'level': level})

results = scanner.scan(target, log_callback=socketio_log)
```

---

## Error Handling

All modules include comprehensive error handling:

```python
try:
    results = scanner.scan(url)
    
    if 'error' in results:
        print(f"Scan error: {results['error']}")
    else:
        # Process results
        pass
        
except Exception as e:
    print(f"Exception: {str(e)}")
```

---

## Configuration Examples

### SQLiScanner
```python
results = scanner.scan(
    url="http://target.com/page.php?id=1",
    methods={
        'error_based': True,
        'boolean_based': True,
        'time_based': True,
        'union_based': True
    }
)
```

### WebFingerprinter
```python
results = fingerprinter.scan(
    url="http://target.com",
    options={
        'check_headers': True,
        'check_cookies': True
    }
)
```

### Enumerator
```python
results = enumerator.scan(
    target="example.com",
    scan_type='all',
    options={
        'threads': 10,
        'timeout': 5,
        'dns_resolution': True
    }
)
```

### VulnLookup
```python
results = vuln_lookup.scan(
    target="target.com",
    technologies=[
        'Apache 2.4.41',
        'PHP 7.4',
        'WordPress 5.8'
    ]
)
```

---

## Performance Metrics

| Module | Time | Details |
|--------|------|---------|
| SQLiScanner | 30-60s | Per parameter, depends on detection methods |
| WebFingerprinter | 5-10s | Basic fingerprinting |
| Enumerator | 2-10m | Highly variable, configurable threads |
| VulnLookup | 1-5s | Per technology, NVD API dependent |

---

## Dependencies

### External Libraries
```
requests>=2.28.0
```

### Python Standard Library
- urllib.parse
- socket
- threading
- concurrent.futures
- time
- json
- re
- sqlite3
- hashlib
- datetime

### Optional (Flask Integration)
```
Flask>=2.0.0
Flask-SocketIO>=5.1.0
```

---

## Verification Status

All modules have been:
- ✓ Created and compiled
- ✓ Imported successfully
- ✓ Instantiated properly
- ✓ Verified to have required methods
- ✓ Tested for basic functionality
- ✓ Documented comprehensively

---

## File Structure

```
/sessions/intelligent-fervent-fermi/mnt/outputs/ROCKED_v2/
├── tools/
│   ├── sqli_scanner.py (434 lines)
│   ├── web_fingerprint.py (494 lines)
│   ├── enumerator.py (436 lines)
│   ├── vuln_lookup.py (462 lines)
│   ├── test_modules.py (281 lines)
│   ├── README.md (comprehensive docs)
│   └── (other existing modules)
├── TOOLS_INTEGRATION_GUIDE.md
├── TOOLS_CREATION_SUMMARY.md
├── TOOLS_INDEX.md (this file)
└── app.py (compatible with new modules)
```

---

## Getting Started

### 1. Read Documentation
Start with `tools/README.md` for module overview

### 2. Review Integration Guide
See `TOOLS_INTEGRATION_GUIDE.md` for Flask integration

### 3. Run Test Suite
```bash
python3 tools/test_modules.py
```

### 4. Integrate with Flask
Use examples from `TOOLS_INTEGRATION_GUIDE.md` in `app.py`

### 5. Deploy
Copy tools directory and use modules in your application

---

## Support

For questions about:
- **Module details**: See `tools/README.md`
- **Flask integration**: See `TOOLS_INTEGRATION_GUIDE.md`
- **Implementation**: See `TOOLS_CREATION_SUMMARY.md`
- **Testing**: See `tools/test_modules.py`

---

## Notes

- All modules are Python 3.6+ compatible
- Designed for standalone or integrated usage
- Production-ready code with error handling
- Well-documented payloads and signatures
- Real-time logging support
- Flask/SocketIO integration ready

---

**Created**: January 31, 2026
**Version**: 2.0.0
**Status**: Complete and Verified
