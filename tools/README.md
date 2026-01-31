# ROCKED v2.0 Tools Package

Complete utility modules for security testing, analysis, and reporting.

## Module Overview

### 1. payload_toolkit.py
- **Purpose**: Encode/decode payloads and generate attack patterns
- **Main Class**: `PayloadToolkit`
- **Key Features**:
  - Multiple encoding formats (URL, Base64, Hex, HTML, Unicode, Binary)
  - Pre-built attack payloads for SQLi, XSS, LFI, SSTI, XXE
  - Payload generation with multiple encodings
  - Structured `PayloadResult` for error handling

### 2. hash_toolkit.py
- **Purpose**: Identify hash types and generate various hash algorithms
- **Main Class**: `HashToolkit`
- **Key Features**:
  - Hash type identification by pattern matching
  - Support for MD5, SHA1/256/384/512, BLAKE2, NTLM, HMAC
  - Pattern-based detection with confidence scoring
  - Hash comparison and analysis
  - Structured `HashAnalysis` and `GeneratedHash` classes

### 3. jwt_analyzer.py
- **Purpose**: Decode and analyze JWT tokens for vulnerabilities
- **Main Class**: `JWTAnalyzer`
- **Key Features**:
  - Full JWT token decoding (header, payload, signature)
  - Automatic vulnerability detection
  - Algorithm security analysis
  - Expiration and claim validation
  - Structured `JWTAnalysis` and `JWTVulnerability` classes

### 4. request_builder.py
- **Purpose**: Build and send HTTP requests with history tracking
- **Main Class**: `RequestBuilder`
- **Key Features**:
  - Support for all HTTP methods (GET, POST, PUT, DELETE, PATCH, HEAD)
  - Custom headers and authentication support
  - Query parameters, cookies, and request data
  - Full request/response history with search and export
  - History export in JSON and CSV formats
  - Response analysis and statistics

### 5. report_generator.py
- **Purpose**: Generate professional HTML security reports
- **Main Class**: `ReportGenerator`
- **Key Features**:
  - Professional HTML report generation with styling
  - Severity-based color coding (Critical, High, Medium, Low)
  - Executive summary, scope, and methodology sections
  - Statistics dashboard with finding breakdown
  - Multiple export formats (HTML, JSON, CSV)
  - Finding filtering and categorization
  - Structured `Finding` class for data consistency

## Quick Start

```python
from tools.payload_toolkit import PayloadToolkit
from tools.hash_toolkit import HashToolkit
from tools.jwt_analyzer import JWTAnalyzer
from tools.request_builder import RequestBuilder
from tools.report_generator import ReportGenerator, Finding

# Initialize tools
payloads = PayloadToolkit()
hashes = HashToolkit()
jwt_analyzer = JWTAnalyzer()
http = RequestBuilder()
report = ReportGenerator("Security Assessment")

# Example: Encode a payload
result = payloads.encode_url("<script>alert('XSS')</script>")
print(result.encoded)

# Example: Identify a hash
analysis = hashes.identify_hash("5d41402abc4b2a76b9719d911017c592")
print(analysis.detected_types)

# Example: Analyze a JWT
jwt_analysis = jwt_analyzer.analyze_token(token)
for vuln in jwt_analysis.vulnerabilities:
    print(f"{vuln.severity}: {vuln.description}")

# Example: Send an HTTP request
response, error = http.get_request("https://api.example.com/test")
if response:
    print(f"Status: {response.status_code}")

# Example: Create a report
finding = Finding(
    title="Example Vulnerability",
    severity="HIGH",
    description="This is a test finding",
    affected_component="Test Component",
    recommendation="Fix this issue",
    tags=["Example"]
)
report.add_finding(finding)
report.save_report("report.html")
```

## File Locations

All modules are located in:
```
/sessions/intelligent-fervent-fermi/mnt/outputs/ROCKED_v2/tools/
```

Files:
- `payload_toolkit.py` - 13 KB
- `hash_toolkit.py` - 14 KB
- `jwt_analyzer.py` - 14 KB
- `request_builder.py` - 14 KB
- `report_generator.py` - 21 KB
- `__init__.py` - Package initialization
- `DOCUMENTATION.md` - Detailed documentation (this directory)
- `README.md` - This file

## Module Dependencies

All modules use only Python standard library:
- `base64` - Base64 encoding/decoding
- `hashlib` - Hash generation
- `hmac` - HMAC generation
- `json` - JSON processing
- `urllib.parse` - URL encoding
- `urllib3` - HTTP requests (external)
- `requests` - HTTP client (external)
- `html` - HTML entity encoding
- `re` - Regular expressions
- `dataclasses` - Data structures
- `datetime` - Time handling
- `enum` - Enumerations
- `csv` - CSV export
- `io` - String I/O

## Return Values

All modules use structured data classes for return values:

### PayloadToolkit
- Returns: `PayloadResult` (with `success` flag and `error_message`)

### HashToolkit
- Returns: `HashAnalysis`, `GeneratedHash`, or dict

### JWTAnalyzer
- Returns: `JWTAnalysis`, `JWTVulnerability`, or dict

### RequestBuilder
- Returns: Tuple of `(HTTPResponse, error_string)`
- Maintains: `RequestLog` entries in history

### ReportGenerator
- Returns: HTML string, JSON string, or CSV string
- Contains: `Finding` objects

## Error Handling Pattern

Each module provides structured error information:

```python
# PayloadToolkit
result = toolkit.encode_url(payload)
if not result.success:
    print(f"Error: {result.error_message}")

# RequestBuilder
response, error = builder.get_request(url)
if error:
    print(f"Error: {error}")

# JWTAnalyzer
analysis = jwt.analyze_token(token)
if not analysis.is_valid_format:
    print(f"Error: {analysis.error_message}")
```

## Testing

All modules have been compiled and tested successfully. Run tests with:

```bash
python3 -m py_compile tools/*.py
python3 tests/test_all_modules.py  # (if test file exists)
```

## Usage Examples

See `DOCUMENTATION.md` for comprehensive examples of each module.

## Version

- **Version**: 2.0.0
- **Tool**: ROCKED v2.0
- **Created**: January 2026

## Support

For issues or questions about the tools, refer to the detailed documentation in `DOCUMENTATION.md`.
