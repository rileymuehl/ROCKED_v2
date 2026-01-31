# ROCKED v2.0 Tools Documentation

## Overview

The tools package provides five core utility modules for security testing and analysis in ROCKED v2.0:

1. **payload_toolkit.py** - Encode/decode payloads and generate attack patterns
2. **hash_toolkit.py** - Hash identification and generation
3. **jwt_analyzer.py** - JWT token analysis and vulnerability detection
4. **request_builder.py** - HTTP request building and history tracking
5. **report_generator.py** - HTML report generation from findings

---

## 1. Payload Toolkit

### Purpose
Encode/decode payloads in multiple formats and generate common attack payloads for security testing.

### Key Classes

#### PayloadToolkit
Main class for payload operations.

#### PayloadResult
Data class containing:
- `original`: Original payload string
- `encoded`: Encoded payload string
- `encoding_type`: Type of encoding applied
- `success`: Boolean indicating success
- `error_message`: Error details if failed

### Encoding Methods

```python
from tools.payload_toolkit import PayloadToolkit

toolkit = PayloadToolkit()

# URL Encoding
result = toolkit.encode_url("<script>alert('XSS')</script>")
decoded = toolkit.decode_url("%3Cscript%3E...")

# Base64 Encoding
result = toolkit.encode_base64("secret data")
decoded = toolkit.decode_base64("c2VjcmV0IGRhdGE=")

# Hexadecimal Encoding
result = toolkit.encode_hex("hello")
decoded = toolkit.decode_hex("68656c6c6f")

# HTML Entity Encoding
result = toolkit.encode_html("<div>Test</div>")
decoded = toolkit.decode_html("&lt;div&gt;Test&lt;/div&gt;")

# Unicode Escape Encoding
result = toolkit.encode_unicode_escape("hello")

# Binary Representation
result = toolkit.encode_binary("AB")
decoded = toolkit.decode_binary("01000001 01000010")
```

### Attack Payload Methods

```python
# SQL Injection Payloads
sqli_payloads = toolkit.get_sqli_payloads()
payload = toolkit.get_sqli_payload('union_based')

# XSS Payloads
xss_payloads = toolkit.get_xss_payloads()
payload = toolkit.get_xss_payload('event_handler')

# Local File Inclusion (LFI) Payloads
lfi_payloads = toolkit.get_lfi_payloads()
payload = toolkit.get_lfi_payload('php_filter')

# Server-Side Template Injection (SSTI) Payloads
ssti_payloads = toolkit.get_ssti_payloads()
payload = toolkit.get_ssti_payload('jinja2_basic')

# XML External Entity (XXE) Payloads
xxe_payloads = toolkit.get_xxe_payloads()
payload = toolkit.get_xxe_payload('basic_xxe')

# Generate multiple encodings
results = toolkit.generate_encoded_payloads(
    "<script>alert('XSS')</script>",
    encodings=['URL', 'Base64', 'Hex', 'HTML']
)
for result in results:
    print(f"{result.encoding_type}: {result.encoded}")
```

### Available Attack Payloads

**SQLi Payloads:**
- `basic_union`: Union-based injection
- `time_based`: Time-based blind injection
- `error_based`: Error-based injection
- `boolean_based`: Boolean-based injection
- `stacked_queries`: Stacked query injection
- `comment_bypass`: Comment-based bypass
- `alternative_encoding`: MySQL-specific encoding

**XSS Payloads:**
- `basic_script`: Simple script tag
- `event_handler`: Event-based (onerror, onload, etc.)
- `svg_injection`: SVG-based XSS
- `iframe`: Iframe-based XSS
- `dom_based`: DOM manipulation
- `attribute_escape`: Attribute breaking
- `data_uri`: Data URI scheme
- `mouse_event`: Mouse event handlers

**LFI Payloads:**
- `basic_lfi`: Directory traversal
- `with_null_byte`: Null byte bypass
- `php_filter`: PHP filter wrapper
- `php_input`: PHP input wrapper
- `expect_wrapper`: Expect wrapper
- `zip_wrapper`: ZIP wrapper
- `glob_pattern`: Glob pattern
- `data_uri`: Data URI payload

**SSTI Payloads:**
- `jinja2_basic`: Basic Jinja2 detection
- `jinja2_code_exec`: Jinja2 RCE
- `twig_basic`: Twig template
- `velocity_basic`: Velocity template
- `freemarker_basic`: FreeMarker template
- `handlebars_basic`: Handlebars template
- `express_basic`: Express.js template

**XXE Payloads:**
- `basic_xxe`: Basic XXE
- `parameter_entity`: Parameter entity
- `billion_laughs`: Billion laughs attack
- `external_dtd`: External DTD
- `blind_xxe`: Blind XXE exfiltration

---

## 2. Hash Toolkit

### Purpose
Identify hash types by pattern matching and generate various hash types.

### Key Classes

#### HashToolkit
Main class for hash operations.

#### HashAnalysis
Data class containing:
- `input_text`: The hash string analyzed
- `hash_value`: The actual hash
- `detected_types`: List of possible hash types
- `length`: Hash length in characters
- `pattern`: Pattern description (hexadecimal, etc.)
- `confidence`: Confidence score (0.0-1.0)
- `additional_info`: Extra metadata

#### GeneratedHash
Data class containing:
- `original_text`: Original input text
- `hash_value`: Generated hash
- `hash_type`: Type of hash generated
- `success`: Boolean indicating success
- `error_message`: Error details if failed

### Hash Generation

```python
from tools.hash_toolkit import HashToolkit

toolkit = HashToolkit()

# Generate specific hash types
md5_result = toolkit.generate_md5("test")
sha256_result = toolkit.generate_sha256("test")
blake2b_result = toolkit.generate_blake2b("test")

# Generate HMAC
hmac_result = toolkit.generate_hmac_sha256("test", "secret_key")

# Generate all hashes
all_hashes = toolkit.generate_all_hashes("test")
for hash_type, result in all_hashes.items():
    print(f"{hash_type}: {result.hash_value}")

# Generic generation
result = toolkit.generate_hash("test", hash_type='SHA512')
```

### Hash Identification

```python
# Identify hash type
analysis = toolkit.identify_hash("5d41402abc4b2a76b9719d911017c592")
print(f"Detected Types: {analysis.detected_types}")
print(f"Confidence: {analysis.confidence}")
print(f"Is Hexadecimal: {analysis.additional_info['is_hex']}")

# Compare two hashes
comparison = toolkit.compare_hashes(
    "5d41402abc4b2a76b9719d911017c592",
    "5d41402abc4b2a76b9719d911017c592"
)
print(f"Common Types: {comparison['common_types']}")
print(f"Match: {comparison['match']}")
```

### Supported Hash Types

- MD5 (32 hex chars)
- SHA1 (40 hex chars)
- SHA224 (56 hex chars)
- SHA256 (64 hex chars)
- SHA384 (96 hex chars)
- SHA512 (128 hex chars)
- BLAKE2B (128 hex chars)
- BLAKE2S (64 hex chars)
- NTLM (32 hex chars)
- HMAC-SHA256
- HMAC-SHA512
- MySQL41 (41 chars with * prefix)
- Bcrypt
- Argon2

---

## 3. JWT Analyzer

### Purpose
Decode JWT tokens and analyze them for security vulnerabilities.

### Key Classes

#### JWTAnalyzer
Main class for JWT operations.

#### JWTAnalysis
Data class containing:
- `token`: Original JWT token
- `header`: Decoded header dictionary
- `payload`: Decoded payload dictionary
- `signature`: Signature component
- `is_valid_format`: Boolean indicating valid JWT format
- `vulnerabilities`: List of JWTVulnerability objects
- `claims_analysis`: Dictionary with claim analysis
- `error_message`: Error details if failed

#### JWTVulnerability
Data class containing:
- `vulnerability_type`: Type of vulnerability found
- `severity`: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
- `description`: Description of the vulnerability
- `recommendation`: How to fix the vulnerability

### Token Decoding

```python
from tools.jwt_analyzer import JWTAnalyzer

analyzer = JWTAnalyzer()

# Decode token
header, payload, signature, is_valid = analyzer.decode_token(token)

# Get specific parts
header_info = analyzer.get_header_info(token)
payload_info = analyzer.get_payload_info(token)

# Verify format
format_check = analyzer.verify_token_format(token)
```

### Vulnerability Analysis

```python
# Full analysis
analysis = analyzer.analyze_token(token)

# Check for vulnerabilities
for vuln in analysis.vulnerabilities:
    print(f"{vuln.vulnerability_type} [{vuln.severity}]")
    print(f"  Description: {vuln.description}")
    print(f"  Fix: {vuln.recommendation}")

# Get summary
summary = analyzer.get_token_summary(token)
print(f"Algorithm: {summary['algorithm']}")
print(f"High Severity Issues: {summary['high_severity_count']}")
```

### Detected Vulnerabilities

**Algorithm Issues:**
- `No Algorithm (None)` - CRITICAL - Token uses "none" algorithm
- `Symmetric Algorithm` - MEDIUM - Uses HS256/384/512
- `Key ID Present` - LOW - Key ID disclosed in header

**Signature Issues:**
- `Missing Signature` - CRITICAL - No signature component
- `Weak Signing` - MEDIUM - HMAC vulnerable to brute force

**Expiration Issues:**
- `No Expiration` - HIGH - Token valid indefinitely
- `Expired Token` - MEDIUM - Token already expired
- `Long Expiration` - MEDIUM - Expiration > 1 year

**Claims Issues:**
- `No Subject Claim` - LOW - Missing user identification
- `Empty Payload` - MEDIUM - No claims present

---

## 4. Request Builder

### Purpose
Build and send custom HTTP requests with full history tracking.

### Key Classes

#### RequestBuilder
Main class for HTTP operations.

#### HTTPRequest
Data class containing request details:
- `method`: HTTP method
- `url`: Target URL
- `headers`: Request headers
- `data`: Request body
- `params`: Query parameters
- `cookies`: Cookies
- `auth`: Authentication tuple
- `timeout`: Timeout in seconds
- `verify_ssl`: SSL verification flag

#### HTTPResponse
Data class containing response details:
- `status_code`: HTTP status code
- `headers`: Response headers
- `body`: Response body text
- `content_type`: Content type header
- `response_time`: Response time in seconds
- `size`: Response body size in bytes
- `cookies`: Response cookies

#### RequestLog
Data class containing log entry:
- `timestamp`: Request timestamp
- `request`: HTTPRequest object
- `response`: HTTPResponse object (or None if failed)
- `error`: Error message if failed
- `duration`: Request duration

### Basic Usage

```python
from tools.request_builder import RequestBuilder

builder = RequestBuilder()

# Send GET request
response, error = builder.get_request("https://api.example.com/users")
if response:
    print(f"Status: {response.status_code}")
    print(f"Body: {response.body}")
else:
    print(f"Error: {error}")

# Send POST request
response, error = builder.post_request(
    "https://api.example.com/login",
    data="username=admin&password=test"
)

# Send JSON POST
response, error = builder.post_json(
    "https://api.example.com/api/user",
    json_data={"name": "John", "email": "john@example.com"}
)

# Other methods
builder.put_request(url, data=data)
builder.patch_request(url, data=data)
builder.delete_request(url)
builder.head_request(url)
```

### Custom Headers and Authentication

```python
# Set default headers for all requests
builder.set_default_header("Authorization", "Bearer token123")
builder.set_default_header("User-Agent", "Custom Agent")

# Remove default header
builder.remove_default_header("User-Agent")

# Get all default headers
headers = builder.get_default_headers()

# Custom headers per request
custom_headers = {
    "X-Custom-Header": "value",
    "Content-Type": "application/json"
}
response, error = builder.get_request(
    url,
    headers=custom_headers
)

# Basic authentication
response, error = builder.get_request(
    url,
    auth=("username", "password")
)

# Query parameters
response, error = builder.get_request(
    url,
    params={"search": "test", "limit": "10"}
)

# Cookies
response, error = builder.get_request(
    url,
    cookies={"sessionid": "abc123"}
)
```

### History Management

```python
# Get request history
history = builder.get_history()
recent = builder.get_history(limit=5)

# Get history summary
summary = builder.get_history_summary()
print(f"Total Requests: {summary['total_requests']}")
print(f"Successful: {summary['successful']}")
print(f"Failed: {summary['failed']}")
print(f"Status Codes: {summary['status_codes']}")

# Find requests
get_requests = builder.find_requests_by_method("GET")
post_requests = builder.find_requests_by_method("POST")
errors = builder.find_requests_by_status(404)
api_requests = builder.find_requests_by_url("api.example.com")

# Export history
json_export = builder.export_history_json()
csv_export = builder.export_history_csv()

# Clear history
builder.clear_history()
```

---

## 5. Report Generator

### Purpose
Generate professional HTML security assessment reports from findings.

### Key Classes

#### ReportGenerator
Main class for report generation.

#### Finding
Data class for individual findings:
- `title`: Finding title
- `severity`: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
- `description`: Detailed description
- `affected_component`: Component affected
- `recommendation`: How to fix
- `evidence`: Optional evidence/proof
- `cve`: Optional CVE identifier
- `tags`: List of tags for categorization

### Basic Usage

```python
from tools.report_generator import ReportGenerator, Finding

# Create report
report = ReportGenerator("Security Assessment Report")

# Set report sections
report.set_executive_summary("Summary of findings and impact")
report.set_scope("Web application security testing")
report.set_methodology("Manual penetration testing")

# Add metadata
report.set_metadata("Tester", "Security Team")
report.set_metadata("Target", "example.com")

# Create findings
finding1 = Finding(
    title="SQL Injection in Login Form",
    severity="CRITICAL",
    description="Input validation not performed",
    affected_component="User Login",
    recommendation="Use parameterized queries",
    evidence="username=' OR '1'='1",
    cve="CVE-2019-1234",
    tags=["SQLi", "Vulnerability", "Authentication"]
)

finding2 = Finding(
    title="Weak Password Policy",
    severity="MEDIUM",
    description="Password requirements too lenient",
    affected_component="User Registration",
    recommendation="Enforce strong password requirements",
    tags=["Authentication", "Policy"]
)

# Add findings
report.add_finding(finding1)
report.add_findings([finding2])

# Generate HTML
html = report.generate_html_report()

# Save to file
report.save_report("/path/to/report.html")

# Export formats
json_data = report.export_json()
csv_data = report.export_csv()
```

### Getting Statistics

```python
# Get statistics
stats = report.get_statistics()
print(f"Total: {stats['total_findings']}")
print(f"Critical: {stats['critical']}")
print(f"High: {stats['high']}")
print(f"Medium: {stats['medium']}")
print(f"Low: {stats['low']}")
print(f"By Component: {stats['by_component']}")
print(f"By Tag: {stats['by_tag']}")
```

### Filtering Findings

```python
# Get findings by severity
critical_findings = report.get_findings_by_severity("CRITICAL")
high_findings = report.get_findings_by_severity("HIGH")

# Get findings by component
auth_findings = report.get_findings_by_component("User Login")

# Get findings by tag
sqli_findings = report.get_findings_by_tag("SQLi")
auth_findings = report.get_findings_by_tag("Authentication")
```

### Report Features

The generated HTML report includes:
- Professional styling with color-coded severity levels
- Executive summary and methodology sections
- Statistics dashboard with severity breakdown
- Detailed findings with full context
- Evidence and CVE references
- Tag-based categorization
- Summary table of all findings
- Responsive design for printing
- Metadata and generation timestamp

---

## Integration Example

```python
from tools.payload_toolkit import PayloadToolkit
from tools.hash_toolkit import HashToolkit
from tools.jwt_analyzer import JWTAnalyzer
from tools.request_builder import RequestBuilder
from tools.report_generator import ReportGenerator, Finding

# Initialize all tools
payloads = PayloadToolkit()
hashes = HashToolkit()
jwt = JWTAnalyzer()
requests = RequestBuilder()
report = ReportGenerator("ROCKED v2.0 Assessment")

# Perform testing and analysis
# ... (testing code) ...

# Generate findings from test results
finding = Finding(
    title="Test Finding",
    severity="HIGH",
    description="Example vulnerability",
    affected_component="Test Component",
    recommendation="Fix the issue",
    tags=["Testing"]
)

report.add_finding(finding)
report.save_report("assessment_report.html")
```

---

## Error Handling

All modules return structured data that includes success/error information:

```python
# Check success flag
result = toolkit.encode_url(payload)
if result.success:
    print(f"Encoded: {result.encoded}")
else:
    print(f"Error: {result.error_message}")

# Request errors
response, error = builder.get_request(url)
if error:
    print(f"Request failed: {error}")
else:
    print(f"Response: {response.status_code}")

# JWT analysis
analysis = jwt.analyze_token(token)
if not analysis.is_valid_format:
    print(f"Error: {analysis.error_message}")
else:
    print(f"Valid JWT with {len(analysis.vulnerabilities)} issues")
```

