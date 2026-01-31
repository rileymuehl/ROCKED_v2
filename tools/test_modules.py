#!/usr/bin/env python3
"""
Test script for ROCKED v2.0 tool modules.
Demonstrates standalone usage and integration.
"""

import sys
import json
from datetime import datetime

# Import all tools
from sqli_scanner import SQLiScanner
from web_fingerprint import WebFingerprinter
from enumerator import Enumerator
from vuln_lookup import VulnLookup


class TestLogger:
    """Simple logger for demonstration."""

    def __init__(self):
        self.logs = []

    def log(self, message, level='info'):
        """Log a message."""
        timestamp = datetime.now().strftime('%H:%M:%S')
        log_entry = f"[{timestamp}] [{level.upper():8}] {message}"
        self.logs.append(log_entry)
        print(log_entry)

    def get_logs(self):
        """Get all logged messages."""
        return self.logs


def test_sqli_scanner():
    """Test SQL injection scanner."""
    print("\n" + "="*70)
    print("TEST 1: SQL INJECTION SCANNER")
    print("="*70 + "\n")

    logger = TestLogger()
    scanner = SQLiScanner()

    # Test with a parameter injection point
    test_url = "http://testphp.vulnweb.com/artists.php?artist=1"

    print(f"Target: {test_url}\n")

    results = scanner.scan(
        test_url,
        methods={
            'error_based': True,
            'boolean_based': True,
            'time_based': False,  # Skip time-based for demo
            'union_based': True
        },
        log_callback=lambda msg, lvl: logger.log(msg, lvl)
    )

    print("\n--- SCAN RESULTS ---")
    print(f"Vulnerable: {results['vulnerable']}")
    print(f"Parameters tested: {results['parameters']}")
    print(f"Vulnerabilities found: {len(results['vulnerabilities'])}")

    if results['vulnerabilities']:
        print("\nVulnerabilities:")
        for vuln in results['vulnerabilities']:
            print(f"  - Type: {vuln['type']}")
            print(f"    Parameter: {vuln['parameter']}")
            print(f"    Payload: {vuln.get('payload', 'N/A')}")

    return results


def test_web_fingerprinter():
    """Test web technology fingerprinting."""
    print("\n" + "="*70)
    print("TEST 2: WEB FINGERPRINTING")
    print("="*70 + "\n")

    logger = TestLogger()
    fingerprinter = WebFingerprinter()

    test_urls = [
        "http://example.com",
        "http://wordpress.com",
        "http://testphp.vulnweb.com"
    ]

    for test_url in test_urls:
        print(f"Target: {test_url}\n")

        results = fingerprinter.scan(
            test_url,
            log_callback=lambda msg, lvl: logger.log(msg, lvl)
        )

        print("\n--- FINGERPRINT RESULTS ---")
        print(f"Servers: {results['servers']}")
        print(f"CMS: {results['cms']}")
        print(f"Frameworks: {results['frameworks']}")
        print(f"WAF: {results['waf']}")
        print(f"JavaScript Frameworks: {results['javascript_frameworks']}")
        print(f"Libraries: {results['libraries']}")
        print(f"Total Technologies: {len(results['technologies'])}")

        if results['technologies']:
            print("\nDetected Technologies:")
            for tech in results['technologies'][:5]:
                print(f"  - {tech}")

        print()

    return results


def test_enumerator():
    """Test directory and port enumeration."""
    print("\n" + "="*70)
    print("TEST 3: ENUMERATION (Directory, Subdomain, Port)")
    print("="*70 + "\n")

    logger = TestLogger()
    enumerator = Enumerator()

    test_target = "example.com"

    print(f"Target: {test_target}\n")

    # Run port scan only (fastest for demo)
    results = enumerator.scan(
        test_target,
        scan_type='port',  # Use 'all' for full scan
        options={
            'threads': 5,
            'timeout': 2
        },
        log_callback=lambda msg, lvl: logger.log(msg, lvl)
    )

    print("\n--- ENUMERATION RESULTS ---")
    print(f"Open Ports: {len(results['ports'])}")

    if results['ports']:
        print("\nFound Ports:")
        for port_info in results['ports']:
            port = port_info['port']
            status = port_info['status']
            service = enumerator._get_service_name(port)
            print(f"  - Port {port}: {status} ({service})")

    print(f"\nNote: Full enumeration (directories, subdomains) would take")
    print(f"      several minutes. Use scan_type='directory' to test.")

    return results


def test_vuln_lookup():
    """Test vulnerability lookup."""
    print("\n" + "="*70)
    print("TEST 4: VULNERABILITY LOOKUP (CVE/NVD)")
    print("="*70 + "\n")

    logger = TestLogger()
    lookup = VulnLookup()

    technologies = [
        'Apache 2.4.41',
        'PHP 7.4',
        'WordPress 5.8',
        'OpenSSL 1.0.1'
    ]

    print(f"Technologies to check: {technologies}\n")

    results = lookup.scan(
        'example.com',
        technologies=technologies,
        log_callback=lambda msg, lvl: logger.log(msg, lvl)
    )

    print("\n--- VULNERABILITY LOOKUP RESULTS ---")
    print(f"Total Vulnerabilities: {len(results['vulnerabilities'])}")
    print(f"Critical: {results['critical_count']}")
    print(f"High: {results['high_count']}")
    print(f"Medium: {results['medium_count']}")
    print(f"Low: {results['low_count']}")

    if results['vulnerabilities']:
        print("\nTop 5 Vulnerabilities:")
        for i, vuln in enumerate(results['vulnerabilities'][:5], 1):
            print(f"\n{i}. {vuln['cve_id']}")
            print(f"   Severity: {vuln['severity']}")
            print(f"   CVSS Score: {vuln['cvss_score']}")
            print(f"   Product: {vuln['product']}")
            print(f"   Description: {vuln['description'][:80]}...")

    return results


def test_integration():
    """Test integrated workflow."""
    print("\n" + "="*70)
    print("TEST 5: INTEGRATED WORKFLOW")
    print("="*70 + "\n")

    logger = TestLogger()

    # Step 1: Fingerprint target
    print("STEP 1: Fingerprinting target...")
    fingerprinter = WebFingerprinter()
    fp_results = fingerprinter.scan(
        "http://example.com",
        log_callback=lambda msg, lvl: logger.log(msg, lvl)
    )

    technologies = fp_results['technologies']
    print(f"Detected: {len(technologies)} technologies\n")

    # Step 2: Lookup vulnerabilities
    print("STEP 2: Looking up vulnerabilities...")
    lookup = VulnLookup()
    vuln_results = lookup.scan(
        "example.com",
        technologies=technologies,
        log_callback=lambda msg, lvl: logger.log(msg, lvl)
    )

    print(f"Found: {len(vuln_results['vulnerabilities'])} vulnerabilities\n")

    # Summary
    print("="*70)
    print("INTEGRATION TEST SUMMARY")
    print("="*70)
    print(f"Target: http://example.com")
    print(f"Technologies Detected: {len(technologies)}")
    print(f"Vulnerabilities Found: {len(vuln_results['vulnerabilities'])}")
    print(f"Critical: {vuln_results['critical_count']}")
    print(f"High: {vuln_results['high_count']}")

    return {
        'fingerprint': fp_results,
        'vulnerabilities': vuln_results
    }


def main():
    """Run all tests."""
    print("\n" + "="*70)
    print("ROCKED v2.0 TOOL MODULES - TEST SUITE")
    print("="*70)
    print(f"Started at: {datetime.now().isoformat()}")

    results = {}

    try:
        # Test each module
        results['sqli_scanner'] = test_sqli_scanner()
        results['fingerprinter'] = test_web_fingerprinter()
        results['enumerator'] = test_enumerator()
        results['vuln_lookup'] = test_vuln_lookup()
        results['integration'] = test_integration()

    except Exception as e:
        print(f"\nError during testing: {str(e)}")
        import traceback
        traceback.print_exc()
        return 1

    # Final summary
    print("\n" + "="*70)
    print("TEST SUITE COMPLETED SUCCESSFULLY")
    print("="*70)
    print(f"Completed at: {datetime.now().isoformat()}\n")

    return 0


if __name__ == '__main__':
    sys.exit(main())
