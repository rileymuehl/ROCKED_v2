#!/usr/bin/env python3
"""
Vulnerability Lookup for ROCKED v2.0
CVE/vulnerability lookup using NVD API and local database.
"""

import requests
import json
import time
from typing import Dict, List, Callable, Optional
import sqlite3
import re
from datetime import datetime
import os


class VulnLookup:
    """Vulnerability lookup tool with NVD API and local database support."""

    def __init__(self):
        """Initialize vulnerability lookup."""
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.timeout = 10
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

        # Local vulnerability database
        self.db_path = '/tmp/vuln_database.db'
        self._init_database()

        # Common product/vendor mappings
        self.product_mappings = {
            'WordPress': 'wordpress',
            'Drupal': 'drupal',
            'Joomla': 'joomla',
            'Magento': 'magento',
            'Laravel': 'laravel',
            'Django': 'django',
            'Rails': 'ruby_on_rails',
            'Spring': 'spring_framework',
            'ASP.NET': 'asp.net',
            'PHP': 'php',
            'Apache': 'apache_http_server',
            'Nginx': 'nginx',
            'IIS': 'internet_information_server',
            'Tomcat': 'tomcat',
            'MySQL': 'mysql',
            'PostgreSQL': 'postgresql',
            'MongoDB': 'mongodb',
            'Redis': 'redis',
        }

        # CVSS score severity mapping
        self.severity_mapping = {
            'CRITICAL': {'min': 9.0, 'max': 10.0},
            'HIGH': {'min': 7.0, 'max': 8.9},
            'MEDIUM': {'min': 4.0, 'max': 6.9},
            'LOW': {'min': 0.1, 'max': 3.9},
            'NONE': {'min': 0.0, 'max': 0.0}
        }

    def scan(
        self,
        target: str,
        technologies: Optional[List[str]] = None,
        log_callback: Optional[Callable] = None
    ) -> Dict:
        """
        Lookup vulnerabilities for detected technologies.

        Args:
            target: Target URL or technology string
            technologies: List of technologies to check
            log_callback: Function to call for logging

        Returns:
            Dictionary with vulnerability information
        """
        if log_callback is None:
            log_callback = lambda msg, lvl='info': None

        results = {
            'target': target,
            'timestamp': time.time(),
            'vulnerabilities': [],
            'critical_count': 0,
            'high_count': 0,
            'medium_count': 0,
            'low_count': 0,
            'technologies_checked': []
        }

        if technologies is None or len(technologies) == 0:
            log_callback("No technologies provided for vulnerability lookup", 'warning')
            return results

        try:
            for tech in technologies:
                log_callback(f"Checking vulnerabilities for: {tech}", 'info')
                vulns = self._lookup_vulnerabilities(tech, log_callback)

                results['vulnerabilities'].extend(vulns)
                results['technologies_checked'].append(tech)

                # Count by severity
                for vuln in vulns:
                    severity = vuln.get('severity', 'UNKNOWN')
                    if severity == 'CRITICAL':
                        results['critical_count'] += 1
                    elif severity == 'HIGH':
                        results['high_count'] += 1
                    elif severity == 'MEDIUM':
                        results['medium_count'] += 1
                    elif severity == 'LOW':
                        results['low_count'] += 1

            # Sort by CVSS score (highest first)
            results['vulnerabilities'].sort(
                key=lambda x: float(x.get('cvss_score', 0)),
                reverse=True
            )

            log_callback(
                f"Found {len(results['vulnerabilities'])} vulnerabilities",
                'info'
            )

        except Exception as e:
            log_callback(f"Error during vulnerability lookup: {str(e)}", 'error')
            results['error'] = str(e)

        return results

    def _lookup_vulnerabilities(
        self,
        technology: str,
        log_callback: Callable
    ) -> List[Dict]:
        """Lookup vulnerabilities for a specific technology."""
        vulnerabilities = []

        # Parse technology string to get name and version
        tech_info = self._parse_technology(technology)
        product = tech_info['product']
        version = tech_info['version']

        log_callback(f"Looking up: {product} {version if version else 'any version'}", 'debug')

        # Try NVD API first
        nvd_vulns = self._query_nvd_api(product, version, log_callback)
        vulnerabilities.extend(nvd_vulns)

        # Also check local database
        db_vulns = self._query_local_database(product, version)
        vulnerabilities.extend(db_vulns)

        # Remove duplicates
        seen = set()
        unique_vulns = []
        for vuln in vulnerabilities:
            vuln_id = vuln.get('cve_id', '')
            if vuln_id not in seen:
                seen.add(vuln_id)
                unique_vulns.append(vuln)

        return unique_vulns

    def _parse_technology(self, tech_string: str) -> Dict:
        """Parse technology string to extract product and version."""
        # Match patterns like "Apache 2.4.41" or "WordPress 5.8"
        match = re.match(r'(.+?)\s+([\d\.]+)?', tech_string.strip())

        if match:
            product = match.group(1).lower()
            version = match.group(2) if match.group(2) else None
        else:
            product = tech_string.lower()
            version = None

        # Map to standard product names
        for common, mapped in self.product_mappings.items():
            if common.lower() in product:
                product = mapped
                break

        return {
            'product': product,
            'version': version,
            'original': tech_string
        }

    def _query_nvd_api(
        self,
        product: str,
        version: Optional[str],
        log_callback: Callable
    ) -> List[Dict]:
        """Query NVD API for vulnerabilities."""
        vulnerabilities = []

        try:
            # Build query parameters
            params = {
                'keywordSearch': product,
                'resultsPerPage': 100,
                'startIndex': 0
            }

            log_callback(f"Querying NVD API for: {product}", 'debug')

            response = self.session.get(
                self.nvd_api_url,
                params=params,
                timeout=self.timeout,
                verify=False
            )

            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulnerabilities', [])

                for vuln_item in vulns:
                    cve = vuln_item.get('cve', {})
                    cve_id = cve.get('id', 'UNKNOWN')

                    # Extract CVSS score
                    cvss_score = 0
                    severity = 'UNKNOWN'

                    # Try to get CVSS v3 score (preferred)
                    if 'cvssMetricV31' in cve:
                        cvss_score = cve['cvssMetricV31'][0]['cvssData']['baseScore']
                        severity = cve['cvssMetricV31'][0]['cvssData']['baseSeverity']
                    elif 'cvssMetricV30' in cve:
                        cvss_score = cve['cvssMetricV30'][0]['cvssData']['baseScore']
                        severity = cve['cvssMetricV30'][0]['cvssData']['baseSeverity']
                    elif 'cvssMetricV2' in cve:
                        cvss_score = cve['cvssMetricV2'][0]['cvssData']['baseScore']
                        severity = cve['cvssMetricV2'][0]['baseSeverity']

                    # Check if this affects the specified version
                    affected = True
                    if version:
                        affected = self._version_affected(version, cve)

                    if affected:
                        # Extract description
                        description = ''
                        if 'descriptions' in cve:
                            for desc in cve['descriptions']:
                                if desc.get('lang') == 'en':
                                    description = desc.get('value', '')
                                    break

                        vulnerabilities.append({
                            'cve_id': cve_id,
                            'product': product,
                            'version': version,
                            'cvss_score': cvss_score,
                            'severity': severity,
                            'description': description[:500] if description else '',
                            'published': cve.get('published', ''),
                            'modified': cve.get('lastModified', ''),
                            'source': 'NVD'
                        })

        except requests.Timeout:
            log_callback("NVD API timeout", 'warning')
        except Exception as e:
            log_callback(f"Error querying NVD API: {str(e)}", 'debug')

        return vulnerabilities

    def _query_local_database(self, product: str, version: Optional[str]) -> List[Dict]:
        """Query local vulnerability database."""
        vulnerabilities = []

        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Query vulnerabilities
            if version:
                cursor.execute(
                    '''SELECT cve_id, product, version, cvss_score, severity,
                       description, published, source FROM vulnerabilities
                       WHERE product = ? AND version = ? LIMIT 100''',
                    (product, version)
                )
            else:
                cursor.execute(
                    '''SELECT cve_id, product, version, cvss_score, severity,
                       description, published, source FROM vulnerabilities
                       WHERE product = ? LIMIT 100''',
                    (product,)
                )

            for row in cursor.fetchall():
                vulnerabilities.append({
                    'cve_id': row[0],
                    'product': row[1],
                    'version': row[2],
                    'cvss_score': row[3],
                    'severity': row[4],
                    'description': row[5],
                    'published': row[6],
                    'source': row[7]
                })

            conn.close()

        except Exception as e:
            pass

        return vulnerabilities

    def _version_affected(self, target_version: str, cve_data: Dict) -> bool:
        """Check if target version is affected by CVE."""
        try:
            # Extract version information from CVE
            configs = cve_data.get('configurations', [])

            for config in configs:
                nodes = config.get('nodes', [])
                for node in nodes:
                    cpe_match = node.get('cpeMatch', [])
                    for match in cpe_match:
                        # Simple version comparison
                        if self._version_matches(target_version, match):
                            return True

        except Exception:
            pass

        return True  # Default to affected if we can't determine

    def _version_matches(self, target_version: str, cpe_match: Dict) -> bool:
        """Check if target version matches CPE constraints."""
        # Simplified version matching
        # In production, would use proper CPE matching library

        cpe = cpe_match.get('criteria', '')

        # Simple string matching for common versions
        if target_version in cpe:
            return True

        # Check version ranges
        version_start = cpe_match.get('versionStartIncluding')
        version_end = cpe_match.get('versionEndIncluding')

        try:
            target_tuple = tuple(map(int, target_version.split('.')))

            if version_start:
                start_tuple = tuple(map(int, version_start.split('.')))
                if target_tuple < start_tuple:
                    return False

            if version_end:
                end_tuple = tuple(map(int, version_end.split('.')))
                if target_tuple > end_tuple:
                    return False

            return True
        except Exception:
            pass

        return True

    def _init_database(self):
        """Initialize local vulnerability database."""
        try:
            if not os.path.exists(self.db_path):
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS vulnerabilities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        cve_id TEXT UNIQUE,
                        product TEXT,
                        version TEXT,
                        cvss_score REAL,
                        severity TEXT,
                        description TEXT,
                        published TEXT,
                        modified TEXT,
                        source TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')

                cursor.execute('''
                    CREATE INDEX IF NOT EXISTS idx_product
                    ON vulnerabilities(product)
                ''')

                cursor.execute('''
                    CREATE INDEX IF NOT EXISTS idx_cve
                    ON vulnerabilities(cve_id)
                ''')

                conn.commit()
                conn.close()
        except Exception as e:
            pass

    def add_vulnerability(
        self,
        cve_id: str,
        product: str,
        version: str,
        cvss_score: float,
        severity: str,
        description: str
    ) -> bool:
        """Add vulnerability to local database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT OR REPLACE INTO vulnerabilities
                (cve_id, product, version, cvss_score, severity, description, source)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (cve_id, product, version, cvss_score, severity, description, 'Local'))

            conn.commit()
            conn.close()
            return True

        except Exception:
            return False


if __name__ == '__main__':
    # Test the vulnerability lookup
    lookup = VulnLookup()

    technologies = ['Apache 2.4.41', 'PHP 7.4', 'WordPress 5.8']
    results = lookup.scan(
        'example.com',
        technologies=technologies,
        log_callback=lambda msg, lvl='info': print(f"[{lvl.upper()}] {msg}")
    )

    print("\n" + "="*50)
    print("VULNERABILITY LOOKUP RESULTS")
    print("="*50)
    print(f"Total vulnerabilities: {len(results['vulnerabilities'])}")
    print(f"Critical: {results['critical_count']}")
    print(f"High: {results['high_count']}")
    print(f"Medium: {results['medium_count']}")
    print(f"Low: {results['low_count']}")

    for vuln in results['vulnerabilities'][:5]:
        print(f"\n{vuln['cve_id']} - {vuln['severity']} (CVSS: {vuln['cvss_score']})")
        print(f"  Product: {vuln['product']}")
        print(f"  Description: {vuln['description'][:100]}...")
