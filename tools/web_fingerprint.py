#!/usr/bin/env python3
"""
Web Technology Fingerprinting for ROCKED v2.0
Detects CMS, frameworks, servers, WAF, and other web technologies.
"""

import requests
import re
import time
from typing import Dict, List, Callable, Optional
from urllib.parse import urlparse
import json


class WebFingerprinter:
    """Web technology fingerprinting for CMS, frameworks, servers, and WAF detection."""

    def __init__(self):
        """Initialize the fingerprinter with signature databases."""
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 10

        # Server signatures
        self.server_signatures = {
            'Apache': [
                r'Apache[/\s]+([\d.]+)',
                r'Server: Apache',
                r'X-Powered-By: Apache'
            ],
            'Nginx': [
                r'nginx[/\s]+([\d.]+)',
                r'Server: nginx',
                r'nginx'
            ],
            'IIS': [
                r'Microsoft-IIS[/\s]+([\d.]+)',
                r'Server: Microsoft-IIS',
                r'X-AspNet-Version'
            ],
            'LiteSpeed': [
                r'LiteSpeed[/\s]+([\d.]+)',
                r'Server: LiteSpeed'
            ],
            'Tomcat': [
                r'Apache Tomcat[/\s]+([\d.]+)',
                r'Tomcat'
            ],
        }

        # CMS signatures
        self.cms_signatures = {
            'WordPress': {
                'indicators': [
                    r'/wp-content/',
                    r'/wp-includes/',
                    r'wp-json',
                    r'WordPress',
                    r'<meta name="generator" content="WordPress'
                ],
                'paths': ['/wp-admin/', '/wp-login.php', '/wp-json/wp/v2/'],
                'version_pattern': r'wp_version.*?[\'"]([\d.]+)'
            },
            'Drupal': {
                'indicators': [
                    r'/sites/default/',
                    r'/sites/all/',
                    r'drupal',
                    r'Drupal'
                ],
                'paths': ['/admin/', '/user/login', '/rest/'],
                'version_pattern': r'Drupal[\s]+([0-9.]+)'
            },
            'Joomla': {
                'indicators': [
                    r'/components/',
                    r'/modules/',
                    r'/templates/',
                    r'Joomla'
                ],
                'paths': ['/administrator/', '/index.php?option=com_'],
                'version_pattern': r'["\']?([\d.]+)["\']?.*?Joomla'
            },
            'Magento': {
                'indicators': [
                    r'/skin/',
                    r'/app/etc/',
                    r'magento',
                    r'Magento'
                ],
                'paths': ['/admin/', '/app/etc/local.xml'],
            },
            'Shopify': {
                'indicators': [
                    r'shopify',
                    r'myshopify.com',
                    r'Shopify.Analytics'
                ],
                'paths': ['/admin/', '/cdn/shop/'],
            },
        }

        # Framework signatures
        self.framework_signatures = {
            'Laravel': {
                'indicators': [
                    r'Laravel',
                    r'/storage/',
                    r'laravel',
                ],
                'patterns': [r'APP_KEY', r'LARAVEL_ENV']
            },
            'Django': {
                'indicators': [
                    r'Django',
                    r'/django/',
                    r'csrftoken'
                ],
                'patterns': [r'django', r'CSRF']
            },
            'Rails': {
                'indicators': [
                    r'Rails',
                    r'/rails/',
                    r'rails'
                ],
                'patterns': [r'_rails_csrf', r'authenticity_token']
            },
            'Spring': {
                'indicators': [
                    r'Spring',
                    r'springframework',
                    r'spring'
                ],
                'patterns': [r'JSESSIONID', r'spring']
            },
            'Express': {
                'indicators': [
                    r'Express',
                    r'express'
                ],
                'patterns': [r'connect.sid', r'express']
            },
            'Flask': {
                'indicators': [
                    r'Flask',
                    r'flask'
                ],
                'patterns': [r'session', r'flask']
            },
            'ASP.NET': {
                'indicators': [
                    r'ASP\.NET',
                    r'aspx',
                    r'ViewState'
                ],
                'patterns': [r'__VIEWSTATE', r'__EVENTVALIDATION', r'aspx']
            },
            'PHP': {
                'indicators': [
                    r'PHP',
                    r'\.php',
                    r'PHPSESSID'
                ],
                'patterns': [r'PHPSESSID', r'\.php\?', r'php']
            },
        }

        # WAF signatures
        self.waf_signatures = {
            'CloudFlare': [
                r'cloudflare',
                r'cf_clearance',
                r'__cfduid',
                r'Server: cloudflare',
            ],
            'ModSecurity': [
                r'modsecurity',
                r'mod_security'
            ],
            'AWS WAF': [
                r'awswaf',
                r'x-amzn-waf'
            ],
            'Akamai': [
                r'akamai',
                r'x-akamai'
            ],
            'Imperva': [
                r'imperva',
                r'x-imperva'
            ],
            'Sucuri': [
                r'sucuri',
                r'x-sucuri'
            ],
            'Wordfence': [
                r'wordfence',
                r'x-wordfence'
            ],
            'Fail2Ban': [
                r'fail2ban'
            ],
        }

        # HTTP headers to check
        self.interesting_headers = [
            'Server',
            'X-Powered-By',
            'X-AspNet-Version',
            'X-Runtime',
            'X-Frame-Options',
            'X-Content-Type-Options',
            'Strict-Transport-Security',
            'Content-Security-Policy',
            'X-XSS-Protection',
        ]

    def scan(
        self,
        url: str,
        options: Optional[Dict] = None,
        log_callback: Optional[Callable] = None
    ) -> Dict:
        """
        Fingerprint web technologies on target.

        Args:
            url: Target URL to fingerprint
            options: Scan options
            log_callback: Function to call for logging

        Returns:
            Dictionary with fingerprint results
        """
        if log_callback is None:
            log_callback = lambda msg, lvl='info': None

        results = {
            'url': url,
            'timestamp': time.time(),
            'servers': [],
            'cms': [],
            'frameworks': [],
            'waf': [],
            'headers': {},
            'cookies': [],
            'technologies': [],
            'javascript_frameworks': [],
            'libraries': []
        }

        try:
            # Fetch the target URL
            log_callback("Fetching target URL", 'info')
            response = self._fetch_url(url)

            if response is None:
                log_callback("Failed to fetch URL", 'error')
                return results

            # Extract headers
            log_callback("Analyzing HTTP headers", 'info')
            results['headers'] = self._extract_headers(response)

            # Detect server software
            log_callback("Detecting server software", 'info')
            servers = self._detect_servers(response)
            results['servers'] = servers
            for server in servers:
                log_callback(f"Detected server: {server['name']} {server.get('version', '')}", 'info')

            # Detect WAF
            log_callback("Detecting WAF", 'info')
            waf = self._detect_waf(response)
            results['waf'] = waf
            for w in waf:
                log_callback(f"Detected WAF: {w}", 'warning')

            # Detect CMS
            log_callback("Detecting CMS", 'info')
            cms = self._detect_cms(response, url)
            results['cms'] = cms
            for c in cms:
                log_callback(f"Detected CMS: {c['name']} {c.get('version', '')}", 'info')

            # Detect frameworks
            log_callback("Detecting frameworks", 'info')
            frameworks = self._detect_frameworks(response)
            results['frameworks'] = frameworks
            for fw in frameworks:
                log_callback(f"Detected framework: {fw['name']} {fw.get('version', '')}", 'info')

            # Extract cookies
            log_callback("Extracting cookies", 'info')
            results['cookies'] = list(response.cookies.keys())

            # Detect JavaScript frameworks
            log_callback("Detecting JavaScript frameworks", 'info')
            js_frameworks = self._detect_js_frameworks(response)
            results['javascript_frameworks'] = js_frameworks

            # Detect libraries
            log_callback("Detecting libraries", 'info')
            libraries = self._detect_libraries(response)
            results['libraries'] = libraries

            # Compile technologies list
            results['technologies'] = self._compile_technologies(results)

        except Exception as e:
            log_callback(f"Error during fingerprinting: {str(e)}", 'error')
            results['error'] = str(e)

        return results

    def _fetch_url(self, url: str) -> Optional[requests.Response]:
        """Fetch URL with error handling."""
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
            return response
        except Exception as e:
            return None

    def _extract_headers(self, response: requests.Response) -> Dict:
        """Extract relevant headers."""
        headers = {}
        for header in self.interesting_headers:
            if header in response.headers:
                headers[header] = response.headers[header]
        return headers

    def _detect_servers(self, response: requests.Response) -> List[Dict]:
        """Detect server software."""
        servers = []
        response_text = response.text + ' '.join(response.headers.values())

        for server_name, patterns in self.server_signatures.items():
            for pattern in patterns:
                match = re.search(pattern, response_text, re.IGNORECASE)
                if match:
                    version = match.group(1) if match.groups() else 'Unknown'
                    servers.append({
                        'name': server_name,
                        'version': version,
                        'pattern': pattern
                    })
                    break

        return servers

    def _detect_waf(self, response: requests.Response) -> List[str]:
        """Detect WAF."""
        waf_list = []
        response_text = (response.text + ' ' + ' '.join(response.headers.values())).lower()

        for waf_name, patterns in self.waf_signatures.items():
            for pattern in patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    if waf_name not in waf_list:
                        waf_list.append(waf_name)
                    break

        return waf_list

    def _detect_cms(self, response: requests.Response, url: str) -> List[Dict]:
        """Detect CMS."""
        cms_list = []
        response_text = response.text
        headers_text = ' '.join(response.headers.values())

        for cms_name, cms_info in self.cms_signatures.items():
            for indicator in cms_info['indicators']:
                if re.search(indicator, response_text, re.IGNORECASE) or \
                   re.search(indicator, headers_text, re.IGNORECASE):

                    version = 'Unknown'
                    if 'version_pattern' in cms_info:
                        match = re.search(cms_info['version_pattern'], response_text, re.IGNORECASE)
                        if match:
                            version = match.group(1)

                    cms_list.append({
                        'name': cms_name,
                        'version': version,
                        'confidence': 'high'
                    })
                    break

        return cms_list

    def _detect_frameworks(self, response: requests.Response) -> List[Dict]:
        """Detect frameworks."""
        frameworks = []
        response_text = response.text
        headers_text = ' '.join(response.headers.values())

        for fw_name, fw_info in self.framework_signatures.items():
            for indicator in fw_info['indicators']:
                if re.search(indicator, response_text, re.IGNORECASE) or \
                   re.search(indicator, headers_text, re.IGNORECASE):

                    frameworks.append({
                        'name': fw_name,
                        'version': 'Unknown',
                        'confidence': 'medium'
                    })
                    break

        return frameworks

    def _detect_js_frameworks(self, response: requests.Response) -> List[str]:
        """Detect JavaScript frameworks."""
        js_frameworks = []
        response_text = response.text

        patterns = {
            'React': r'react|_react|ReactDOM',
            'Vue': r'vue|__VUE__',
            'Angular': r'angular|ng-app',
            'jQuery': r'jquery|jQuery',
            'Bootstrap': r'bootstrap\.min\.js|bootstrap\.css',
            'Ember': r'ember|Ember',
            'Backbone': r'backbone|Backbone',
        }

        for framework, pattern in patterns.items():
            if re.search(pattern, response_text, re.IGNORECASE):
                js_frameworks.append(framework)

        return js_frameworks

    def _detect_libraries(self, response: requests.Response) -> List[str]:
        """Detect common libraries."""
        libraries = []
        response_text = response.text

        patterns = {
            'jQuery': r'jquery-[\d.]+',
            'Bootstrap': r'bootstrap-[\d.]+',
            'Font Awesome': r'font-awesome|fontawesome',
            'Google Analytics': r'google-analytics|GA_.*?googleanalytics',
            'jQuery UI': r'jquery-ui',
            'Modernizr': r'modernizr',
            'D3.js': r'd3\.js|d3\.min\.js',
            'Lodash': r'lodash',
        }

        for lib, pattern in patterns.items():
            if re.search(pattern, response_text, re.IGNORECASE):
                libraries.append(lib)

        return libraries

    def _compile_technologies(self, results: Dict) -> List[str]:
        """Compile all detected technologies into a list."""
        technologies = []

        for server in results['servers']:
            technologies.append(f"{server['name']} {server.get('version', '')}")

        for cms in results['cms']:
            technologies.append(f"{cms['name']} {cms.get('version', '')}")

        for fw in results['frameworks']:
            technologies.append(f"{fw['name']} {fw.get('version', '')}")

        technologies.extend(results['waf'])
        technologies.extend(results['javascript_frameworks'])
        technologies.extend(results['libraries'])

        return list(set(technologies))


if __name__ == '__main__':
    # Test the fingerprinter
    fingerprinter = WebFingerprinter()

    test_url = "http://example.com"
    results = fingerprinter.scan(
        test_url,
        log_callback=lambda msg, lvl='info': print(f"[{lvl.upper()}] {msg}")
    )

    print("\n" + "="*50)
    print("FINGERPRINT RESULTS")
    print("="*50)
    print(f"Servers: {results['servers']}")
    print(f"CMS: {results['cms']}")
    print(f"Frameworks: {results['frameworks']}")
    print(f"WAF: {results['waf']}")
    print(f"Technologies: {results['technologies']}")
