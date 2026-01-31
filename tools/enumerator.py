#!/usr/bin/env python3
"""
Enumerator for ROCKED v2.0
Directory enumeration, port scanning, and subdomain discovery.
"""

import requests
import socket
import time
import threading
from typing import Dict, List, Callable, Optional, Tuple
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import re


class Enumerator:
    """Multi-purpose enumerator for directories, subdomains, and ports."""

    def __init__(self):
        """Initialize the enumerator."""
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 5

        # Common directories to enumerate
        self.common_dirs = [
            '/admin', '/administrator', '/api', '/app', '/assets', '/backup',
            '/bin', '/cache', '/cdn', '/config', '/configs', '/console',
            '/control', '/cp', '/cron', '/css', '/data', '/db', '/debug',
            '/download', '/downloads', '/ftp', '/git', '/health', '/help',
            '/history', '/home', '/images', '/img', '/includes', '/index',
            '/install', '/installer', '/js', '/json', '/license', '/log',
            '/logs', '/mail', '/manage', '/media', '/message', '/metrics',
            '/misc', '/modules', '/mysql', '/old', '/panel', '/path',
            '/pdf', '/phpmyadmin', '/plugin', '/plugins', '/portal', '/private',
            '/profiles', '/project', '/public', '/readme', '/release',
            '/rest', '/restore', '/rss', '/search', '/server', '/service',
            '/settings', '/setup', '/shell', '/site', '/sites', '/sitemap',
            '/sql', '/src', '/ssh', '/ssl', '/stat', '/static', '/stats',
            '/status', '/storage', '/store', '/submit', '/support', '/system',
            '/tar', '/templates', '/test', '/tests', '/tmp', '/uploads',
            '/user', '/users', '/var', '/version', '/video', '/view',
            '/views', '/web', '/webroot', '/wp-admin', '/wp-content', '/wp-includes',
            '/wp-json', '/xmlrpc.php', '/zip'
        ]

        # Common files to enumerate
        self.common_files = [
            '/robots.txt', '/sitemap.xml', '/.git/config', '/.env', '/.htaccess',
            '/web.config', '/config.php', '/database.yml', '/settings.py',
            '/local_settings.py', 'package.json', 'composer.json', 'requirements.txt',
            'Gemfile', '.DS_Store', 'thumbs.db', '/.well-known/assetlinks.json',
            '/manifest.json', 'README.md', 'README.txt', 'LICENSE', 'LICENSE.txt',
            '/.github/workflows', '/Dockerfile', '/.dockerignore'
        ]

        # Common subdomains
        self.common_subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop',
            'ns1', 'webdisk', 'ns2', 'cpanel', 'whm', 'autodiscover',
            'autoconfig', 'api', 'admin', 'test', 'dev', 'staging',
            'blog', 'shop', 'support', 'help', 'docs', 'documentation',
            'cdn', 'static', 'images', 'assets', 'download', 'downloads',
            'git', 'github', 'gitlab', 'jenkins', 'sonar', 'grafana',
            'prometheus', 'kibana', 'elastic', 'influx', 'vault',
            'consul', 'nomad', 'kubernetes', 'k8s', 'docker', 'registry',
            'mirror', 'backup', 'archive', 'media', 'video', 'stream',
            'vpn', 'proxy', 'socks', 'tor', 'ssl', 'secure', 'portal'
        ]

        # Common ports
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 3306,
            3389, 5432, 5984, 6379, 8000, 8080, 8443, 8888, 9000, 9200,
            9300, 27017, 27018, 27019, 50000, 5900, 5901, 5902, 8100,
            8110, 8086, 8161, 8200, 8201, 8686, 8888, 11211, 50070
        ]

    def scan(
        self,
        target: str,
        scan_type: str = 'all',
        options: Optional[Dict] = None,
        log_callback: Optional[Callable] = None
    ) -> Dict:
        """
        Run enumeration scans.

        Args:
            target: Target domain or IP
            scan_type: Type of scan ('directory', 'subdomain', 'port', 'all')
            options: Scan options
            log_callback: Function to call for logging

        Returns:
            Dictionary with enumeration results
        """
        if log_callback is None:
            log_callback = lambda msg, lvl='info': None

        results = {
            'target': target,
            'timestamp': time.time(),
            'directories': [],
            'subdomains': [],
            'ports': [],
            'files': [],
            'scan_type': scan_type
        }

        if options is None:
            options = {
                'wordlist_size': 'small',
                'threads': 10,
                'timeout': 5,
                'dns_resolution': True
            }

        try:
            if scan_type in ['directory', 'all']:
                log_callback("Starting directory enumeration", 'info')
                results['directories'] = self._enumerate_directories(target, options, log_callback)
                log_callback(f"Found {len(results['directories'])} directories", 'info')

            if scan_type in ['subdomain', 'all']:
                log_callback("Starting subdomain discovery", 'info')
                results['subdomains'] = self._enumerate_subdomains(target, options, log_callback)
                log_callback(f"Found {len(results['subdomains'])} subdomains", 'info')

            if scan_type in ['port', 'all']:
                log_callback("Starting port scanning", 'info')
                results['ports'] = self._scan_ports(target, options, log_callback)
                log_callback(f"Found {len(results['ports'])} open ports", 'info')

            if scan_type in ['directory', 'all']:
                log_callback("Enumerating common files", 'info')
                results['files'] = self._enumerate_files(target, options, log_callback)
                log_callback(f"Found {len(results['files'])} accessible files", 'info')

        except Exception as e:
            log_callback(f"Error during enumeration: {str(e)}", 'error')
            results['error'] = str(e)

        return results

    def _enumerate_directories(
        self,
        url: str,
        options: Dict,
        log_callback: Callable
    ) -> List[Dict]:
        """Enumerate web directories."""
        found_dirs = []
        threads = options.get('threads', 10)

        if not url.startswith('http'):
            url = f'http://{url}'

        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {}

            for directory in self.common_dirs:
                future = executor.submit(
                    self._check_directory,
                    base_url,
                    directory
                )
                futures[future] = directory

            for future in as_completed(futures):
                directory = futures[future]
                try:
                    result = future.result()
                    if result:
                        found_dirs.append(result)
                        log_callback(f"Found directory: {result['url']} (Status: {result['status']})", 'info')
                except Exception as e:
                    log_callback(f"Error checking directory {directory}: {str(e)}", 'debug')

        return found_dirs

    def _check_directory(self, base_url: str, directory: str) -> Optional[Dict]:
        """Check if a directory exists."""
        try:
            full_url = urljoin(base_url, directory)
            response = self.session.head(full_url, timeout=self.timeout, verify=False, allow_redirects=True)

            if response.status_code < 400:
                return {
                    'url': full_url,
                    'status': response.status_code,
                    'directory': directory
                }
        except Exception:
            pass

        return None

    def _enumerate_files(
        self,
        url: str,
        options: Dict,
        log_callback: Callable
    ) -> List[Dict]:
        """Enumerate common files."""
        found_files = []
        threads = options.get('threads', 10)

        if not url.startswith('http'):
            url = f'http://{url}'

        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {}

            for file_path in self.common_files:
                future = executor.submit(
                    self._check_file,
                    base_url,
                    file_path
                )
                futures[future] = file_path

            for future in as_completed(futures):
                file_path = futures[future]
                try:
                    result = future.result()
                    if result:
                        found_files.append(result)
                        log_callback(f"Found file: {result['url']} (Status: {result['status']})", 'info')
                except Exception as e:
                    log_callback(f"Error checking file {file_path}: {str(e)}", 'debug')

        return found_files

    def _check_file(self, base_url: str, file_path: str) -> Optional[Dict]:
        """Check if a file exists."""
        try:
            full_url = urljoin(base_url, file_path)
            response = self.session.get(full_url, timeout=self.timeout, verify=False, allow_redirects=True)

            if response.status_code < 400:
                return {
                    'url': full_url,
                    'status': response.status_code,
                    'file': file_path,
                    'size': len(response.content)
                }
        except Exception:
            pass

        return None

    def _enumerate_subdomains(
        self,
        domain: str,
        options: Dict,
        log_callback: Callable
    ) -> List[Dict]:
        """Enumerate subdomains."""
        found_subdomains = []
        threads = options.get('threads', 10)
        dns_resolution = options.get('dns_resolution', True)

        # Remove protocol if present
        domain = domain.replace('http://', '').replace('https://', '').split('/')[0]

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {}

            for subdomain in self.common_subdomains:
                full_subdomain = f"{subdomain}.{domain}"
                future = executor.submit(
                    self._resolve_subdomain,
                    full_subdomain,
                    dns_resolution
                )
                futures[future] = full_subdomain

            for future in as_completed(futures):
                subdomain = futures[future]
                try:
                    result = future.result()
                    if result:
                        found_subdomains.append(result)
                        log_callback(f"Resolved subdomain: {result['subdomain']} -> {result['ip']}", 'info')
                except Exception as e:
                    log_callback(f"Error resolving {subdomain}: {str(e)}", 'debug')

        return found_subdomains

    def _resolve_subdomain(self, subdomain: str, dns_resolution: bool) -> Optional[Dict]:
        """Resolve a subdomain."""
        try:
            if dns_resolution:
                ip = socket.gethostbyname(subdomain)
                return {
                    'subdomain': subdomain,
                    'ip': ip
                }
            else:
                # Try HTTP request
                try:
                    response = requests.head(
                        f'http://{subdomain}',
                        timeout=self.timeout,
                        verify=False
                    )
                    if response.status_code < 400:
                        return {
                            'subdomain': subdomain,
                            'status': response.status_code
                        }
                except Exception:
                    pass

        except socket.gaierror:
            pass
        except Exception:
            pass

        return None

    def _scan_ports(
        self,
        target: str,
        options: Dict,
        log_callback: Callable
    ) -> List[Dict]:
        """Scan common ports."""
        open_ports = []
        threads = options.get('threads', 10)

        # Remove protocol if present
        target = target.replace('http://', '').replace('https://', '').split('/')[0]

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {}

            for port in self.common_ports:
                future = executor.submit(
                    self._check_port,
                    target,
                    port
                )
                futures[future] = port

            for future in as_completed(futures):
                port = futures[future]
                try:
                    result = future.result()
                    if result:
                        open_ports.append(result)
                        service = self._get_service_name(result['port'])
                        log_callback(f"Port {result['port']} is open ({service})", 'info')
                except Exception as e:
                    log_callback(f"Error scanning port {port}: {str(e)}", 'debug')

        return open_ports

    def _check_port(self, target: str, port: int) -> Optional[Dict]:
        """Check if a port is open."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((target, port))
            sock.close()

            if result == 0:
                return {
                    'host': target,
                    'port': port,
                    'status': 'open'
                }
        except Exception:
            pass

        return None

    def _get_service_name(self, port: int) -> str:
        """Get common service name for a port."""
        services = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            465: 'SMTPS',
            587: 'SMTP',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5984: 'CouchDB',
            6379: 'Redis',
            8000: 'HTTP-Alt',
            8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt',
            9000: 'SugarCRM',
            9200: 'Elasticsearch',
            27017: 'MongoDB',
            50000: 'SAP'
        }
        return services.get(port, 'Unknown')


if __name__ == '__main__':
    # Test the enumerator
    enumerator = Enumerator()

    test_target = "example.com"
    results = enumerator.scan(
        test_target,
        scan_type='all',
        log_callback=lambda msg, lvl='info': print(f"[{lvl.upper()}] {msg}")
    )

    print("\n" + "="*50)
    print("ENUMERATION RESULTS")
    print("="*50)
    print(f"Directories found: {len(results['directories'])}")
    print(f"Subdomains found: {len(results['subdomains'])}")
    print(f"Ports open: {len(results['ports'])}")
    print(f"Files found: {len(results['files'])}")
