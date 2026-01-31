"""
ROCKED v2.0 Tools Package
Security testing and analysis toolkit modules.
"""

# Core scanning tools
from .sqli_scanner import SQLiScanner
from .web_fingerprint import WebFingerprinter
from .enumerator import Enumerator
from .vuln_lookup import VulnLookup

# Utility tools
from .payload_toolkit import PayloadToolkit, PayloadResult
from .hash_toolkit import HashToolkit, HashAnalysis, GeneratedHash, HashType
from .jwt_analyzer import JWTAnalyzer, JWTAnalysis, JWTVulnerability
from .request_builder import RequestBuilder, HTTPRequest, HTTPResponse, RequestLog
from .report_generator import ReportGenerator, Finding

__version__ = '2.0.0'
__author__ = 'ROCKED Team'

__all__ = [
    # Scanners
    'SQLiScanner',
    'WebFingerprinter',
    'Enumerator',
    'VulnLookup',
    # Utility tools
    'PayloadToolkit',
    'PayloadResult',
    'HashToolkit',
    'HashAnalysis',
    'GeneratedHash',
    'HashType',
    'JWTAnalyzer',
    'JWTAnalysis',
    'JWTVulnerability',
    'RequestBuilder',
    'HTTPRequest',
    'HTTPResponse',
    'RequestLog',
    'ReportGenerator',
    'Finding',
]
