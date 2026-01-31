"""
JWT Analyzer for ROCKED v2.0
Decode and analyze JWT tokens for vulnerabilities.
"""

import json
import base64
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict


@dataclass
class JWTVulnerability:
    """Structure for JWT vulnerability findings."""
    vulnerability_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    recommendation: str


@dataclass
class JWTAnalysis:
    """Structure for complete JWT analysis."""
    token: str
    header: Dict
    payload: Dict
    signature: str
    is_valid_format: bool
    vulnerabilities: List[JWTVulnerability]
    claims_analysis: Dict
    error_message: str = None

    def to_dict(self) -> dict:
        """Convert to dictionary, handling non-serializable objects."""
        data = {
            'token': self.token,
            'header': self.header,
            'payload': self.payload,
            'signature': self.signature,
            'is_valid_format': self.is_valid_format,
            'vulnerabilities': [
                {
                    'vulnerability_type': v.vulnerability_type,
                    'severity': v.severity,
                    'description': v.description,
                    'recommendation': v.recommendation
                } for v in self.vulnerabilities
            ],
            'claims_analysis': self.claims_analysis,
            'error_message': self.error_message
        }
        return data


class JWTAnalyzer:
    """Analyzer for JWT tokens and vulnerability detection."""

    STANDARD_CLAIMS = {
        'iss': 'Issuer',
        'sub': 'Subject',
        'aud': 'Audience',
        'exp': 'Expiration Time',
        'nbf': 'Not Before',
        'iat': 'Issued At',
        'jti': 'JWT ID'
    }

    WEAK_ALGORITHMS = [
        'none', 'HS256', 'HS384', 'HS512'
    ]

    @staticmethod
    def _base64_decode(data: str) -> str:
        """
        Decode base64url string with proper padding.

        Args:
            data: Base64url encoded string

        Returns:
            Decoded string
        """
        # Add padding if necessary
        padding = 4 - len(data) % 4
        if padding != 4:
            data += '=' * padding

        try:
            return base64.urlsafe_b64decode(data).decode('utf-8')
        except Exception:
            raise ValueError("Failed to decode base64url")

    def decode_token(self, token: str) -> Tuple[Dict, Dict, str, bool]:
        """
        Decode JWT token into header, payload, and signature.

        Args:
            token: JWT token string

        Returns:
            Tuple of (header, payload, signature, is_valid_format)
        """
        try:
            token = token.strip()

            # Check basic JWT format
            if not re.match(r'^[\w\-]+\.[\w\-]+\.[\w\-]*$', token):
                return {}, {}, '', False

            parts = token.split('.')
            if len(parts) != 3:
                return {}, {}, '', False

            header_str, payload_str, signature = parts

            # Decode header
            header = json.loads(self._base64_decode(header_str))

            # Decode payload
            payload = json.loads(self._base64_decode(payload_str))

            return header, payload, signature, True

        except Exception:
            return {}, {}, '', False

    def analyze_token(self, token: str) -> JWTAnalysis:
        """
        Comprehensive JWT analysis including vulnerability detection.

        Args:
            token: JWT token to analyze

        Returns:
            JWTAnalysis with findings
        """
        header, payload, signature, is_valid = self.decode_token(token)
        vulnerabilities = []
        claims_analysis = {}

        if not is_valid:
            return JWTAnalysis(
                token=token,
                header={},
                payload={},
                signature='',
                is_valid_format=False,
                vulnerabilities=[],
                claims_analysis={},
                error_message="Invalid JWT format"
            )

        # Check for vulnerabilities
        vulnerabilities.extend(self._check_algorithm_vulnerabilities(header))
        vulnerabilities.extend(self._check_signature_vulnerabilities(header, signature))
        vulnerabilities.extend(self._check_expiration(payload))
        vulnerabilities.extend(self._check_claims(payload))

        # Analyze claims
        claims_analysis = self._analyze_claims(payload)

        return JWTAnalysis(
            token=token,
            header=header,
            payload=payload,
            signature=signature,
            is_valid_format=is_valid,
            vulnerabilities=vulnerabilities,
            claims_analysis=claims_analysis
        )

    def _check_algorithm_vulnerabilities(self, header: Dict) -> List[JWTVulnerability]:
        """Check for algorithm-related vulnerabilities."""
        vulnerabilities = []
        algorithm = header.get('alg', 'unknown').lower()

        if algorithm == 'none':
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='No Algorithm (None)',
                severity='CRITICAL',
                description='JWT uses "none" algorithm, allowing any party to forge tokens',
                recommendation='Require strong signing algorithm (RS256, RS512, etc.)'
            ))

        elif algorithm.startswith('hs'):
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='Symmetric Algorithm',
                severity='MEDIUM',
                description='Symmetric algorithms (HS256/384/512) use shared secret, vulnerable to brute force',
                recommendation='Use asymmetric algorithms (RS256, RS512, ES256) with public key verification'
            ))

        if 'kid' in header:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='Key ID Present',
                severity='LOW',
                description='Key ID disclosed in header, potential for key confusion attacks',
                recommendation='Validate key ID matches expected value and use proper key selection'
            ))

        return vulnerabilities

    def _check_signature_vulnerabilities(self, header: Dict, signature: str) -> List[JWTVulnerability]:
        """Check for signature-related vulnerabilities."""
        vulnerabilities = []

        if not signature or signature.strip() == '':
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='Missing Signature',
                severity='CRITICAL',
                description='JWT has no signature, token integrity cannot be verified',
                recommendation='Ensure signature is always present and validated'
            ))

        algorithm = header.get('alg', 'unknown').lower()
        if algorithm in ['hs256', 'hs384', 'hs512']:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='Weak Signing',
                severity='MEDIUM',
                description='Using HMAC with shared secret is vulnerable to brute force attacks',
                recommendation='Use RSA or ECDSA with separate public/private keys'
            ))

        return vulnerabilities

    def _check_expiration(self, payload: Dict) -> List[JWTVulnerability]:
        """Check expiration-related vulnerabilities."""
        vulnerabilities = []

        if 'exp' not in payload:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='No Expiration',
                severity='HIGH',
                description='Token has no expiration time, valid indefinitely',
                recommendation='Always include exp claim with appropriate expiration time'
            ))
        else:
            exp_time = payload['exp']
            current_time = datetime.now(timezone.utc).timestamp()

            if isinstance(exp_time, (int, float)):
                if exp_time < current_time:
                    vulnerabilities.append(JWTVulnerability(
                        vulnerability_type='Expired Token',
                        severity='MEDIUM',
                        description='Token has already expired',
                        recommendation='Token should be refreshed or renewed'
                    ))
                elif exp_time - current_time > (365 * 24 * 60 * 60):
                    vulnerabilities.append(JWTVulnerability(
                        vulnerability_type='Long Expiration',
                        severity='MEDIUM',
                        description='Token expiration is more than 1 year in future',
                        recommendation='Use shorter expiration times (1 hour recommended)'
                    ))

        if 'nbf' not in payload:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='No Not-Before Time',
                severity='LOW',
                description='Token has no "not before" time, could be used before creation',
                recommendation='Consider adding nbf claim for additional security'
            ))

        return vulnerabilities

    def _check_claims(self, payload: Dict) -> List[JWTVulnerability]:
        """Check for claim-related vulnerabilities."""
        vulnerabilities = []

        if 'sub' not in payload:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='No Subject Claim',
                severity='LOW',
                description='Token missing subject claim identifying the user',
                recommendation='Always include sub claim for user identification'
            ))

        if not payload:
            vulnerabilities.append(JWTVulnerability(
                vulnerability_type='Empty Payload',
                severity='MEDIUM',
                description='JWT payload is empty, no claims present',
                recommendation='Include relevant claims in token'
            ))

        return vulnerabilities

    def _analyze_claims(self, payload: Dict) -> Dict:
        """Analyze JWT claims for information."""
        analysis = {
            'total_claims': len(payload),
            'standard_claims': {},
            'custom_claims': {},
            'claim_details': {}
        }

        for key, value in payload.items():
            claim_name = self.STANDARD_CLAIMS.get(key, key)

            if key in self.STANDARD_CLAIMS:
                analysis['standard_claims'][key] = {
                    'name': claim_name,
                    'value': value
                }
            else:
                analysis['custom_claims'][key] = {
                    'name': key,
                    'value': value
                }

            # Special handling for time-based claims
            if key in ['exp', 'iat', 'nbf'] and isinstance(value, (int, float)):
                try:
                    dt = datetime.fromtimestamp(value, tz=timezone.utc)
                    analysis['claim_details'][key] = {
                        'timestamp': value,
                        'readable_date': dt.isoformat(),
                        'unix_timestamp': value
                    }
                except:
                    pass

        return analysis

    def get_header_info(self, token: str) -> Dict:
        """Get JWT header information."""
        header, _, _, is_valid = self.decode_token(token)
        return {
            'is_valid': is_valid,
            'header': header if is_valid else {}
        }

    def get_payload_info(self, token: str) -> Dict:
        """Get JWT payload information."""
        _, payload, _, is_valid = self.decode_token(token)
        return {
            'is_valid': is_valid,
            'payload': payload if is_valid else {}
        }

    def verify_token_format(self, token: str) -> Dict:
        """Verify if token has valid JWT format."""
        _, _, _, is_valid = self.decode_token(token)
        return {
            'is_valid_format': is_valid,
            'token_length': len(token),
            'has_three_parts': len(token.split('.')) == 3 if '.' in token else False,
        }

    def check_algorithm(self, token: str) -> Dict:
        """Check and return token algorithm."""
        header, _, _, is_valid = self.decode_token(token)
        if not is_valid:
            return {'error': 'Invalid token format'}

        algorithm = header.get('alg', 'unknown')
        is_weak = algorithm.lower() in self.WEAK_ALGORITHMS

        return {
            'algorithm': algorithm,
            'is_weak': is_weak,
            'recommendation': 'Use RS256 or ES256' if is_weak else 'Algorithm looks good'
        }

    def get_token_summary(self, token: str) -> Dict:
        """Get a summary of token analysis."""
        analysis = self.analyze_token(token)

        return {
            'valid_format': analysis.is_valid_format,
            'algorithm': analysis.header.get('alg', 'unknown'),
            'subject': analysis.payload.get('sub', 'N/A'),
            'issued_at': analysis.payload.get('iat', 'N/A'),
            'expires_at': analysis.payload.get('exp', 'N/A'),
            'vulnerability_count': len(analysis.vulnerabilities),
            'high_severity_count': sum(1 for v in analysis.vulnerabilities if v.severity in ['HIGH', 'CRITICAL']),
        }
