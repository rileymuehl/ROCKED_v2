"""
Hash Toolkit for ROCKED v2.0
Identify hash types and generate various hashes for security testing.
"""

import hashlib
import hmac
import re
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from enum import Enum


class HashType(Enum):
    """Enumeration of supported hash types."""
    MD5 = 'MD5'
    SHA1 = 'SHA1'
    SHA224 = 'SHA224'
    SHA256 = 'SHA256'
    SHA384 = 'SHA384'
    SHA512 = 'SHA512'
    NTLM = 'NTLM'
    BLAKE2B = 'BLAKE2B'
    BLAKE2S = 'BLAKE2S'
    UNKNOWN = 'UNKNOWN'


@dataclass
class HashAnalysis:
    """Structure for hash analysis results."""
    input_text: str
    hash_value: str
    detected_types: List[str]
    length: int
    pattern: str
    confidence: float
    additional_info: Dict = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class GeneratedHash:
    """Structure for generated hash results."""
    original_text: str
    hash_value: str
    hash_type: str
    success: bool
    error_message: str = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


class HashToolkit:
    """Toolkit for hash identification and generation."""

    # Hash pattern database for identification
    HASH_PATTERNS = {
        'MD5': {
            'pattern': r'^[a-fA-F0-9]{32}$',
            'length': 32,
            'confidence': 0.95
        },
        'SHA1': {
            'pattern': r'^[a-fA-F0-9]{40}$',
            'length': 40,
            'confidence': 0.95
        },
        'SHA224': {
            'pattern': r'^[a-fA-F0-9]{56}$',
            'length': 56,
            'confidence': 0.85
        },
        'SHA256': {
            'pattern': r'^[a-fA-F0-9]{64}$',
            'length': 64,
            'confidence': 0.95
        },
        'SHA384': {
            'pattern': r'^[a-fA-F0-9]{96}$',
            'length': 96,
            'confidence': 0.95
        },
        'SHA512': {
            'pattern': r'^[a-fA-F0-9]{128}$',
            'length': 128,
            'confidence': 0.95
        },
        'BLAKE2B': {
            'pattern': r'^[a-fA-F0-9]{128}$',
            'length': 128,
            'confidence': 0.70
        },
        'BLAKE2S': {
            'pattern': r'^[a-fA-F0-9]{64}$',
            'length': 64,
            'confidence': 0.70
        },
        'NTLM': {
            'pattern': r'^[a-fA-F0-9]{32}$',
            'length': 32,
            'confidence': 0.60
        },
        'MYSQL41': {
            'pattern': r'^\*[a-fA-F0-9]{40}$',
            'length': 41,
            'confidence': 0.95
        },
        'BCRYPT': {
            'pattern': r'^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$',
            'length': None,
            'confidence': 0.98
        },
        'ARGON2': {
            'pattern': r'^\$argon2[id]{1,2}\$v=\d+\$m=\d+,t=\d+,p=\d+\$',
            'length': None,
            'confidence': 0.98
        },
    }

    @staticmethod
    def generate_md5(text: str) -> GeneratedHash:
        """Generate MD5 hash."""
        try:
            hash_value = hashlib.md5(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='MD5',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='MD5',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_sha1(text: str) -> GeneratedHash:
        """Generate SHA1 hash."""
        try:
            hash_value = hashlib.sha1(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='SHA1',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='SHA1',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_sha224(text: str) -> GeneratedHash:
        """Generate SHA224 hash."""
        try:
            hash_value = hashlib.sha224(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='SHA224',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='SHA224',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_sha256(text: str) -> GeneratedHash:
        """Generate SHA256 hash."""
        try:
            hash_value = hashlib.sha256(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='SHA256',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='SHA256',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_sha384(text: str) -> GeneratedHash:
        """Generate SHA384 hash."""
        try:
            hash_value = hashlib.sha384(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='SHA384',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='SHA384',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_sha512(text: str) -> GeneratedHash:
        """Generate SHA512 hash."""
        try:
            hash_value = hashlib.sha512(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='SHA512',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='SHA512',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_blake2b(text: str) -> GeneratedHash:
        """Generate BLAKE2b hash."""
        try:
            hash_value = hashlib.blake2b(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='BLAKE2B',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='BLAKE2B',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_blake2s(text: str) -> GeneratedHash:
        """Generate BLAKE2s hash."""
        try:
            hash_value = hashlib.blake2s(text.encode()).hexdigest()
            return GeneratedHash(
                original_text=text,
                hash_value=hash_value,
                hash_type='BLAKE2S',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='BLAKE2S',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_hmac_sha256(text: str, key: str) -> GeneratedHash:
        """Generate HMAC-SHA256 hash."""
        try:
            hash_value = hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()
            return GeneratedHash(
                original_text=f"{text} (key: {key})",
                hash_value=hash_value,
                hash_type='HMAC-SHA256',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='HMAC-SHA256',
                success=False,
                error_message=str(e)
            )

    @staticmethod
    def generate_hmac_sha512(text: str, key: str) -> GeneratedHash:
        """Generate HMAC-SHA512 hash."""
        try:
            hash_value = hmac.new(key.encode(), text.encode(), hashlib.sha512).hexdigest()
            return GeneratedHash(
                original_text=f"{text} (key: {key})",
                hash_value=hash_value,
                hash_type='HMAC-SHA512',
                success=True
            )
        except Exception as e:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type='HMAC-SHA512',
                success=False,
                error_message=str(e)
            )

    def identify_hash(self, hash_value: str) -> HashAnalysis:
        """
        Identify hash type by pattern matching.

        Args:
            hash_value: The hash to identify

        Returns:
            HashAnalysis with detected types
        """
        hash_value = hash_value.strip()
        detected_types = []
        highest_confidence = 0.0
        matched_length = len(hash_value)

        for hash_type, pattern_info in self.HASH_PATTERNS.items():
            if re.match(pattern_info['pattern'], hash_value):
                detected_types.append(hash_type)
                if pattern_info['confidence'] > highest_confidence:
                    highest_confidence = pattern_info['confidence']

        if not detected_types:
            detected_types.append('UNKNOWN')
            highest_confidence = 0.0

        return HashAnalysis(
            input_text=hash_value,
            hash_value=hash_value,
            detected_types=detected_types,
            length=matched_length,
            pattern='hexadecimal' if re.match(r'^[a-fA-F0-9]+$', hash_value) else 'mixed/special',
            confidence=highest_confidence,
            additional_info={
                'is_hex': bool(re.match(r'^[a-fA-F0-9]+$', hash_value)),
                'all_uppercase': hash_value.isupper(),
                'all_lowercase': hash_value.islower(),
            }
        )

    def generate_all_hashes(self, text: str) -> Dict[str, GeneratedHash]:
        """
        Generate all available hash types for input text.

        Args:
            text: Text to hash

        Returns:
            Dictionary of hash type to GeneratedHash
        """
        return {
            'MD5': self.generate_md5(text),
            'SHA1': self.generate_sha1(text),
            'SHA224': self.generate_sha224(text),
            'SHA256': self.generate_sha256(text),
            'SHA384': self.generate_sha384(text),
            'SHA512': self.generate_sha512(text),
            'BLAKE2B': self.generate_blake2b(text),
            'BLAKE2S': self.generate_blake2s(text),
        }

    def generate_hash(self, text: str, hash_type: str = 'SHA256') -> GeneratedHash:
        """
        Generate hash of specified type.

        Args:
            text: Text to hash
            hash_type: Type of hash to generate

        Returns:
            GeneratedHash result
        """
        hash_generators = {
            'MD5': self.generate_md5,
            'SHA1': self.generate_sha1,
            'SHA224': self.generate_sha224,
            'SHA256': self.generate_sha256,
            'SHA384': self.generate_sha384,
            'SHA512': self.generate_sha512,
            'BLAKE2B': self.generate_blake2b,
            'BLAKE2S': self.generate_blake2s,
        }

        generator = hash_generators.get(hash_type.upper())
        if generator:
            return generator(text)
        else:
            return GeneratedHash(
                original_text=text,
                hash_value='',
                hash_type=hash_type,
                success=False,
                error_message=f"Unsupported hash type: {hash_type}"
            )

    def get_supported_hash_types(self) -> List[str]:
        """Get list of supported hash types."""
        return [
            'MD5', 'SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512',
            'BLAKE2B', 'BLAKE2S', 'HMAC-SHA256', 'HMAC-SHA512'
        ]

    def compare_hashes(self, hash1: str, hash2: str) -> Dict[str, any]:
        """
        Compare two hashes and determine if they might be the same type.

        Args:
            hash1: First hash
            hash2: Second hash

        Returns:
            Comparison results
        """
        analysis1 = self.identify_hash(hash1)
        analysis2 = self.identify_hash(hash2)

        common_types = set(analysis1.detected_types) & set(analysis2.detected_types)

        return {
            'hash1_types': analysis1.detected_types,
            'hash2_types': analysis2.detected_types,
            'common_types': list(common_types),
            'match': hash1.lower() == hash2.lower(),
            'length_match': analysis1.length == analysis2.length,
        }
