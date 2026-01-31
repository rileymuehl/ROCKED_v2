"""
Request Builder for ROCKED v2.0
Build and send custom HTTP requests with history tracking.
"""

import requests
import json
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict, field
from datetime import datetime
from urllib.parse import urljoin, urlparse
import ssl
import urllib3

# Disable SSL warnings for testing
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class HTTPRequest:
    """Structure for HTTP request details."""
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    data: Optional[str] = None
    params: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    auth: Optional[Tuple[str, str]] = None
    timeout: int = 30
    verify_ssl: bool = False

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        data = asdict(self)
        data['auth'] = str(self.auth) if self.auth else None
        return data


@dataclass
class HTTPResponse:
    """Structure for HTTP response details."""
    status_code: int
    headers: Dict[str, str]
    body: str
    content_type: str
    response_time: float
    size: int
    cookies: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class RequestLog:
    """Structure for request history log."""
    timestamp: str
    request: HTTPRequest
    response: Optional[HTTPResponse]
    error: Optional[str] = None
    duration: float = 0.0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            'timestamp': self.timestamp,
            'request': self.request.to_dict(),
            'response': self.response.to_dict() if self.response else None,
            'error': self.error,
            'duration': self.duration
        }


class RequestBuilder:
    """Build and send HTTP requests with history tracking."""

    def __init__(self, max_history: int = 100):
        """
        Initialize RequestBuilder.

        Args:
            max_history: Maximum number of requests to keep in history
        """
        self.max_history = max_history
        self.history: List[RequestLog] = []
        self.default_headers = {
            'User-Agent': 'ROCKED-v2.0/1.0'
        }

    def set_default_header(self, key: str, value: str) -> None:
        """Set a default header for all requests."""
        self.default_headers[key] = value

    def remove_default_header(self, key: str) -> None:
        """Remove a default header."""
        if key in self.default_headers:
            del self.default_headers[key]

    def get_default_headers(self) -> Dict[str, str]:
        """Get all default headers."""
        return self.default_headers.copy()

    def _merge_headers(self, custom_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        """Merge default headers with custom headers."""
        headers = self.default_headers.copy()
        if custom_headers:
            headers.update(custom_headers)
        return headers

    def _add_to_history(self, log: RequestLog) -> None:
        """Add request to history and maintain max size."""
        self.history.append(log)
        if len(self.history) > self.max_history:
            self.history.pop(0)

    def send_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        params: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        auth: Optional[Tuple[str, str]] = None,
        timeout: int = 30,
        verify_ssl: bool = False,
        allow_redirects: bool = True
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """
        Send HTTP request and return response.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            url: Target URL
            headers: Custom headers
            data: Request body
            params: Query parameters
            cookies: Cookies to send
            auth: Basic authentication (username, password)
            timeout: Request timeout in seconds
            verify_ssl: Verify SSL certificate
            allow_redirects: Follow redirects

        Returns:
            Tuple of (HTTPResponse, error_message)
        """
        merged_headers = self._merge_headers(headers)
        start_time = datetime.now()

        http_request = HTTPRequest(
            method=method.upper(),
            url=url,
            headers=merged_headers,
            data=data,
            params=params or {},
            cookies=cookies or {},
            auth=auth,
            timeout=timeout,
            verify_ssl=verify_ssl
        )

        try:
            response = requests.request(
                method=method.upper(),
                url=url,
                headers=merged_headers,
                data=data,
                params=params,
                cookies=cookies,
                auth=auth,
                timeout=timeout,
                verify=verify_ssl,
                allow_redirects=allow_redirects
            )

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            http_response = HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                body=response.text,
                content_type=response.headers.get('Content-Type', 'text/plain'),
                response_time=duration,
                size=len(response.content),
                cookies=dict(response.cookies)
            )

            log = RequestLog(
                timestamp=start_time.isoformat(),
                request=http_request,
                response=http_response,
                duration=duration
            )
            self._add_to_history(log)

            return http_response, None

        except requests.exceptions.Timeout:
            error_msg = f"Request timeout after {timeout} seconds"
            log = RequestLog(
                timestamp=datetime.now().isoformat(),
                request=http_request,
                response=None,
                error=error_msg,
                duration=(datetime.now() - start_time).total_seconds()
            )
            self._add_to_history(log)
            return None, error_msg

        except requests.exceptions.ConnectionError as e:
            error_msg = f"Connection error: {str(e)}"
            log = RequestLog(
                timestamp=datetime.now().isoformat(),
                request=http_request,
                response=None,
                error=error_msg,
                duration=(datetime.now() - start_time).total_seconds()
            )
            self._add_to_history(log)
            return None, error_msg

        except requests.exceptions.RequestException as e:
            error_msg = f"Request error: {str(e)}"
            log = RequestLog(
                timestamp=datetime.now().isoformat(),
                request=http_request,
                response=None,
                error=error_msg,
                duration=(datetime.now() - start_time).total_seconds()
            )
            self._add_to_history(log)
            return None, error_msg

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            log = RequestLog(
                timestamp=datetime.now().isoformat(),
                request=http_request,
                response=None,
                error=error_msg,
                duration=(datetime.now() - start_time).total_seconds()
            )
            self._add_to_history(log)
            return None, error_msg

    def get_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send GET request."""
        return self.send_request('GET', url, headers=headers, params=params, **kwargs)

    def post_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send POST request."""
        if headers is None:
            headers = {}
        if 'Content-Type' not in headers:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        return self.send_request('POST', url, headers=headers, data=data, **kwargs)

    def put_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send PUT request."""
        if headers is None:
            headers = {}
        if 'Content-Type' not in headers:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        return self.send_request('PUT', url, headers=headers, data=data, **kwargs)

    def delete_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send DELETE request."""
        return self.send_request('DELETE', url, headers=headers, **kwargs)

    def patch_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send PATCH request."""
        if headers is None:
            headers = {}
        if 'Content-Type' not in headers:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        return self.send_request('PATCH', url, headers=headers, data=data, **kwargs)

    def head_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send HEAD request."""
        return self.send_request('HEAD', url, headers=headers, **kwargs)

    def post_json(
        self,
        url: str,
        json_data: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> Tuple[Optional[HTTPResponse], Optional[str]]:
        """Send POST request with JSON data."""
        if headers is None:
            headers = {}
        headers['Content-Type'] = 'application/json'
        data = json.dumps(json_data)
        return self.send_request('POST', url, headers=headers, data=data, **kwargs)

    def get_history(self, limit: Optional[int] = None) -> List[RequestLog]:
        """
        Get request history.

        Args:
            limit: Maximum number of records to return

        Returns:
            List of RequestLog entries
        """
        if limit is None:
            return self.history.copy()
        return self.history[-limit:]

    def clear_history(self) -> None:
        """Clear request history."""
        self.history = []

    def get_history_summary(self) -> Dict:
        """Get summary of request history."""
        total_requests = len(self.history)
        successful = sum(1 for log in self.history if log.response and log.response.status_code < 400)
        failed = sum(1 for log in self.history if log.error or (log.response and log.response.status_code >= 400))

        avg_response_time = 0
        if self.history:
            avg_response_time = sum(log.duration for log in self.history if log.duration) / len(
                [log for log in self.history if log.duration]
            )

        return {
            'total_requests': total_requests,
            'successful': successful,
            'failed': failed,
            'average_response_time': round(avg_response_time, 3),
            'status_codes': self._get_status_code_summary()
        }

    def _get_status_code_summary(self) -> Dict[int, int]:
        """Get count of each status code."""
        summary = {}
        for log in self.history:
            if log.response:
                code = log.response.status_code
                summary[code] = summary.get(code, 0) + 1
        return summary

    def export_history_json(self) -> str:
        """Export request history as JSON."""
        history_data = [log.to_dict() for log in self.history]
        return json.dumps(history_data, indent=2)

    def export_history_csv(self) -> str:
        """Export request history as CSV."""
        import csv
        from io import StringIO

        output = StringIO()
        writer = csv.writer(output)

        # Write header
        writer.writerow([
            'Timestamp', 'Method', 'URL', 'Status Code', 'Response Time (s)',
            'Response Size (bytes)', 'Error'
        ])

        # Write data
        for log in self.history:
            writer.writerow([
                log.timestamp,
                log.request.method,
                log.request.url,
                log.response.status_code if log.response else 'N/A',
                round(log.duration, 3),
                log.response.size if log.response else 0,
                log.error or ''
            ])

        return output.getvalue()

    def find_requests_by_url(self, url_pattern: str) -> List[RequestLog]:
        """Find requests by URL pattern."""
        import re
        pattern = re.compile(url_pattern)
        return [log for log in self.history if pattern.search(log.request.url)]

    def find_requests_by_method(self, method: str) -> List[RequestLog]:
        """Find requests by HTTP method."""
        return [log for log in self.history if log.request.method.upper() == method.upper()]

    def find_requests_by_status(self, status_code: int) -> List[RequestLog]:
        """Find requests by status code."""
        return [log for log in self.history if log.response and log.response.status_code == status_code]
