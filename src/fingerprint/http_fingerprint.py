"""
HTTP fingerprinting to detect technologies and frameworks.
"""

import httpx
import asyncio
from typing import Dict, Any, List
import structlog
from src.config.settings import settings

logger = structlog.get_logger()


class HTTPFingerprinter:
    """
    Fingerprint web technologies via HTTP headers and content.

    Detects:
    - Web servers (nginx, apache, etc.)
    - Frameworks (express, django, etc.)
    - CDNs (cloudflare, akamai, etc.)
    - Cloud platforms (AWS, GCP, Azure)
    """

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            verify=False,  # Allow self-signed certs for testing
            headers={"User-Agent": settings.USER_AGENT},
        )

    async def fingerprint(self, url: str) -> Dict[str, Any]:
        """
        Fingerprint a URL via HTTP/HTTPS probes.

        Args:
            url: URL to fingerprint (must include scheme)

        Returns:
            Dict with fingerprint data
        """
        logger.info("Fingerprinting URL", url=url)

        fingerprint = {
            "url": url,
            "technologies": [],
            "frameworks": [],
            "cdn": None,
            "cloud": None,
            "http_status": None,
            "http_title": None,
            "http_headers": {},
            "server": None,
            "powered_by": None,
        }

        try:
            response = await self.client.get(url)
            fingerprint["http_status"] = response.status_code
            fingerprint["http_headers"] = dict(response.headers)

            # Extract server header
            server = response.headers.get("server", "")
            fingerprint["server"] = server
            if server:
                fingerprint["technologies"].append(self._parse_server_header(server))

            # Extract X-Powered-By
            powered_by = response.headers.get("x-powered-by", "")
            fingerprint["powered_by"] = powered_by
            if powered_by:
                fingerprint["frameworks"].append(powered_by)

            # Detect CDN from headers
            cdn = self._detect_cdn(response.headers)
            if cdn:
                fingerprint["cdn"] = cdn

            # Extract title from HTML
            if "text/html" in response.headers.get("content-type", ""):
                title = self._extract_title(response.text)
                fingerprint["title"] = title

            # Detect cloud platform
            cloud = self._detect_cloud(response.headers)
            if cloud:
                fingerprint["cloud"] = cloud

            logger.info(
                "Fingerprinting completed",
                url=url,
                status=response.status_code,
                server=server,
                cdn=cdn,
            )

        except httpx.TimeoutException:
            logger.warning("Fingerprint timeout", url=url)
            fingerprint["error"] = "timeout"
        except httpx.RequestError as e:
            logger.warning("Fingerprint error", url=url, error=str(e))
            fingerprint["error"] = str(e)
        except Exception as e:
            logger.error("Unexpected fingerprint error", url=url, error=str(e))
            fingerprint["error"] = str(e)

        return fingerprint

    def _parse_server_header(self, server: str) -> str:
        """Extract server technology from Server header."""
        server_lower = server.lower()
        if "nginx" in server_lower:
            return "nginx"
        elif "apache" in server_lower:
            return "apache"
        elif "cloudflare" in server_lower:
            return "cloudflare"
        elif "microsoft" in server_lower or "iis" in server_lower:
            return "iis"
        return server.split("/")[0] if "/" in server else server

    def _detect_cdn(self, headers: httpx.Headers) -> str | None:
        """Detect CDN from response headers."""
        header_str = str(headers).lower()

        if "cf-ray" in header_str or "cloudflare" in header_str:
            return "cloudflare"
        elif "akamai" in header_str:
            return "akamai"
        elif "fastly" in header_str:
            return "fastly"
        elif "x-amz-cf-id" in header_str:
            return "cloudfront"

        return None

    def _detect_cloud(self, headers: httpx.Headers) -> str | None:
        """Detect cloud platform from headers."""
        header_str = str(headers).lower()

        if "x-amz" in header_str or "cloudfront" in header_str:
            return "aws"
        elif "x-goog" in header_str:
            return "gcp"
        elif "x-azure" in header_str or "x-ms" in header_str:
            return "azure"

        return None

    def _extract_title(self, html: str) -> str | None:
        """Extract title from HTML (simple regex, not parser)."""
        import re

        match = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE)
        if match:
            return match.group(1).strip()[:200]  # Limit length
        return None

    async def close(self):
        """Close HTTP client."""
        await self.client.aclose()
