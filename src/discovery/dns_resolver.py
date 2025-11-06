"""
Async DNS resolver for high-throughput resolution.
"""

import asyncio
import aiodns
from typing import List
import structlog

logger = structlog.get_logger()


class DNSResolver:
    """
    High-performance async DNS resolver.

    Uses aiodns for fast concurrent resolution.
    """

    def __init__(self, timeout: int = 5, max_concurrent: int = 100):
        self.timeout = timeout
        self.max_concurrent = max_concurrent

    def resolve(self, domain: str) -> List[str]:
        """
        Resolve a single domain to IP addresses (sync wrapper).

        Args:
            domain: Domain to resolve

        Returns:
            List of IP addresses
        """
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        return loop.run_until_complete(self._async_resolve(domain))

    async def _async_resolve(self, domain: str) -> List[str]:
        """Async resolve domain to IPs."""
        resolver = aiodns.DNSResolver(timeout=self.timeout)

        try:
            # Try A record
            result = await resolver.query(domain, "A")
            ips = [r.host for r in result]
            return ips
        except (aiodns.error.DNSError, asyncio.TimeoutError) as e:
            logger.debug("DNS resolution failed", domain=domain, error=str(e))
            return []

    async def resolve_many(self, domains: List[str]) -> dict[str, List[str]]:
        """
        Resolve multiple domains concurrently.

        Args:
            domains: List of domains to resolve

        Returns:
            Dict mapping domain to list of IPs
        """
        semaphore = asyncio.Semaphore(self.max_concurrent)

        async def resolve_with_semaphore(domain: str) -> tuple[str, List[str]]:
            async with semaphore:
                ips = await self._async_resolve(domain)
                return domain, ips

        tasks = [resolve_with_semaphore(domain) for domain in domains]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Build result dict
        resolved = {}
        for result in results:
            if isinstance(result, tuple):
                domain, ips = result
                resolved[domain] = ips

        return resolved
