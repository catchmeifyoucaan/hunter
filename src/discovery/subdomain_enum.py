"""
Subdomain enumeration using multiple tools.
"""

import subprocess
import json
from typing import List, Set
from pathlib import Path
import structlog
from src.config.settings import settings

logger = structlog.get_logger()


class SubdomainEnumerator:
    """
    Orchestrates subdomain enumeration using multiple tools.

    Combines results from:
    - subfinder
    - amass (passive mode)
    - custom sources
    """

    def __init__(self):
        self.subfinder_bin = settings.SUBFINDER_BINARY
        self.amass_bin = settings.AMASS_BINARY

    def enumerate(self, domain: str) -> Set[str]:
        """
        Enumerate subdomains for a domain using multiple tools.

        Args:
            domain: Root domain to enumerate

        Returns:
            Set of unique subdomains
        """
        logger.info("Enumerating subdomains", domain=domain)

        subdomains: Set[str] = set()

        # Run subfinder
        subfinder_results = self._run_subfinder(domain)
        subdomains.update(subfinder_results)
        logger.info("Subfinder completed", domain=domain, found=len(subfinder_results))

        # Run amass (passive mode only)
        amass_results = self._run_amass(domain)
        subdomains.update(amass_results)
        logger.info("Amass completed", domain=domain, found=len(amass_results))

        # Add the root domain itself
        subdomains.add(domain)

        logger.info("Enumeration complete", domain=domain, total_unique=len(subdomains))

        return subdomains

    def _run_subfinder(self, domain: str) -> Set[str]:
        """Run subfinder to enumerate subdomains."""
        try:
            if not Path(self.subfinder_bin).exists():
                logger.warning("Subfinder binary not found", path=self.subfinder_bin)
                return set()

            result = subprocess.run(
                [self.subfinder_bin, "-d", domain, "-silent", "-json"],
                capture_output=True,
                text=True,
                timeout=settings.DISCOVERY_TIMEOUT,
            )

            subdomains = set()
            for line in result.stdout.strip().split("\n"):
                if line:
                    try:
                        data = json.loads(line)
                        if "host" in data:
                            subdomains.add(data["host"])
                    except json.JSONDecodeError:
                        # Some versions output plain text
                        if line.strip():
                            subdomains.add(line.strip())

            return subdomains

        except subprocess.TimeoutExpired:
            logger.error("Subfinder timeout", domain=domain)
            return set()
        except Exception as e:
            logger.error("Subfinder error", domain=domain, error=str(e))
            return set()

    def _run_amass(self, domain: str) -> Set[str]:
        """Run amass in passive mode to enumerate subdomains."""
        try:
            if not Path(self.amass_bin).exists():
                logger.warning("Amass binary not found", path=self.amass_bin)
                return set()

            # Passive enumeration only (safe)
            result = subprocess.run(
                [self.amass_bin, "enum", "-passive", "-d", domain, "-json"],
                capture_output=True,
                text=True,
                timeout=settings.DISCOVERY_TIMEOUT,
            )

            subdomains = set()
            for line in result.stdout.strip().split("\n"):
                if line:
                    try:
                        data = json.loads(line)
                        if "name" in data:
                            subdomains.add(data["name"])
                    except json.JSONDecodeError:
                        continue

            return subdomains

        except subprocess.TimeoutExpired:
            logger.error("Amass timeout", domain=domain)
            return set()
        except Exception as e:
            logger.error("Amass error", domain=domain, error=str(e))
            return set()
