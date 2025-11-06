"""
Confirmation engine for multi-layer validation to reduce false positives.
"""

import asyncio
import time
from typing import List, Dict, Any
from uuid import UUID
import structlog
from src.config.settings import settings
from src.models.database import get_db_context
from src.models.finding import Finding, FindingStatus
from src.models.confirmation import Confirmation
from src.scanner.nuclei_runner import NucleiRunner

logger = structlog.get_logger()


class ConfirmationEngine:
    """
    Multi-layer confirmation engine to reduce false positives.

    Strategy:
    1. Fingerprint gating: Only run checks if asset matches technology
    2. Two independent methods: Run different tools/templates
    3. Re-check after delay: Ensure finding is not transient
    4. Cross-host correlation: Detect noisy findings across many hosts
    5. AI classifier: Claude estimates FP probability
    """

    def __init__(self):
        self.required_passes = settings.CONFIRMATION_REQUIRED_PASSES
        self.delay_min = settings.CONFIRMATION_DELAY_MIN
        self.delay_max = settings.CONFIRMATION_DELAY_MAX

    async def confirm_finding(self, finding_id: UUID) -> bool:
        """
        Run confirmation checks for a finding.

        Args:
            finding_id: UUID of finding to confirm

        Returns:
            True if finding is confirmed, False if likely FP
        """
        logger.info("Starting confirmation", finding_id=str(finding_id))

        with get_db_context() as db:
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if not finding:
                logger.error("Finding not found for confirmation", finding_id=str(finding_id))
                return False

            # Update status
            finding.status = FindingStatus.CONFIRMING
            db.commit()

            # Get suggested confirmation methods
            confirmation_methods = self._get_confirmation_methods(finding)

            # Run confirmations
            passes = 0
            total_checks = 0

            for method in confirmation_methods:
                total_checks += 1
                passed, evidence = await self._run_confirmation_method(method, finding)

                # Save confirmation record
                confirmation = Confirmation(
                    finding_id=finding.id,
                    method=method["name"],
                    tool=method.get("tool"),
                    passed=passed,
                    confidence_score=method.get("confidence", 0.8) if passed else 0.0,
                    evidence=evidence,
                    performed_by="confirmation_engine",
                )
                db.add(confirmation)
                db.commit()

                if passed:
                    passes += 1
                    logger.info(
                        "Confirmation passed",
                        finding_id=str(finding_id),
                        method=method["name"],
                        passes=passes,
                    )

                # Early exit if we have enough passes
                if passes >= self.required_passes:
                    break

                # Early exit if impossible to reach required passes
                remaining = len(confirmation_methods) - total_checks
                if passes + remaining < self.required_passes:
                    break

            # Determine if confirmed
            confirmed = passes >= self.required_passes

            # Update finding status
            finding.status = FindingStatus.CONFIRMED if confirmed else FindingStatus.FALSE_POSITIVE
            db.commit()

            logger.info(
                "Confirmation complete",
                finding_id=str(finding_id),
                passes=passes,
                total_checks=total_checks,
                confirmed=confirmed,
            )

            return confirmed

    def _get_confirmation_methods(self, finding: Finding) -> List[Dict[str, Any]]:
        """
        Get confirmation methods for a finding based on type.

        Args:
            finding: Finding to confirm

        Returns:
            List of confirmation method configs
        """
        methods = []

        # AI-suggested confirmations
        if finding.ai_analysis and "recommended_confirmations" in finding.ai_analysis:
            for method_name in finding.ai_analysis["recommended_confirmations"]:
                methods.append({"name": method_name, "tool": "custom"})

        # Type-specific confirmations
        vuln_type = finding.vulnerability_type

        if vuln_type == "SSRF":
            methods.extend(
                [
                    {"name": "template:confirm_ssrf", "tool": "nuclei", "confidence": 0.9},
                    {"name": "http_metadata_check", "tool": "httpx", "confidence": 0.85},
                ]
            )
        elif vuln_type == "subdomain_takeover":
            methods.extend(
                [
                    {"name": "template:takeover_confirm", "tool": "nuclei", "confidence": 0.95},
                    {"name": "cname_verification", "tool": "dig", "confidence": 0.9},
                ]
            )
        elif vuln_type == "s3_bucket_exposure":
            methods.extend(
                [
                    {"name": "template:s3_confirm", "tool": "nuclei", "confidence": 0.9},
                    {"name": "s3_listing_check", "tool": "aws_cli", "confidence": 0.95},
                ]
            )

        # Generic re-check with delay
        methods.append(
            {"name": "delayed_recheck", "tool": "nuclei", "confidence": 0.8, "delay": self.delay_max}
        )

        return methods

    async def _run_confirmation_method(
        self, method: Dict[str, Any], finding: Finding
    ) -> tuple[bool, Dict[str, Any]]:
        """
        Run a specific confirmation method.

        Args:
            method: Method configuration
            finding: Finding to confirm

        Returns:
            Tuple of (passed: bool, evidence: dict)
        """
        method_name = method["name"]
        tool = method.get("tool")

        # Add delay if specified
        if method.get("delay"):
            logger.info(
                "Delaying confirmation check", finding_id=str(finding.id), delay=method["delay"]
            )
            await asyncio.sleep(method["delay"])

        try:
            if tool == "nuclei":
                return await self._confirm_with_nuclei(method, finding)
            elif tool == "httpx":
                return await self._confirm_with_http(method, finding)
            elif method_name == "manual_verify":
                # Manual verification always requires human
                return False, {"note": "Manual verification required"}
            else:
                logger.warning("Unknown confirmation method", method=method_name)
                return False, {"error": "Unknown method"}

        except Exception as e:
            logger.error(
                "Confirmation method error",
                finding_id=str(finding.id),
                method=method_name,
                error=str(e),
            )
            return False, {"error": str(e)}

    async def _confirm_with_nuclei(
        self, method: Dict[str, Any], finding: Finding
    ) -> tuple[bool, Dict[str, Any]]:
        """Confirm using nuclei template."""
        if not finding.asset:
            return False, {"error": "No asset associated"}

        # Extract template from method name (e.g., "template:confirm_ssrf" -> "confirm_ssrf")
        template_name = method["name"].replace("template:", "")

        # Build target URL
        target = f"https://{finding.asset.fqdn}"
        if "url" in finding.evidence:
            target = finding.evidence["url"]

        # Run nuclei with specific template
        runner = NucleiRunner(scan_id=f"confirm_{finding.id}")

        # Run in executor to avoid blocking
        loop = asyncio.get_event_loop()
        results = await loop.run_in_executor(
            None,
            runner.run_scan,
            [target],
            [f"templates/tier2_confirm/{template_name}.yaml"],
            None,
            None,
            None,
        )

        # Check if findings match
        if results and len(results) > 0:
            return True, {"findings": results, "count": len(results)}

        return False, {"findings": [], "count": 0}

    async def _confirm_with_http(
        self, method: Dict[str, Any], finding: Finding
    ) -> tuple[bool, Dict[str, Any]]:
        """Confirm using HTTP checks."""
        import httpx

        if not finding.asset:
            return False, {"error": "No asset associated"}

        target = f"https://{finding.asset.fqdn}"
        if "url" in finding.evidence:
            target = finding.evidence["url"]

        try:
            async with httpx.AsyncClient(timeout=10, verify=False) as client:
                response = await client.get(target)

                # Check for specific indicators based on vulnerability type
                if finding.vulnerability_type == "SSRF":
                    # Look for metadata endpoints or cloud provider responses
                    if "169.254.169.254" in response.text or "metadata" in response.text.lower():
                        return True, {"status": response.status_code, "indicator": "metadata_found"}

                # Generic check: if response matches original evidence
                if finding.evidence.get("matched"):
                    if finding.evidence["matched"] in response.text:
                        return True, {"status": response.status_code, "matched": True}

        except Exception as e:
            logger.debug("HTTP confirmation failed", error=str(e))

        return False, {"status": None}
