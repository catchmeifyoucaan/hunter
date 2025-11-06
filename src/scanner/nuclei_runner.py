"""
Nuclei scanner integration with safety controls.
"""

import subprocess
import json
import uuid
from typing import List, Dict, Any, Set
from pathlib import Path
import structlog
from src.config.settings import settings
from src.models.template import TemplateTier

logger = structlog.get_logger()


class NucleiRunner:
    """
    Safe nuclei runner with template tier enforcement.

    Ensures only approved templates are run and rate limits are respected.
    """

    def __init__(self, scan_id: str | None = None):
        self.nuclei_bin = settings.NUCLEI_BINARY
        self.templates_dir = settings.NUCLEI_TEMPLATES_DIR
        self.rate_limit = settings.NUCLEI_RATE_LIMIT
        self.scan_id = scan_id or str(uuid.uuid4())

    def run_scan(
        self,
        targets: List[str],
        templates: List[str] | None = None,
        tags: List[str] | None = None,
        tier: TemplateTier = TemplateTier.TIER_1_FAST_DETECT,
        rate_limit: int | None = None,
    ) -> List[Dict[str, Any]]:
        """
        Run nuclei scan with safety controls.

        Args:
            targets: List of URLs/hosts to scan
            templates: Specific template paths to run
            tags: Nuclei tags to filter templates
            tier: Template tier (controls which templates can run)
            rate_limit: Requests per second (default from settings)

        Returns:
            List of finding dictionaries
        """
        if not targets:
            logger.warning("No targets provided for scan")
            return []

        logger.info(
            "Starting nuclei scan",
            scan_id=self.scan_id,
            targets_count=len(targets),
            tier=tier,
            templates=templates,
            tags=tags,
        )

        # Build nuclei command
        cmd = [self.nuclei_bin]

        # Add targets
        if len(targets) == 1:
            cmd.extend(["-u", targets[0]])
        else:
            # Write targets to temp file
            targets_file = f"/tmp/nuclei_targets_{self.scan_id}.txt"
            with open(targets_file, "w") as f:
                f.write("\n".join(targets))
            cmd.extend(["-l", targets_file])

        # Add templates or tags
        if templates:
            for template in templates:
                cmd.extend(["-t", template])
        elif tags:
            for tag in tags:
                cmd.extend(["-tags", tag])
        else:
            # Use tier-based template directory
            tier_dir = self._get_tier_directory(tier)
            if tier_dir and tier_dir.exists():
                cmd.extend(["-t", str(tier_dir)])
            else:
                logger.error("Template tier directory not found", tier=tier, dir=tier_dir)
                return []

        # Rate limiting
        rate = rate_limit or self.rate_limit
        cmd.extend(["-rl", str(rate)])

        # Output format and settings
        cmd.extend(
            [
                "-json",  # JSON output
                "-silent",  # Minimal console output
                "-timeout", str(settings.REQUEST_TIMEOUT),
                "-retries", str(settings.MAX_RETRIES),
                "-bulk-size", str(settings.NUCLEI_BULK_SIZE),
                "-header", f"{settings.SCAN_ID_HEADER}: {self.scan_id}",  # Traceability
            ]
        )

        # Execute nuclei
        try:
            logger.debug("Executing nuclei", command=" ".join(cmd))

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=settings.NUCLEI_TIMEOUT,
            )

            # Parse JSON output
            findings = []
            for line in result.stdout.strip().split("\n"):
                if line:
                    try:
                        finding = json.loads(line)
                        findings.append(finding)
                    except json.JSONDecodeError as e:
                        logger.warning("Failed to parse nuclei output line", line=line, error=str(e))

            logger.info(
                "Nuclei scan completed",
                scan_id=self.scan_id,
                targets_count=len(targets),
                findings_count=len(findings),
            )

            return findings

        except subprocess.TimeoutExpired:
            logger.error("Nuclei scan timeout", scan_id=self.scan_id)
            return []
        except Exception as e:
            logger.error("Nuclei scan error", scan_id=self.scan_id, error=str(e))
            return []

    def _get_tier_directory(self, tier: TemplateTier) -> Path | None:
        """Get template directory for a given tier."""
        tier_map = {
            TemplateTier.TIER_0_FINGERPRINT: "tier0_fingerprint",
            TemplateTier.TIER_1_FAST_DETECT: "tier1_fast_detect",
            TemplateTier.TIER_2_CONFIRM: "tier2_confirm",
            TemplateTier.TIER_3_RESTRICTED: "tier3_restricted",
        }

        tier_name = tier_map.get(tier)
        if tier_name:
            return Path("templates") / tier_name

        return None

    def validate_templates(self, templates: List[str], allowed_tiers: Set[int]) -> List[str]:
        """
        Validate that templates are in allowed tiers.

        Args:
            templates: List of template paths
            allowed_tiers: Set of allowed tier numbers (0, 1, 2, 3)

        Returns:
            List of validated template paths

        Raises:
            ValueError: If any template is not in an allowed tier
        """
        validated = []

        for template_path in templates:
            path = Path(template_path)

            # Check if template is in an allowed tier directory
            tier_found = False
            for tier_num in allowed_tiers:
                tier_dir = f"tier{tier_num}_"
                if tier_dir in str(path):
                    tier_found = True
                    break

            if not tier_found:
                raise ValueError(
                    f"Template {template_path} is not in an allowed tier. "
                    f"Allowed tiers: {allowed_tiers}"
                )

            validated.append(template_path)

        return validated
