"""
Claude AI client for parsing, triage, and PoC generation.
"""

from anthropic import Anthropic
import json
from typing import Dict, Any, List
import structlog
from src.config.settings import settings

logger = structlog.get_logger()


class ClaudeTriageClient:
    """
    Claude AI integration for vulnerability triage.

    Handles:
    1. Parsing scanner output to normalized findings
    2. Scoring severity and confidence
    3. Generating PoC stubs (non-exploit)
    """

    def __init__(self):
        if not settings.ANTHROPIC_API_KEY:
            raise ValueError("ANTHROPIC_API_KEY not configured")

        self.client = Anthropic(api_key=settings.ANTHROPIC_API_KEY)
        self.model = settings.CLAUDE_MODEL
        self.temperature = settings.CLAUDE_TEMPERATURE
        self.max_tokens = settings.CLAUDE_MAX_TOKENS

    def parse_scanner_output(self, scanner_output: Dict[str, Any]) -> Dict[str, Any]:
        """
        Parse and normalize scanner output to Finding schema.

        Args:
            scanner_output: Raw scanner output (e.g., from nuclei)

        Returns:
            Normalized finding dict with keys: title, severity, confidence,
            evidence_snippet, steps_to_reproduce_stub, suggested_confirmations,
            templates_used
        """
        prompt = self._get_parsing_prompt(scanner_output)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=self._get_parsing_system_prompt(),
                messages=[{"role": "user", "content": prompt}],
            )

            # Extract JSON from response
            content = response.content[0].text
            finding = json.loads(content)

            logger.info(
                "Scanner output parsed",
                template=scanner_output.get("template-id"),
                severity=finding.get("severity"),
            )

            return finding

        except json.JSONDecodeError as e:
            logger.error("Failed to parse Claude JSON response", error=str(e), content=content)
            return self._fallback_parse(scanner_output)
        except Exception as e:
            logger.error("Claude parsing error", error=str(e))
            return self._fallback_parse(scanner_output)

    def score_finding(self, finding_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Score a finding's severity and confidence.

        Args:
            finding_data: Normalized finding data

        Returns:
            Dict with severity, confidence, reasoning, recommended_confirmations,
            suggested_submission_title, suggested_bounty_tags
        """
        prompt = self._get_scoring_prompt(finding_data)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=self._get_scoring_system_prompt(),
                messages=[{"role": "user", "content": prompt}],
            )

            content = response.content[0].text
            score_data = json.loads(content)

            logger.info(
                "Finding scored",
                title=finding_data.get("title", "")[:50],
                severity=score_data.get("severity"),
                confidence=score_data.get("confidence"),
            )

            return score_data

        except Exception as e:
            logger.error("Claude scoring error", error=str(e))
            # Fallback to conservative scoring
            return {
                "severity": "low",
                "confidence": 0.5,
                "reasoning": "Auto-scored due to AI error",
                "recommended_confirmations": ["manual_review"],
            }

    def generate_poc(self, finding_data: Dict[str, Any]) -> str:
        """
        Generate a minimal PoC stub for a finding.

        Args:
            finding_data: Finding details including evidence

        Returns:
            PoC text (non-exploit, reproducible steps)
        """
        prompt = self._get_poc_prompt(finding_data)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=self._get_poc_system_prompt(),
                messages=[{"role": "user", "content": prompt}],
            )

            poc = response.content[0].text

            logger.info("PoC generated", finding_title=finding_data.get("title", "")[:50])

            return poc

        except Exception as e:
            logger.error("Claude PoC generation error", error=str(e))
            return "PoC generation failed. Manual investigation required."

    # System prompts

    def _get_parsing_system_prompt(self) -> str:
        """System prompt for parsing scanner output."""
        return """You are a parser that converts scanner JSON entries into the Finding JSON schema.
Only output valid JSON with these fields:
- title (string): Short, descriptive title
- severity (string): One of: info, low, medium, high, critical
- confidence (float): 0.0 to 1.0
- evidence_snippet (string): Key evidence (max 500 chars)
- steps_to_reproduce_stub (array of strings): High-level steps
- suggested_confirmations (array of strings): Methods to confirm finding
- templates_used (array of strings): Template IDs from scanner
- vulnerability_type (string): Type of vulnerability (e.g., SSRF, XSS)

Output only valid JSON, no additional text."""

    def _get_scoring_system_prompt(self) -> str:
        """System prompt for scoring findings."""
        return """Given a normalized finding JSON, assign severity and confidence using this rubric:

Severity levels:
- critical: Direct access to sensitive data, RCE, auth bypass on critical systems
- high: SSRF with metadata access, IDOR on sensitive data, broken auth
- medium: Info disclosure, CSRF, low-impact IDOR
- low: Missing headers, low-risk misconfigurations
- info: Informational findings

Confidence scoring (0.0 to 1.0):
- 0.9-1.0: Verified with unique evidence, confirmed exploit
- 0.7-0.9: Strong indicators, likely true positive
- 0.5-0.7: Medium confidence, needs confirmation
- 0.3-0.5: Weak signals, likely false positive
- 0.0-0.3: Very uncertain

Output JSON with:
- severity (string)
- confidence (float)
- reasoning (string): Explain your scoring
- recommended_confirmations (array): Methods to confirm
- suggested_submission_title (string): For bug bounty platform
- suggested_bounty_tags (array): Relevant tags"""

    def _get_poc_system_prompt(self) -> str:
        """System prompt for PoC generation."""
        return """Draft a minimal reproducible PoC for a bug bounty submission.

Requirements:
- Include exact request/response skeleton (not exploit payloads)
- Use step numbers to reproduce
- Do not include destructive commands
- Keep it concise and professional
- Use placeholders for sensitive values (e.g., {{TARGET_URL}}, {{AUTH_TOKEN}})

Output plain text PoC, not JSON."""

    # Prompt builders

    def _get_parsing_prompt(self, scanner_output: Dict[str, Any]) -> str:
        """Build parsing prompt with few-shot examples."""
        examples = """Example 1 - Input:
{"template-id": "ssrf-detection", "host": "https://api.example.com", "matched-at": "https://api.example.com/fetch?url=http://169.254.169.254/", "info": {"severity": "high"}}

Example 1 - Output:
{"title": "SSRF via fetch parameter", "severity": "high", "confidence": 0.85, "evidence_snippet": "Parameter 'url' accepts arbitrary URLs including metadata endpoint", "steps_to_reproduce_stub": ["Navigate to /fetch endpoint", "Provide url parameter with metadata IP", "Observe response contains metadata"], "suggested_confirmations": ["confirm_ssrf_template", "manual_verification"], "templates_used": ["ssrf-detection"], "vulnerability_type": "SSRF"}

---

Now parse this scanner output:
"""
        return examples + json.dumps(scanner_output, indent=2)

    def _get_scoring_prompt(self, finding_data: Dict[str, Any]) -> str:
        """Build scoring prompt."""
        return f"""Score this finding:

{json.dumps(finding_data, indent=2)}"""

    def _get_poc_prompt(self, finding_data: Dict[str, Any]) -> str:
        """Build PoC generation prompt."""
        return f"""Generate a PoC for this finding:

Title: {finding_data.get('title')}
Vulnerability Type: {finding_data.get('vulnerability_type')}
Evidence: {finding_data.get('evidence_snippet')}
URL: {finding_data.get('url', 'N/A')}"""

    def _fallback_parse(self, scanner_output: Dict[str, Any]) -> Dict[str, Any]:
        """Fallback parser if Claude fails."""
        return {
            "title": scanner_output.get("info", {}).get("name", "Unknown finding"),
            "severity": scanner_output.get("info", {}).get("severity", "info"),
            "confidence": 0.5,
            "evidence_snippet": str(scanner_output.get("matched-at", ""))[:500],
            "steps_to_reproduce_stub": ["See raw scanner output"],
            "suggested_confirmations": ["manual_review"],
            "templates_used": [scanner_output.get("template-id", "unknown")],
            "vulnerability_type": scanner_output.get("type", "unknown"),
        }
