#!/usr/bin/env python3
"""
Template testing script - run templates against sandbox environments.

Usage:
    python scripts/test_templates.py --target http://localhost:3001
    python scripts/test_templates.py --tier 1 --target http://testapp.local
"""

import argparse
import sys
from pathlib import Path
from src.scanner.nuclei_runner import NucleiRunner
from src.models.template import TemplateTier
import json


def test_templates(target: str, tier: int | None = None):
    """
    Test templates against a target.

    Args:
        target: Target URL to test against
        tier: Specific tier to test (None = all safe tiers)
    """
    print(f"Testing templates against: {target}")

    # Determine which tiers to test
    if tier is not None:
        tiers = [TemplateTier(tier)]
    else:
        # Only test safe tiers (0, 1, 2) by default
        tiers = [
            TemplateTier.TIER_0_FINGERPRINT,
            TemplateTier.TIER_1_FAST_DETECT,
            TemplateTier.TIER_2_CONFIRM,
        ]

    runner = NucleiRunner()

    for test_tier in tiers:
        print(f"\n{'=' * 60}")
        print(f"Testing Tier {test_tier.value}: {test_tier.name}")
        print(f"{'=' * 60}\n")

        findings = runner.run_scan(targets=[target], tier=test_tier, rate_limit=10)

        print(f"\nResults for Tier {test_tier.value}:")
        print(f"  Findings: {len(findings)}")

        if findings:
            print("\n  Details:")
            for i, finding in enumerate(findings[:5], 1):  # Show first 5
                template_id = finding.get("template-id", "unknown")
                severity = finding.get("info", {}).get("severity", "unknown")
                matched_at = finding.get("matched-at", "")
                print(f"    {i}. [{severity.upper()}] {template_id}")
                print(f"       Matched: {matched_at}")

            if len(findings) > 5:
                print(f"    ... and {len(findings) - 5} more")

        # Save raw results
        output_file = Path(f"test_results_tier_{test_tier.value}.json")
        with open(output_file, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"\n  Full results saved to: {output_file}")

    print(f"\n{'=' * 60}")
    print("Template testing complete!")
    print(f"{'=' * 60}")


def main():
    parser = argparse.ArgumentParser(description="Test nuclei templates against a target")
    parser.add_argument("--target", required=True, help="Target URL to test")
    parser.add_argument(
        "--tier",
        type=int,
        choices=[0, 1, 2],
        help="Specific tier to test (default: all safe tiers)",
    )

    args = parser.parse_args()

    try:
        test_templates(args.target, args.tier)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
