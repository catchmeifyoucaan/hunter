"""
Unit tests for database models.
"""

import pytest
from datetime import datetime
from src.models.program import Program
from src.models.asset import Asset
from src.models.finding import Finding, Severity, FindingStatus
from src.models.template import Template, TemplateTier


def test_program_scope_matching():
    """Test program scope matching logic."""
    program = Program(
        name="Test Program",
        scope_json={
            "in_scope": ["*.example.com", "api.specific.com"],
            "out_of_scope": ["test.example.com"],
        },
    )

    # Should be in scope
    assert program.is_in_scope("subdomain.example.com")
    assert program.is_in_scope("api.specific.com")
    assert program.is_in_scope("example.com")

    # Should be out of scope
    assert not program.is_in_scope("test.example.com")
    assert not program.is_in_scope("other.com")


def test_asset_has_technology():
    """Test asset technology detection."""
    asset = Asset(
        fqdn="example.com",
        technologies=["nginx", "node.js", "express"],
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )

    assert asset.has_technology("nginx")
    assert asset.has_technology("NGINX")  # Case insensitive
    assert asset.has_technology("express")
    assert not asset.has_technology("apache")


def test_finding_requires_human_review():
    """Test finding human review requirement logic."""
    # Critical finding with low confidence requires review
    finding1 = Finding(
        title="Critical Issue",
        severity=Severity.CRITICAL,
        confidence=0.85,  # Below 0.95 threshold
        description="Test",
    )
    assert finding1.requires_human_review

    # Critical finding with high confidence doesn't require review
    finding2 = Finding(
        title="Critical Issue",
        severity=Severity.CRITICAL,
        confidence=0.98,  # Above 0.95 threshold
        description="Test",
    )
    assert not finding2.requires_human_review

    # Low severity never requires review (based on confidence)
    finding3 = Finding(
        title="Low Issue", severity=Severity.LOW, confidence=0.5, description="Test"
    )
    assert not finding3.requires_human_review


def test_finding_fingerprint_calculation():
    """Test finding fingerprint generation for deduplication."""
    import uuid

    program_id = uuid.uuid4()

    finding = Finding(
        program_id=program_id,
        title="SQL Injection in login",
        vulnerability_type="SQLi",
        severity=Severity.HIGH,
        confidence=0.9,
        description="Test",
    )

    fingerprint = finding.calculate_fingerprint()

    # Should be deterministic
    assert fingerprint == finding.calculate_fingerprint()
    assert len(fingerprint) == 64  # SHA256 hash


def test_template_false_positive_rate():
    """Test template FP rate calculation."""
    template = Template(
        name="test-template",
        file_path="/templates/test.yaml",
        tier=TemplateTier.TIER_1_FAST_DETECT,
        times_run=100,
        findings_generated=50,
        false_positives=5,
    )

    assert template.false_positive_rate == 0.1  # 5/50 = 10%

    # Zero findings should return 0
    template2 = Template(
        name="test-template-2",
        file_path="/templates/test2.yaml",
        tier=TemplateTier.TIER_0_FINGERPRINT,
        findings_generated=0,
        false_positives=0,
    )

    assert template2.false_positive_rate == 0.0


def test_template_record_finding():
    """Test template finding recording."""
    template = Template(
        name="test-template",
        file_path="/templates/test.yaml",
        tier=TemplateTier.TIER_1_FAST_DETECT,
        findings_generated=10,
        false_positives=2,
    )

    # Record a true positive
    template.record_finding(is_false_positive=False)
    assert template.findings_generated == 11
    assert template.false_positives == 2

    # Record a false positive
    template.record_finding(is_false_positive=True)
    assert template.findings_generated == 12
    assert template.false_positives == 3
