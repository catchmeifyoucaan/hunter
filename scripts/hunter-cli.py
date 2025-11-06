#!/usr/bin/env python3
"""
Hunter CLI - Command-line interface for Hunter platform management.

Usage:
    python scripts/hunter-cli.py program create --name "Example Program" --scope "*.example.com"
    python scripts/hunter-cli.py discovery start --program-id <uuid> --domain example.com
    python scripts/hunter-cli.py findings list --severity critical
"""

import argparse
import sys
import json
from uuid import UUID
from src.models.database import get_db_context
from src.models.program import Program
from src.models.finding import Finding, Severity
from src.queue.tasks.discovery import enumerate_subdomains_task


def create_program(args):
    """Create a new program."""
    scope_json = {
        "in_scope": args.scope.split(",") if args.scope else [],
        "out_of_scope": args.out_of_scope.split(",") if args.out_of_scope else [],
    }

    with get_db_context() as db:
        program = Program(
            name=args.name,
            scope_json=scope_json,
            authorization_status=args.auth_status,
            active=True,
        )
        db.add(program)
        db.commit()
        db.refresh(program)

        print(f"✓ Program created successfully!")
        print(f"  ID: {program.id}")
        print(f"  Name: {program.name}")
        print(f"  Scope: {scope_json['in_scope']}")


def list_programs(args):
    """List all programs."""
    with get_db_context() as db:
        programs = db.query(Program).filter(Program.active == True).all()

        if not programs:
            print("No programs found.")
            return

        print(f"\n{'ID':<40} {'Name':<30} {'Auth Status':<15}")
        print("-" * 85)

        for program in programs:
            print(f"{str(program.id):<40} {program.name:<30} {program.authorization_status:<15}")


def start_discovery(args):
    """Start subdomain discovery for a program."""
    program_id = args.program_id
    domain = args.domain

    # Queue the task
    task = enumerate_subdomains_task.delay(program_id=program_id, domain=domain)

    print(f"✓ Discovery task queued!")
    print(f"  Task ID: {task.id}")
    print(f"  Program ID: {program_id}")
    print(f"  Domain: {domain}")
    print(f"\nCheck status with: celery -A src.queue.celery_app status")


def list_findings(args):
    """List findings."""
    with get_db_context() as db:
        query = db.query(Finding)

        if args.severity:
            query = query.filter(Finding.severity == Severity(args.severity))

        if args.program_id:
            query = query.filter(Finding.program_id == UUID(args.program_id))

        findings = query.order_by(Finding.created_at.desc()).limit(args.limit).all()

        if not findings:
            print("No findings found.")
            return

        print(f"\n{'Severity':<10} {'Confidence':<12} {'Title':<50}")
        print("-" * 72)

        for finding in findings:
            conf_str = f"{finding.confidence:.2f}"
            title_short = finding.title[:47] + "..." if len(finding.title) > 50 else finding.title
            print(f"{finding.severity.value:<10} {conf_str:<12} {title_short:<50}")

        print(f"\nShowing {len(findings)} findings")


def main():
    parser = argparse.ArgumentParser(description="Hunter CLI")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Program commands
    program_parser = subparsers.add_parser("program", help="Program management")
    program_subparsers = program_parser.add_subparsers(dest="program_command")

    # program create
    create_parser = program_subparsers.add_parser("create", help="Create a program")
    create_parser.add_argument("--name", required=True, help="Program name")
    create_parser.add_argument("--scope", help="In-scope domains (comma-separated)")
    create_parser.add_argument("--out-of-scope", help="Out-of-scope domains (comma-separated)")
    create_parser.add_argument(
        "--auth-status", default="pending", help="Authorization status (default: pending)"
    )

    # program list
    list_parser = program_subparsers.add_parser("list", help="List programs")

    # Discovery commands
    discovery_parser = subparsers.add_parser("discovery", help="Discovery management")
    discovery_subparsers = discovery_parser.add_subparsers(dest="discovery_command")

    # discovery start
    start_parser = discovery_subparsers.add_parser("start", help="Start discovery")
    start_parser.add_argument("--program-id", required=True, help="Program UUID")
    start_parser.add_argument("--domain", required=True, help="Root domain to enumerate")

    # Findings commands
    findings_parser = subparsers.add_parser("findings", help="Findings management")
    findings_subparsers = findings_parser.add_subparsers(dest="findings_command")

    # findings list
    findings_list_parser = findings_subparsers.add_parser("list", help="List findings")
    findings_list_parser.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    findings_list_parser.add_argument("--program-id", help="Filter by program UUID")
    findings_list_parser.add_argument("--limit", type=int, default=50, help="Max results (default: 50)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    try:
        if args.command == "program":
            if args.program_command == "create":
                create_program(args)
            elif args.program_command == "list":
                list_programs(args)
        elif args.command == "discovery":
            if args.discovery_command == "start":
                start_discovery(args)
        elif args.command == "findings":
            if args.findings_command == "list":
                list_findings(args)
        else:
            parser.print_help()
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
