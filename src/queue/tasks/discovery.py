"""
Discovery tasks - subdomain enumeration and DNS resolution.
"""

from celery import Task
from src.queue.celery_app import celery_app
from src.models.database import get_db_context
from src.models.asset import Asset
from src.models.program import Program
from src.discovery.subdomain_enum import SubdomainEnumerator
from uuid import UUID
import structlog

logger = structlog.get_logger()


@celery_app.task(bind=True, name="discovery.enumerate_subdomains")
def enumerate_subdomains_task(self: Task, program_id: str, domain: str) -> dict:
    """
    Enumerate subdomains for a given domain.

    Args:
        program_id: UUID of the program
        domain: Root domain to enumerate

    Returns:
        dict with discovered subdomain count and status
    """
    logger.info("Starting subdomain enumeration", program_id=program_id, domain=domain)

    try:
        with get_db_context() as db:
            # Get program
            program = db.query(Program).filter(Program.id == UUID(program_id)).first()
            if not program:
                raise ValueError(f"Program {program_id} not found")

            # Run enumeration
            enumerator = SubdomainEnumerator()
            subdomains = enumerator.enumerate(domain)

            # Filter by scope and save to database
            assets_created = 0
            for subdomain in subdomains:
                if program.is_in_scope(subdomain):
                    # Check if asset already exists
                    existing = (
                        db.query(Asset)
                        .filter(Asset.program_id == program.id, Asset.fqdn == subdomain)
                        .first()
                    )

                    if not existing:
                        from datetime import datetime

                        asset = Asset(
                            program_id=program.id,
                            fqdn=subdomain,
                            asset_type="subdomain",
                            discovered_via="discovery_task",
                            first_seen=datetime.utcnow(),
                            last_seen=datetime.utcnow(),
                        )
                        db.add(asset)
                        assets_created += 1

            db.commit()

            logger.info(
                "Subdomain enumeration completed",
                program_id=program_id,
                domain=domain,
                total_found=len(subdomains),
                assets_created=assets_created,
            )

            return {
                "status": "completed",
                "domain": domain,
                "total_subdomains": len(subdomains),
                "assets_created": assets_created,
            }

    except Exception as e:
        logger.error("Subdomain enumeration failed", error=str(e), program_id=program_id)
        raise self.retry(exc=e, countdown=60, max_retries=3)


@celery_app.task(bind=True, name="discovery.resolve_assets")
def resolve_assets_task(self: Task, program_id: str) -> dict:
    """
    Resolve DNS for unresolved assets.

    Args:
        program_id: UUID of the program

    Returns:
        dict with resolution statistics
    """
    logger.info("Starting DNS resolution", program_id=program_id)

    try:
        with get_db_context() as db:
            from src.discovery.dns_resolver import DNSResolver

            # Get unresolved assets
            assets = (
                db.query(Asset)
                .filter(Asset.program_id == UUID(program_id), Asset.resolved == False)
                .limit(1000)
                .all()
            )

            resolver = DNSResolver()
            resolved_count = 0

            for asset in assets:
                ips = resolver.resolve(asset.fqdn)
                if ips:
                    asset.ip_addresses = ips
                    asset.resolved = True
                    resolved_count += 1
                    from datetime import datetime

                    asset.resolution_attempted_at = datetime.utcnow()

            db.commit()

            logger.info(
                "DNS resolution completed",
                program_id=program_id,
                total_assets=len(assets),
                resolved=resolved_count,
            )

            return {
                "status": "completed",
                "total_assets": len(assets),
                "resolved": resolved_count,
            }

    except Exception as e:
        logger.error("DNS resolution failed", error=str(e), program_id=program_id)
        raise self.retry(exc=e, countdown=60, max_retries=3)
