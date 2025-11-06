"""
Celery application configuration for distributed task queue.
"""

from celery import Celery
from src.config.settings import settings

# Create Celery app
celery_app = Celery(
    "hunter",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "src.queue.tasks.discovery",
        "src.queue.tasks.fingerprint",
        "src.queue.tasks.scan",
        "src.queue.tasks.confirm",
        "src.queue.tasks.triage",
    ],
)

# Configure Celery
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=settings.JOB_MAX_RUNTIME,
    task_soft_time_limit=settings.JOB_MAX_RUNTIME - 60,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=100,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    result_expires=3600,  # 1 hour
)

# Task routes
celery_app.conf.task_routes = {
    "src.queue.tasks.discovery.*": {"queue": "discovery"},
    "src.queue.tasks.fingerprint.*": {"queue": "fingerprint"},
    "src.queue.tasks.scan.*": {"queue": "scan"},
    "src.queue.tasks.confirm.*": {"queue": "confirm"},
    "src.queue.tasks.triage.*": {"queue": "triage"},
}
