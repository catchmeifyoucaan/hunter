"""
Configuration management for Hunter platform.
Uses environment variables with sensible defaults.
"""

from pydantic_settings import BaseSettings
from typing import Optional, List
import secrets


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    APP_NAME: str = "Hunter"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False
    ENVIRONMENT: str = "development"  # development, staging, production

    # API
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    API_WORKERS: int = 4
    API_SECRET_KEY: str = secrets.token_urlsafe(32)
    CORS_ORIGINS: List[str] = ["http://localhost:3000"]

    # Database
    DATABASE_URL: str = "postgresql://hunter:hunter@localhost:5432/hunter"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 40

    # Redis / Queue
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # Worker Configuration
    WORKER_CONCURRENCY: int = 10
    MAX_REQUESTS_PER_HOST: int = 5
    REQUEST_TIMEOUT: int = 30
    MAX_RETRIES: int = 3
    RATE_LIMIT_WINDOW: int = 60  # seconds

    # Scanner Configuration
    NUCLEI_BINARY: str = "/usr/local/bin/nuclei"
    NUCLEI_TEMPLATES_DIR: str = "/templates"
    NUCLEI_RATE_LIMIT: int = 150  # requests per second
    NUCLEI_BULK_SIZE: int = 25
    NUCLEI_TIMEOUT: int = 300  # seconds

    # Discovery Tools
    SUBFINDER_BINARY: str = "/usr/local/bin/subfinder"
    AMASS_BINARY: str = "/usr/local/bin/amass"
    MASSDNS_BINARY: str = "/usr/local/bin/massdns"

    # Claude AI
    ANTHROPIC_API_KEY: Optional[str] = None
    CLAUDE_MODEL: str = "claude-sonnet-4-5-20250929"
    CLAUDE_TEMPERATURE: float = 0.0
    CLAUDE_MAX_TOKENS: int = 4096

    # Telegram
    TELEGRAM_BOT_TOKEN: Optional[str] = None
    TELEGRAM_PRIVATE_CHAT_ID: Optional[str] = None
    TELEGRAM_PUBLIC_CHAT_ID: Optional[str] = None

    # AWS / S3
    AWS_REGION: str = "us-east-1"
    AWS_ACCESS_KEY_ID: Optional[str] = None
    AWS_SECRET_ACCESS_KEY: Optional[str] = None
    S3_BUCKET_NAME: Optional[str] = None
    S3_ARTIFACTS_PREFIX: str = "artifacts"

    # Confirmation Engine
    CONFIRMATION_REQUIRED_PASSES: int = 2
    CONFIRMATION_DELAY_MIN: int = 30  # seconds
    CONFIRMATION_DELAY_MAX: int = 120
    CRITICAL_CONFIDENCE_THRESHOLD: float = 0.95
    HIGH_CONFIDENCE_THRESHOLD: float = 0.85

    # False Positive Targets
    FP_TARGET_CRITICAL: float = 0.01  # 1%
    FP_TARGET_HIGH: float = 0.02  # 2%

    # Audit & Compliance
    SCAN_ID_HEADER: str = "X-Hunter-Scan-Id"
    USER_AGENT: str = "HunterScanner/0.1 (Authorized Security Testing)"
    RESPECT_ROBOTS_TXT: bool = True

    # Monitoring
    PROMETHEUS_PORT: int = 9090
    METRICS_ENABLED: bool = True
    LOG_LEVEL: str = "INFO"

    # Timeouts & Limits
    JOB_MAX_RUNTIME: int = 3600  # 1 hour
    DISCOVERY_TIMEOUT: int = 1800  # 30 minutes
    FINGERPRINT_TIMEOUT: int = 300  # 5 minutes
    SCAN_TIMEOUT: int = 600  # 10 minutes

    class Config:
        env_file = ".env"
        case_sensitive = True


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """Get settings instance (for dependency injection)."""
    return settings
