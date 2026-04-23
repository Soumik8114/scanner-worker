"""
Celery application instance and queue routing configuration.
"""
from celery import Celery
from worker.config import get_config

config = get_config()

# Create Celery instance
celery_app = Celery(
    "scanner_worker",
    broker=config.CELERY_BROKER_URL,
    backend=config.CELERY_RESULT_BACKEND,
)

# Task routing configuration
celery_app.conf.task_routes = {
    "worker.tasks.scan_dispatcher.dispatch_scan": {"queue": "scans"},
    "worker.tasks.scan_dispatcher.sqli_xss_scan": {"queue": "sqli_xss"},
    "worker.tasks.scan_dispatcher.ssl_tls_scan": {"queue": "ssl_tls"},
    "worker.tasks.scan_dispatcher.port_scan": {"queue": "port_scan"},
    "worker.tasks.scan_dispatcher.file_upload_scan": {"queue": "file_upload"},
    "worker.tasks.scan_dispatcher.auth_bypass_scan": {"queue": "auth_bypass"},
    "worker.tasks.scan_dispatcher.misconfig_scan": {"queue": "misconfig"},
}

# Task configuration
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_time_limit=config.SCANNER_TIMEOUT * 60,  # Hard limit in seconds
    task_soft_time_limit=config.SCANNER_TIMEOUT * 50,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=1000,
)

# Auto-discover tasks
celery_app.autodiscover_tasks(["worker.tasks"])
