"""
Connection handlers initialization.
"""
from worker.connections.db import SessionLocal, Base, init_db, engine
from worker.connections.cache import cache

# Ensure database tables are created automatically
try:
    init_db()
except Exception:
    pass

__all__ = [
    "SessionLocal",
    "Base",
    "init_db",
    "engine",
    "cache",
]
