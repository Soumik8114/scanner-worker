"""
Database connection and ORM setup for PostgreSQL Results DB.
"""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.pool import QueuePool, StaticPool
from worker.config import get_config

config = get_config()

# Create database engine with connection pooling
if config.DATABASE_URI.startswith("sqlite"):
    engine = create_engine(
        config.DATABASE_URI,
        poolclass=StaticPool,
        connect_args={'check_same_thread': False},
        echo=False,
    )
else:
    engine = create_engine(
        config.DATABASE_URI,
        poolclass=QueuePool,
        pool_size=config.DATABASE_POOL_SIZE,
        max_overflow=config.DATABASE_MAX_OVERFLOW,
        echo=False,
    )

# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Declarative base for models
Base = declarative_base()


def get_db():
    """Dependency to get database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initialize database tables."""
    import worker.models  # noqa
    Base.metadata.create_all(bind=engine)
