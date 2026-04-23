"""
Redis connection for scan state caching and temporary data storage.
"""
import redis
import json
import logging
from typing import Any, Optional
from worker.config import get_config

logger = logging.getLogger(__name__)
config = get_config()


class RedisCache:
    """Redis cache client wrapper."""

    def __init__(self, url: str = None):
        """Initialize Redis connection."""
        self.url = url or config.REDIS_URL
        self.client = redis.from_url(self.url, decode_responses=True)

    def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        try:
            value = self.client.get(key)
            if value:
                return json.loads(value)
            return None
        except Exception as e:
            logger.error(f"Redis GET error for {key}: {e}")
            return None

    def set(self, key: str, value: Any, ttl: int = 3600) -> bool:
        """Set value in cache with TTL."""
        try:
            self.client.setex(key, ttl, json.dumps(value))
            return True
        except Exception as e:
            logger.error(f"Redis SET error for {key}: {e}")
            return False

    def delete(self, key: str) -> bool:
        """Delete value from cache."""
        try:
            self.client.delete(key)
            return True
        except Exception as e:
            logger.error(f"Redis DELETE error for {key}: {e}")
            return False

    def exists(self, key: str) -> bool:
        """Check if key exists in cache."""
        return self.client.exists(key) > 0

    def increment(self, key: str, amount: int = 1) -> int:
        """Increment counter value."""
        return self.client.incrby(key, amount)

    def publish(self, channel: str, message: str) -> int:
        """Publish message to channel."""
        return self.client.publish(channel, message)

    def close(self):
        """Close Redis connection."""
        self.client.close()


# Global cache instance
cache = RedisCache()
