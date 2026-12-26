import json
import logging

import redis.asyncio as aioredis

from app.config import settings

logger = logging.getLogger(__name__)


async def enqueue_scan_job(job: dict) -> bool:
    """Push a scan job onto the scanner-specific Redis queue."""
    queue_name = f"queue:scan:{job['scan_type']}"
    try:
        client = aioredis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=2)
        try:
            await client.rpush(queue_name, json.dumps(job))
            return True
        finally:
            await client.aclose()
    except Exception as exc:  # pragma: no cover - graceful degradation in unit tests without Redis
        logger.warning("Redis enqueue skipped (%s): %s", queue_name, exc)
        return False
