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


async def remove_scan_job(scan_id: str, scan_type: str) -> int:
    """Remove a queued scan job from the scanner's Redis list."""
    queue_name = f"queue:scan:{scan_type}"
    try:
        client = aioredis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=2)
        try:
            items = await client.lrange(queue_name, 0, -1)
            removed = 0
            for raw in items:
                try:
                    if json.loads(raw).get("scan_id") == scan_id:
                        removed += await client.lrem(queue_name, 1, raw)
                except Exception:
                    continue
            return removed
        finally:
            await client.aclose()
    except Exception as exc:  # pragma: no cover
        logger.warning("Redis remove skipped (%s): %s", queue_name, exc)
        return 0
