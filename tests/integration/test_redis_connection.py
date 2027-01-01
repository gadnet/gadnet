#!/usr/bin/env python3

import asyncio
import os
import sys
from pathlib import Path

project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))


async def test_redis_connection():
    try:
        import redis.asyncio as aioredis

        from api.core.config import get_config

        print("Loading configuration...")
        config = get_config()

        print(f"Redis Host: {config.database.REDIS_HOST}")
        print(f"Redis Port: {config.database.REDIS_PORT}")
        print(f"Redis DB: {config.database.REDIS_DB}")
        print(
            f"Redis Password: {'***' + config.database.REDIS_PASSWORD[-4:] if config.database.REDIS_PASSWORD else 'None'}"
        )

        print("\nTesting connection with direct parameters (new method)...")

        pool = aioredis.ConnectionPool(
            max_connections=config.database.REDIS_MAX_CONNECTIONS,
            host=config.database.REDIS_HOST,
            port=config.database.REDIS_PORT,
            db=config.database.REDIS_DB,
            password=config.database.REDIS_PASSWORD or None,
            decode_responses=config.database.REDIS_DECODE_RESPONSES,
            socket_connect_timeout=5,
            socket_timeout=30,
        )

        client = aioredis.Redis(connection_pool=pool)

        print("Sending PING...")
        pong = await client.ping()
        print(f"Response: {'PONG' if pong else 'FAILED'}")

        if pong:
            print("✅ SUCCESS: Redis connection works with direct parameters!")

            test_key = "test_connection_key"
            test_value = "test_value_12345"

            print("\nTesting SET/GET...")
            await client.set(test_key, test_value, ex=10)
            retrieved = await client.get(test_key)

            if retrieved == test_value:
                print(f"✅ SET/GET works: {retrieved}")
            else:
                print(f"❌ SET/GET failed: expected '{test_value}', got '{retrieved}'")

            await client.delete(test_key)
        else:
            print("❌ FAILED: Redis did not respond to PING")

        await pool.disconnect()

    except Exception as e:
        print(f"❌ ERROR: {type(e).__name__}: {e}")
        import traceback

        traceback.print_exc()
        return False

    return True


if __name__ == "__main__":
    print("Redis Connection Test - Direct Parameters Method")
    print("=" * 50)

    env_file = Path("/etc/gadnet/config.env")
    if env_file.exists():
        print(f"Using config from: {env_file}")
        with open(env_file) as f:
            for line in f:
                if line.strip() and not line.startswith("#"):
                    key, value = line.strip().split("=", 1)
                    os.environ[key] = value
    else:
        print("Warning: /etc/gadnet/config.env not found, using current environment")

    success = asyncio.run(test_redis_connection())
    sys.exit(0 if success else 1)
