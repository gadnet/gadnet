import asyncio

from redis.asyncio import Redis


async def main():
    try:
        r = Redis(host="localhost", port=6379, db=0)
        await r.delete("cache_tags:dashboard:health_checks")
        print(
            "Pomyślnie usunięto błędny klucz z Redis (cache_tags:dashboard:health_checks)."
        )
        await r.aclose()
    except Exception as e:
        print(f"Błąd podczas łączenia z Redis: {e}")


if __name__ == "__main__":
    asyncio.run(main())
