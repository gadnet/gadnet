import redis

try:
    r = redis.Redis(host="localhost", port=6379, db=0)
    r.delete("cache_tags:dashboard:health_checks")
    print("Deleted cache_tags:dashboard:health_checks via direct Redis connection")
except Exception as e:
    print(f"Error: {e}")
