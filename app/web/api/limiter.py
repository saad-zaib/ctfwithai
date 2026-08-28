# forge/web/api/limiter.py
"""
Rate limiter — defined here (not in main.py) so auth.py and main.py
can both import it without creating a circular import.
"""
import os
from slowapi import Limiter
from slowapi.util import get_remote_address

# Global fallback: any endpoint without its own @limiter.limit() decorator
# inherits this cap. Override via GLOBAL_RATE_LIMIT env var.
_global_limit = os.getenv("GLOBAL_RATE_LIMIT", "300/minute")

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[_global_limit],
)