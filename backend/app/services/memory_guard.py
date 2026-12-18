"""A free-memory check before each scan starts (a small server, for example 4 GB).

If too little memory is free, the scan is NOT started and NOT failed: it stays queued with the message "Server busy, try again shortly." and is started
on a later pass once memory is free again. Every refusal is logged (an execution event), at most once a minute. A scan is never reported as clean because
of this. If the free memory cannot be read, the scan is held back too (a check that cannot be made is not a pass).
"""
import sys
import time

from app.core.config import settings

BUSY_MESSAGE = "Server busy, try again shortly."
PRODUCTION_DEFAULT_MB = 512
LOG_EVERY_SECONDS = 60
_last_logged = [0.0]


def available_mb() -> int | None:
    """Memory that can be given to a new program right now, in MB. None if it cannot be read."""
    try:
        if sys.platform == "win32":
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong),
                            ("page_total", ctypes.c_ulonglong), ("page_free", ctypes.c_ulonglong), ("virt_total", ctypes.c_ulonglong),
                            ("virt_free", ctypes.c_ulonglong), ("ext", ctypes.c_ulonglong)]
            status = Status()
            status.length = ctypes.sizeof(Status)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return None
            return int(status.free // 2**20)
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, AttributeError, IndexError):
        return None
    return None


def limit_mb() -> int:
    """The least free memory a scan needs. SCAN_MIN_FREE_MEMORY_MB; not set = 512 in production and off (0) in development."""
    configured = settings.scan_min_free_memory_mb
    if configured is not None:
        return configured
    return PRODUCTION_DEFAULT_MB if settings.environment == "production" else 0


def too_low() -> dict | None:
    """None if a scan may start. Otherwise {"free_mb": int | None, "limit_mb": int, "reason": "low_memory" | "memory_unreadable"}."""
    limit = limit_mb()
    if limit <= 0:
        return None
    free = available_mb()
    if free is None:
        return {"free_mb": None, "limit_mb": limit, "reason": "memory_unreadable"}
    if free < limit:
        return {"free_mb": free, "limit_mb": limit, "reason": "low_memory"}
    return None


def should_log(now: float | None = None) -> bool:
    """True at most once a minute, so a long wait does not fill the log."""
    now = time.monotonic() if now is None else now
    if now - _last_logged[0] >= LOG_EVERY_SECONDS:
        _last_logged[0] = now
        return True
    return False
