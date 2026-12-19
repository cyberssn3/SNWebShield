"""Plan limits, read from the single file `app/plans.json` (edit the numbers there; no code change needed).

The file is re-read whenever it changes on disk, so a running server picks up new numbers without a restart.
A missing or broken file fails closed: no plan is known, so limited actions are refused with a clear message.
"""
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from threading import Lock

from fastapi import HTTPException

from app.core.config import settings
from app.core.time import utc_now

PLANS_FILE = Path(__file__).resolve().parents[1] / "plans.json"
_cache: dict = {"mtime": None, "data": None}
_lock = Lock()


def load(path: Path = PLANS_FILE) -> dict:
    with _lock:
        mtime = path.stat().st_mtime_ns
        if _cache["mtime"] != mtime or _cache.get("path") != path:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data.get("plans"), dict) or data.get("default_plan") not in data["plans"]:
                raise ValueError("plans.json must define 'plans' and a valid 'default_plan'")
            for name, plan in data["plans"].items():
                if not isinstance(plan.get("max_websites"), int) or plan["max_websites"] < 0:
                    raise ValueError(f"plan '{name}' needs a whole-number max_websites")
            _cache.update(mtime=mtime, data=data, path=path)
        return _cache["data"]


def names() -> list[str]:
    return list(load()["plans"])


def default_plan() -> str:
    return load()["default_plan"]


def get(name: str) -> dict:
    try:
        plans = load()["plans"]
    except (OSError, ValueError) as error:
        raise HTTPException(503, "Plan settings could not be read. Please try again later.") from error
    plan = plans.get(name)
    if plan is None:
        raise HTTPException(503, "Your plan could not be found. Please contact support.")
    return {"name": name, **plan}


BETA_PLAN = "pro"
BETA_LABEL = "Pro trial (beta)"


def beta_until() -> datetime | None:
    """The moment the beta ends (end of the day in BETA_PRO_UNTIL, UTC), or None. Anything that is not a plain date means no beta: it fails closed."""
    try:
        day = date.fromisoformat(str(settings.beta_pro_until or "").strip())
    except ValueError:
        return None
    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)


def beta_active(now: datetime | None = None) -> bool:
    until = beta_until()
    return until is not None and (now or utc_now()) < until


def for_account(account, now: datetime | None = None) -> dict:
    """The plan an account really gets right now. During the beta an account on the default (Free) plan gets the Pro limits as a trial, except Deep scan (stays off), the full port scan (off: the standard port list only), and the number of websites and the history (stay the account's own).
    Nothing is stored on the account: when the beta date passes, the account's own plan applies again by itself. Paid plans are never changed."""
    plan = get(account.plan)
    if account.plan != default_plan() or not beta_active(now):
        return plan
    trial = get(BETA_PLAN)
    # The trial lifts how often and how much an account can scan, not how much it stores: the number of websites and the history stay the account's own, so when the
    # beta ends nothing has to be removed or chosen.
    return {**trial, "name": plan["name"], "label": BETA_LABEL, "deep_scan": False, "deep_scans_per_day": 0, "price": plan["price"],
            "max_websites": plan["max_websites"], "history_days": plan["history_days"],
            "full_port_scan": plan["full_port_scan"],      # one scan worker on a small server: the beta keeps the standard port list (owner decision, 19 Dec 2026)
            "beta": {"plan": BETA_PLAN, "until": beta_until().isoformat(), "own_plan": plan["label"]}}


def limit_reached(plan: dict, what: str, limit: int) -> HTTPException:
    """A number-of-things limit of the plan (waiting does not help; a bigger plan or removing one does)."""
    from app.services import limits
    details = limits.info(what, f"Your {plan['label']} plan includes up to {limit} {what}.",
                          upgrade=limits.upgrade_helps(plan, f"max_{what}"))
    return limits.refused(402, "plan_limit", details, max=limit, plan=plan["name"], plan_label=plan["label"])
