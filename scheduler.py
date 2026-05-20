"""
scheduler.py — Task scheduler for recurring scans and operations.

Wraps APScheduler (or a lightweight fallback) to let the UI/server
schedule:
  - Periodic port scans
  - CVE / bug sweeps
  - Network exploit runs
  - Health checks
  - Intel notifications

Public API:
    add_job(name, func_path, args, trigger, ...) -> dict
    remove_job(job_id) -> bool
    get_jobs() -> list[dict]
    pause_job(job_id) -> bool
    resume_job(job_id) -> bool
    start_scheduler() -> None
    stop_scheduler() -> None
"""
from __future__ import annotations

import importlib
import json
import threading
import time
from datetime import datetime

from database import log_scan

try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.interval import IntervalTrigger
    from apscheduler.triggers.cron import CronTrigger
    HAS_APSCHEDULER = True
except Exception:
    HAS_APSCHEDULER = False


# =====================================================================
#  Fallback: simple interval scheduler when APScheduler not installed
# =====================================================================
class _SimpleJob:
    def __init__(self, jid, name, func, args, kwargs, interval_sec):
        self.id = jid
        self.name = name
        self.func = func
        self.args = args or ()
        self.kwargs = kwargs or {}
        self.interval = interval_sec
        self.paused = False
        self.next_run = time.time() + interval_sec
        self.last_run = None
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            if not self.paused and time.time() >= self.next_run:
                try:
                    self.func(*self.args, **self.kwargs)
                except Exception as e:
                    log_scan('scheduler', self.name, 'error', str(e), 0)
                self.last_run = datetime.now().isoformat()
                self.next_run = time.time() + self.interval
            self._stop.wait(1.0)

    def stop(self):
        self._stop.set()

    def info(self):
        return {
            'id': self.id, 'name': self.name,
            'interval': self.interval, 'paused': self.paused,
            'last_run': self.last_run,
            'next_run': datetime.fromtimestamp(self.next_run).isoformat()
                        if self.next_run else None,
        }


class _SimpleScheduler:
    def __init__(self):
        self._jobs: dict[str, _SimpleJob] = {}
        self._counter = 0
        self._running = False

    def start(self):
        self._running = True
        for j in self._jobs.values():
            j.start()

    def shutdown(self):
        self._running = False
        for j in self._jobs.values():
            j.stop()

    def add_job(self, func, trigger, id=None, name='', args=None, kwargs=None,
                **trigger_kw):
        self._counter += 1
        jid = id or f'job_{self._counter}'
        # Parse interval from trigger kwargs
        interval = trigger_kw.get('seconds', 3600)
        if trigger_kw.get('minutes'):
            interval = trigger_kw['minutes'] * 60
        if trigger_kw.get('hours'):
            interval = trigger_kw['hours'] * 3600
        job = _SimpleJob(jid, name, func, args, kwargs, interval)
        self._jobs[jid] = job
        if self._running:
            job.start()
        return job

    def remove_job(self, jid):
        j = self._jobs.pop(jid, None)
        if j:
            j.stop()

    def get_jobs(self):
        return list(self._jobs.values())

    def pause_job(self, jid):
        j = self._jobs.get(jid)
        if j:
            j.paused = True

    def resume_job(self, jid):
        j = self._jobs.get(jid)
        if j:
            j.paused = False


# =====================================================================
#  Unified scheduler wrapper
# =====================================================================
_scheduler = None
_lock = threading.Lock()


def _get_scheduler():
    global _scheduler
    if _scheduler is None:
        if HAS_APSCHEDULER:
            _scheduler = BackgroundScheduler(daemon=True)
        else:
            _scheduler = _SimpleScheduler()
    return _scheduler


def start_scheduler():
    s = _get_scheduler()
    try:
        s.start()
    except Exception:
        pass
    log_scan('scheduler', 'system', 'start', 'scheduler started', 1)


def stop_scheduler():
    s = _get_scheduler()
    try:
        s.shutdown(wait=False)
    except Exception:
        try:
            s.shutdown()
        except Exception:
            pass
    log_scan('scheduler', 'system', 'stop', 'scheduler stopped', 1)


def _resolve_func(func_path: str):
    """Resolve 'module.function' string to actual callable."""
    parts = func_path.rsplit('.', 1)
    if len(parts) == 2:
        mod = importlib.import_module(parts[0])
        return getattr(mod, parts[1])
    return None


def add_job(name: str, func_path: str, args: list = None,
            trigger: str = 'interval', **trigger_kwargs) -> dict:
    """
    Add a scheduled job.
    func_path: 'module.function' e.g. 'botnet.health_check'
    trigger: 'interval' or 'cron'
    trigger_kwargs: seconds=300, minutes=5, hours=1, etc.
    """
    fn = _resolve_func(func_path)
    if not fn:
        return {'ok': False, 'error': f'cannot resolve {func_path}'}

    s = _get_scheduler()
    jid = f'{name}_{int(time.time())}'

    if HAS_APSCHEDULER:
        if trigger == 'cron':
            trig = CronTrigger(**trigger_kwargs)
        else:
            trig = IntervalTrigger(**trigger_kwargs)
        job = s.add_job(fn, trig, id=jid, name=name, args=args or [])
        log_scan('scheduler', name, 'add_job', f'id={jid} trigger={trigger}', 1)
        return {'ok': True, 'id': jid, 'name': name, 'trigger': trigger}
    else:
        job = s.add_job(fn, trigger, id=jid, name=name, args=args, **trigger_kwargs)
        log_scan('scheduler', name, 'add_job', f'id={jid}', 1)
        return {'ok': True, 'id': jid, 'name': name}


def remove_job(job_id: str) -> bool:
    try:
        _get_scheduler().remove_job(job_id)
        log_scan('scheduler', job_id, 'remove_job', '', 1)
        return True
    except Exception:
        return False


def pause_job(job_id: str) -> bool:
    try:
        _get_scheduler().pause_job(job_id)
        return True
    except Exception:
        return False


def resume_job(job_id: str) -> bool:
    try:
        _get_scheduler().resume_job(job_id)
        return True
    except Exception:
        return False


def get_jobs() -> list[dict]:
    s = _get_scheduler()
    jobs = s.get_jobs()
    out = []
    for j in jobs:
        if HAS_APSCHEDULER:
            out.append({
                'id': j.id, 'name': j.name,
                'next_run': str(j.next_run_time) if j.next_run_time else None,
                'trigger': str(j.trigger),
            })
        else:
            out.append(j.info())
    return out


if __name__ == '__main__':
    start_scheduler()
    print(f'Scheduler running (APScheduler={HAS_APSCHEDULER})')
    print('Jobs:', get_jobs())
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_scheduler()
