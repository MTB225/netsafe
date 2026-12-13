"""Application state + capture state machine (stopped / running / paused).

The controller keeps what the UI shows (newest packets and threats, selection,
session statistics) and forwards user actions to the capture source: the real
backend (`sources.BackendSource`) or the demo simulator (`model.SimulatedSource`).
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import List, Set

from PySide6.QtCore import QObject, QTimer, Signal

from .model import Batch, Packet, SimSettings, SimulatedSource, Stats, Threat, TICK_SECONDS

MAX_PACKETS = 400
MAX_THREATS = 200


class CaptureController(QObject):
    batch_applied = Signal(int, int)  # (new packets, new threats)
    state_changed = Signal()          # capture state / selection / statuses / backend online changed
    notice = Signal(str, bool)        # (message, is_error) - shown in the main window header

    def __init__(self, source=None, parent=None) -> None:
        super().__init__(parent)
        self.source = source or SimulatedSource()
        self.capture = "stopped"
        self.starting = False             # a Start request is in flight (the first one can take seconds)
        self._start_job = None
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsafe-start")
        self.packets: List[Packet] = []   # newest first
        self.threats: List[Threat] = []   # newest first
        self.selected: Set[str] = set()
        self.stats = Stats()
        self._timer = QTimer(self)
        self._timer.setInterval(int(TICK_SECONDS * 1000))
        self._timer.timeout.connect(self._tick)
        self._was_online = None
        self._watch = QTimer(self)       # backend online / offline changes
        self._watch.setInterval(1000)
        self._watch.timeout.connect(self._check_online)
        self._watch.start()

    # ---- source info
    @property
    def backend(self) -> bool:
        return bool(getattr(self.source, "is_backend", False))

    @property
    def online(self) -> bool:
        return bool(getattr(self.source, "online", True))

    @property
    def settings(self) -> SimSettings:
        """Simulator settings (demo mode only). The backend settings live in the backend."""
        return self.source.settings

    def _call(self, fn, *args, quiet: bool = False):
        """Run a source action; report a failure in the UI instead of raising."""
        try:
            return True, fn(*args)
        except Exception as e:  # BackendError, or anything unexpected from the source
            if not quiet:
                self.notice.emit(str(e), True)
            return False, None

    def _check_online(self) -> None:
        on = self.online
        st = getattr(self.source, "backend_state", {}) or {}
        shown = (st.get("state"), st.get("enforcing"), st.get("source"), st.get("model_loaded"))
        if shown != getattr(self, "_shown_state", None):
            self._shown_state = shown
            self.state_changed.emit()                      # header indicator
        if on != self._was_online:
            if self._was_online is not None and self.backend:
                self.notice.emit("Backend online" if on else "Backend offline - is 'python -m backend' running?",
                                 not on)
            self._was_online = on
            self.state_changed.emit()
        if self.backend and on and self.capture == "running":
            if st.get("state") == "stopped":
                # the backend stopped on its own (capture error, restart): follow it
                self.notice.emit(f"Capture stopped by the backend: {st.get('error') or 'no reason given'}", True)
                self.source.pause_polling()
                self._finish_run()
                self.capture = "stopped"
                self.state_changed.emit()

    # ---- capture controls
    def start(self) -> None:
        if self.capture == "running" or self.starting:
            return
        # run the request off the UI thread so the window stays responsive while the backend loads
        self.starting = True
        if self.backend:
            self.notice.emit("Starting capture...", False)
        self._start_job = self._pool.submit(self.source.start, self.capture == "paused")
        QTimer.singleShot(50, self._start_poll)
        self.state_changed.emit()

    def _start_poll(self) -> None:
        job = self._start_job
        if job is None:
            return
        if not job.done():
            QTimer.singleShot(50, self._start_poll)
            return
        self._start_job, self.starting = None, False
        try:
            st = job.result()
        except Exception as e:
            self.notice.emit(str(e), True)
            self.state_changed.emit()
            return
        if self.capture == "stopped":
            self.stats.sessions += 1
        self.stats.running_since = time.time()
        self.capture = "running"
        self._timer.start()
        if self.backend and st:
            mode = "ENFORCE" if st.get("enforcing") else "MONITOR"
            if st.get("model_loaded"):
                model, bad = "MLP loaded", False
            elif st.get("source") == "demo":
                model, bad = "MLP not used with demo traffic", False
            else:
                model, bad = st.get("model_error") or "MLP off", True
            where = f" on {st.get('interface') or 'default adapter'}" if st.get("source") == "scapy" else ""
            self.notice.emit(f"Capturing: {st.get('source', '?')} source{where}, {mode}, {model}", bad)
        self.state_changed.emit()

    def pause(self) -> None:
        if self.capture != "running":
            return
        self._call(self.source.pause)
        self._finish_run()
        self.capture = "paused"
        self.state_changed.emit()

    def stop(self) -> None:
        if self.capture == "stopped":
            return
        self._call(self.source.stop)
        self._tick(force=True)            # flows scored by the final flush
        self._finish_run()
        self.capture = "stopped"
        self.state_changed.emit()

    def _finish_run(self) -> None:
        self._timer.stop()
        if self.stats.running_since is not None:
            self.stats.accumulated += max(0.0, time.time() - self.stats.running_since)
        self.stats.running_since = None

    def _tick(self, force: bool = False) -> None:
        if self.capture != "running" and not force:
            return
        batch: Batch = self.source.tick()
        if not batch.packets and not batch.threats:
            return
        self.packets = (list(reversed(batch.packets)) + self.packets)[:MAX_PACKETS]
        known = {t.id for t in self.threats}
        fresh = [t for t in batch.threats if t.id not in known]
        self.threats = (list(reversed(fresh)) + self.threats)[:MAX_THREATS]
        # the model flags FLOWS after their packets were shown: re-colour those packets now
        flagged = {t.id for t in fresh}
        if flagged:
            for p in self.packets:
                if p.flow_id in flagged:
                    p.level = "threat"
        self.selected &= {t.id for t in self.threats}
        s = self.stats
        s.total_packets += len(batch.packets)
        s.total_threats += len(fresh)
        s.total_bytes += sum(p.length for p in batch.packets)
        for t in fresh:
            s.by_type[t.type] = s.by_type.get(t.type, 0) + 1
        self.batch_applied.emit(len(batch.packets), len(fresh))

    # ---- threat actions
    def toggle_select(self, threat_id: str) -> None:
        self.selected ^= {threat_id}
        self.state_changed.emit()

    def set_status(self, status: str) -> None:
        if not self.selected:
            return
        ids = [t.id for t in self.threats if t.id in self.selected]
        ok, enforced = self._call(self.source.set_status, ids, status)
        if not ok:
            return
        for t in self.threats:
            if t.id in self.selected:
                t.status = status
        if self.backend:
            n = len(ids)
            what = f"{n} threat{'s' if n != 1 else ''}"
            if status == "quarantined":
                how = "source IP blocked now" if any(enforced or []) else \
                      "recorded, blocked once enforce mode is on"
                self.notice.emit(f"Quarantined {what}: {how}", False)
            elif status == "allowed":
                self.notice.emit(f"Allowed {what}: source IP added to the allowlist", False)
        self.selected.clear()
        self.state_changed.emit()

    def remove_selected(self) -> None:
        if not self.selected:
            return
        ok, _ = self._call(self.source.remove, list(self.selected))
        if not ok:
            return
        self.threats = [t for t in self.threats if t.id not in self.selected]
        self.selected.clear()
        self.state_changed.emit()

    # ---- data management
    def clear_packets(self) -> None:
        ok, _ = self._call(self.source.clear_packets)
        if ok:
            self.packets = []
            self.batch_applied.emit(0, 0)

    def clear_threats(self) -> None:
        ok, _ = self._call(self.source.clear_threats)
        if ok:
            self.threats = []
            self.selected.clear()
            self.batch_applied.emit(0, 0)
            self.state_changed.emit()

    def reset_stats(self) -> None:
        self._call(self.source.reset_stats)
        running = self.capture == "running"
        self.stats = Stats(running_since=time.time() if running else None,
                           sessions=0 if self.capture == "stopped" else 1)
        self.state_changed.emit()

    def shutdown(self) -> None:
        """Called when the window closes: stop a running capture and the poll thread."""
        self._pool.shutdown(wait=False, cancel_futures=True)
        if self.backend and self.capture != "stopped":
            self._call(self.source.stop, quiet=True)
        self.source.close()
