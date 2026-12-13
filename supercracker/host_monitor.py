"""Best-effort, privacy-preserving accounting for synthetic harness sockets."""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
import threading

try:
    from . import socket_probe
except ImportError:  # Probe is supplied by the macOS synthetic harness.
    socket_probe = None


_LIMIT = 4096
_SAMPLE_INTERVAL = 1.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(endpoint):
    protocol, address, port, _state = endpoint
    parsed = ipaddress.ip_address(str(address).split("%", 1)[0])
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        parsed = parsed.ipv4_mapped
    protocol = str(protocol).lower()
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError
    return protocol, parsed.compressed, port, parsed.is_loopback


class Monitor:
    """Sample the harness and Ollama socket views on a daemon thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._started = None
        self._finished = None
        self._reason = "not_started"
        self._samples = self._gaps = 0
        self._baseline = set()
        self._peers = {"harness": set(), "ollama": set()}
        self._unknown = False
        self._baseline_missing = False
        self._reference_set = False
        self._gap_seen = False
        self._overflow = False

    def start(self):
        with self._lock:
            if self._thread is not None:
                return self
            self._started = _now()
            self._reason = "running"
        self._sample(baseline=True)
        with self._lock:
            self._thread = threading.Thread(target=self._run, name="host-monitor", daemon=True)
            self._thread.start()
        return self

    def _sample(self, baseline=False):
        try:
            if socket_probe is None:
                raise RuntimeError
            # socket_probe.sample uses bounded subprocess calls; invoke it
            # directly so monitor lifecycle owns every sample operation.
            view = socket_probe.sample(os.getpid())
            if not isinstance(view, dict):
                raise ValueError
            current = {key: {_canonical(item)[:3] for item in view[key]} for key in self._peers}
        except Exception:
            with self._lock:
                self._gaps += 1
                self._unknown = self._gap_seen = True
                if baseline:
                    self._baseline_missing = True
            return
        with self._lock:
            self._samples += 1
            establish_reference = baseline or (self._baseline_missing and not self._reference_set)
            for scope, peers in current.items():
                if establish_reference:
                    self._baseline.update((scope, *peer) for peer in peers)
                self._peers[scope].update(peers)
                if len(self._peers[scope]) > _LIMIT:
                    self._unknown = self._overflow = True
                    self._peers[scope] = set(sorted(self._peers[scope])[:_LIMIT])
            if establish_reference:
                self._reference_set = True

    def _run(self):
        while not self._stop.wait(_SAMPLE_INTERVAL):
            with self._lock:
                if self._stop.is_set():
                    break
            self._sample()

    def stop(self) -> dict:
        with self._lock:
            already_stopped = self._finished is not None
        if already_stopped:
            return self._report()
        thread = self._thread
        if thread is not None:
            self._stop.set()
            # The probe contract bounds each underlying subprocess. Wait for
            # any in-flight sample to finish before taking the final sample.
            thread.join()
            with self._lock:
                self._reason = "stopped"
                self._finished = _now()
            self._sample()
            with self._lock:
                self._finished = _now()
        else:
            self._finished = _now()
        return self._report()

    def _report(self):
        with self._lock:
            peers_by_scope = {scope: set(peers) for scope, peers in self._peers.items()}
            baseline = set(self._baseline)
            unknown, samples, gaps = self._unknown, self._samples, self._gaps
            started, finished = self._started, self._finished
            baseline_missing, overflow, gap_seen = self._baseline_missing, self._overflow, self._gap_seen
            reason_state = self._reason
        scopes = {}
        for scope, peers in peers_by_scope.items():
            count = dict(loopback=0, baseline=0, new=0, public=0, other=0)
            for peer in peers:
                protocol, address, port = peer
                ip = ipaddress.ip_address(address)
                if ip.is_loopback:
                    count["loopback"] += 1
                else:
                    count["public" if ip.is_global else "other"] += 1
                    if (scope, *peer) in baseline or baseline_missing and not self._reference_set:
                        count["baseline"] += 1
                    else:
                        count["new"] += 1
            scopes[scope] = count
        reason = ("join_timeout" if reason_state == "join_timeout" else
                  "baseline_missing" if baseline_missing else "overflow" if overflow else
                  "probe_gap" if gap_seen else "stopped" if self._thread is not None else "not_started")
        return dict(schema=1, coverage="unknown" if unknown else "partial",
                    samples=samples, gaps=gaps, started=started or "",
                    finished=finished or _now(), reason=reason, scopes=scopes)
