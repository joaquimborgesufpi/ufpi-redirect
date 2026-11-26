"""
Zero-dependency Prometheus text-format metrics collector and ASGI middleware.
Compatible with Prometheus scraping at /metrics across all FastAPI services.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Tuple

try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse, PlainTextResponse, Response
except ImportError:  # pragma: no cover
    BaseHTTPMiddleware = object  # type: ignore
    Request = object  # type: ignore
    JSONResponse = object  # type: ignore
    PlainTextResponse = object  # type: ignore
    Response = object  # type: ignore

_ndjson_logger = logging.getLogger("infra_claus.telemetry")

_UUID_OR_NUM = re.compile(r"/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9]+)(?=/|$)")
_HISTOGRAM_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    return _UUID_OR_NUM.sub("/:id", path)[:120]


class MetricsRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._start_time = time.time()
        self._http_requests: Dict[Tuple[str, str, str, str], int] = defaultdict(int)
        self._http_duration_sum: Dict[Tuple[str, str, str], float] = defaultdict(float)
        self._http_duration_count: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._http_duration_buckets: Dict[Tuple[str, str, str, str], int] = defaultdict(int)
        self._auth_events: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._custom_collectors: List[Callable[[], Iterable[str]]] = []

    def observe_http(self, app_name: str, method: str, path: str, status: int, duration: float) -> None:
        norm = _normalize_path(path)
        with self._lock:
            self._http_requests[(app_name, method, norm, str(status))] += 1
            key = (app_name, method, norm)
            self._http_duration_sum[key] += duration
            self._http_duration_count[key] += 1
            for b in _HISTOGRAM_BUCKETS:
                if duration <= b:
                    self._http_duration_buckets[(app_name, method, norm, str(b))] += 1
            self._http_duration_buckets[(app_name, method, norm, "+Inf")] += 1

    def record_auth(self, app_name: str, provider: str, outcome: str) -> None:
        with self._lock:
            self._auth_events[(app_name, provider, outcome)] += 1

    def register_collector(self, fn: Callable[[], Iterable[str]]) -> None:
        with self._lock:
            self._custom_collectors.append(fn)

    def render(self, app_name: str, version: str = "2.0.0") -> str:
        lines: List[str] = [
            "# HELP infra_app_info Application build information.",
            "# TYPE infra_app_info gauge",
            f'infra_app_info{{app="{_esc(app_name)}",version="{_esc(version)}"}} 1',
            "# HELP infra_process_uptime_seconds Process uptime in seconds.",
            "# TYPE infra_process_uptime_seconds gauge",
            f'infra_process_uptime_seconds{{app="{_esc(app_name)}"}} {time.time() - self._start_time:.2f}',
        ]
        with self._lock:
            if self._http_requests:
                lines.append("# HELP infra_http_requests_total Total HTTP requests handled.")
                lines.append("# TYPE infra_http_requests_total counter")
                for (a, m, p, s), val in sorted(self._http_requests.items()):
                    lines.append(
                        f'infra_http_requests_total{{app="{_esc(a)}",method="{_esc(m)}",path="{_esc(p)}",status="{_esc(s)}"}} {val}'
                    )
            if self._http_duration_count:
                lines.append("# HELP infra_http_request_duration_seconds HTTP request latency histogram.")
                lines.append("# TYPE infra_http_request_duration_seconds histogram")
                for (a, m, p), cnt in sorted(self._http_duration_count.items()):
                    for b in [str(x) for x in _HISTOGRAM_BUCKETS] + ["+Inf"]:
                        bval = self._http_duration_buckets.get((a, m, p, b), 0)
                        lines.append(
                            f'infra_http_request_duration_seconds_bucket{{app="{_esc(a)}",method="{_esc(m)}",path="{_esc(p)}",le="{b}"}} {bval}'
                        )
                    lines.append(
                        f'infra_http_request_duration_seconds_sum{{app="{_esc(a)}",method="{_esc(m)}",path="{_esc(p)}"}} {self._http_duration_sum[(a, m, p)]:.6f}'
                    )
                    lines.append(
                        f'infra_http_request_duration_seconds_count{{app="{_esc(a)}",method="{_esc(m)}",path="{_esc(p)}"}} {cnt}'
                    )
            if self._auth_events:
                lines.append("# HELP infra_auth_events_total Authentication events by provider and outcome.")
                lines.append("# TYPE infra_auth_events_total counter")
                for (a, prov, out), val in sorted(self._auth_events.items()):
                    lines.append(
                        f'infra_auth_events_total{{app="{_esc(a)}",provider="{_esc(prov)}",outcome="{_esc(out)}"}} {val}'
                    )
            collectors = list(self._custom_collectors)

        for fn in collectors:
            try:
                for line in fn():
                    lines.append(line)
            except Exception:
                continue

        return "\n".join(lines) + "\n"


metrics_registry = MetricsRegistry()


class PrometheusMetricsMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, app_name: str, version: str = "2.0.0"):
        super().__init__(app)
        self.app_name = app_name
        self.version = version

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path == "/metrics":
            return PlainTextResponse(
                metrics_registry.render(self.app_name, self.version),
                media_type="text/plain; version=0.0.4; charset=utf-8",
            )
        if path == "/health/live":
            return JSONResponse(
                {"status": "UP", "service": self.app_name, "version": self.version},
                status_code=200,
            )
        if path == "/health/ready":
            return JSONResponse(
                {
                    "status": "READY",
                    "service": self.app_name,
                    "version": self.version,
                    "uptime_seconds": round(time.time() - metrics_registry._start_time, 2),
                },
                status_code=200,
            )

        trace_id = (
            getattr(getattr(request, "state", None), "correlation_id", None)
            or request.headers.get("x-correlation-id")
            or request.headers.get("x-request-id")
            or str(uuid.uuid4())
        )
        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers.setdefault("X-Correlation-Id", trace_id)
            return response
        finally:
            duration = time.perf_counter() - start
            metrics_registry.observe_http(self.app_name, request.method, path, status_code, duration)
            if path not in ("/health", "/api/health", "/metrics"):
                _ndjson_logger.info(
                    json.dumps(
                        {
                            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            "level": "WARN" if status_code >= 400 else "INFO",
                            "service": self.app_name,
                            "trace_id": trace_id,
                            "event": "http.request",
                            "http": {
                                "method": request.method,
                                "route": _normalize_path(path),
                                "status_code": status_code,
                                "duration_ms": round(duration * 1000, 2),
                                "ip": request.client.host if request.client else "unknown",
                            },
                        },
                        separators=(",", ":"),
                    )
                )
