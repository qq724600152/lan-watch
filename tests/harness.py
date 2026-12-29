"""LAN Watch 可靠性测试公共框架：隔离实例、HTTP 客户端、指标采集与结果落盘。"""
from __future__ import annotations

import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable

import psutil
import requests

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "target" / "release" / "lan-watch.exe"
ARTIFACTS = ROOT / "tests" / ".artifacts"
RESULTS = ROOT / "tests" / "results"
ORIGIN_SCHEME = "http"


@dataclass
class Sample:
    name: str
    status: str  # PASS / FAIL / WARN
    expected: str
    actual: str
    detail: dict[str, Any] = field(default_factory=dict)


class Report:
    def __init__(self, suite: str):
        self.suite = suite
        self.started = time.time()
        self.samples: list[Sample] = []
        self.raw: dict[str, Any] = {}

    def check(self, name: str, ok: bool, expected: str, actual: Any, detail: dict | None = None) -> bool:
        actual_str = str(actual)
        self.samples.append(Sample(name, "PASS" if ok else "FAIL", expected, actual_str, detail or {}))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {actual_str}" + (f" (期望 {expected})" if not ok else ""))
        return ok

    def note(self, name: str, actual: Any, detail: dict | None = None) -> None:
        self.samples.append(Sample(name, "INFO", "-", str(actual), detail or {}))

    def metric(self, key: str, value: Any) -> None:
        self.raw[key] = value

    @property
    def ok(self) -> bool:
        return all(s.status != "FAIL" for s in self.samples)

    def to_dict(self) -> dict:
        return {
            "suite": self.suite,
            "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started)),
            "duration_s": round(time.time() - self.started, 2),
            "passed": sum(s.status == "PASS" for s in self.samples),
            "failed": sum(s.status == "FAIL" for s in self.samples),
            "ok": self.ok,
            "samples": [asdict(s) for s in self.samples],
            "raw": self.raw,
        }


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * p / 100))))
    return round(ordered[idx], 3)


def summary(values: list[float]) -> dict:
    if not values:
        return {"count": 0, "min": 0, "p50": 0, "p95": 0, "p99": 0, "max": 0, "avg": 0}
    return {
        "count": len(values),
        "min": round(min(values), 3),
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99),
        "max": round(max(values), 3),
        "avg": round(statistics.mean(values), 3),
    }


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fresh_dir(tag: str) -> Path:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    d = ARTIFACTS / tag
    if d.exists():
        # Windows 上被占用文件需先确认进程已停止；用 cmd 强删绕过 shutil 拦截。
        subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(d)], check=False)
    d.mkdir(parents=True, exist_ok=True)
    return d


def remove_dir(d: Path) -> None:
    if d.exists():
        subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(d)], check=False)


def db_sizes(data_dir: Path) -> dict[str, int]:
    out = {}
    for name in ("lan-watch.db", "lan-watch.db-wal", "lan-watch.db-shm",
                 "lan-watch-auth.db", "lan-watch-auth.db-wal"):
        p = data_dir / name
        out[name] = p.stat().st_size if p.exists() else 0
    out["total"] = sum(out.values())
    return out


class Server:
    """管理隔离的 lan-watch.exe 实例（配置/数据独立、日志落文件）。"""

    def __init__(self, tag: str, port: int | None = None, listen: str = "127.0.0.1",
                 extra_args: list[str] | None = None, data_dir: Path | None = None):
        self.tag = tag
        self.port = port or free_port()
        self.listen = listen
        self.extra_args = extra_args or []
        self.data_dir = data_dir or fresh_dir(tag)
        self.config_path = self.data_dir / "config.toml"
        self.log_path = self.data_dir / "server.log"
        self.url = f"http://127.0.0.1:{self.port}"
        if not self.config_path.exists():
            shutil.copyfile(ROOT / "config.toml", self.config_path)
        self.proc: subprocess.Popen | None = None
        self._log = None

    def start(self, timeout: float = 30.0) -> "Server":
        if not EXE.is_file():
            raise FileNotFoundError(f"缺少发布版二进制: {EXE}")
        cmd = [str(EXE), "--config", str(self.config_path), "--data-dir", str(self.data_dir),
               "--listen", self.listen, "--port", str(self.port)] + self.extra_args
        self._log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(cmd, stdout=self._log, stderr=subprocess.STDOUT,
                                     cwd=str(self.data_dir))
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"服务启动失败 (exit={self.proc.returncode}): {self.log_text()[-1500:]}")
            try:
                r = requests.get(self.url + "/", timeout=0.6)
                if r.status_code == 200:
                    return self
            except requests.RequestException:
                pass
            time.sleep(0.1)
        self.stop()
        raise RuntimeError(f"服务 {timeout}s 内未就绪: {self.log_text()[-1500:]}")

    def stop(self, timeout: float = 8.0) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=timeout)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self._log:
            self._log.close()
            self._log = None
        self.proc = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()

    def log_text(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def process_metrics(self) -> dict:
        if not self.proc:
            return {}
        try:
            p = psutil.Process(self.proc.pid)
            return {
                "rss_mb": round(p.memory_info().rss / 1048576, 2),
                "handles": p.num_handles() if hasattr(p, "num_handles") else p.num_fds(),
                "cpu_percent": p.cpu_percent(interval=0.1),
            }
        except psutil.Error:
            return {}


class Client:
    def __init__(self, base_url: str, username: str = "admin", password: str = "StrongPass123!"):
        self.base = base_url.rstrip("/")
        self.session = requests.Session()
        self.username = username
        self.password = password
        self.latencies: list[float] = []
        self.setup_token: str | None = None

    def req(self, method: str, path: str, body: Any = None, *, auth: bool = True,
            measure: bool = True, timeout: float = 60.0, extra_headers: dict | None = None) -> requests.Response:
        headers = {"Origin": self.base, "Accept": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        t0 = time.perf_counter()
        try:
            r = self.session.request(method, self.base + path, json=body, headers=headers, timeout=timeout)
        finally:
            if measure:
                self.latencies.append((time.perf_counter() - t0) * 1000)
        return r

    def json(self, method: str, path: str, body: Any = None, **kw) -> Any:
        r = self.req(method, path, body, **kw)
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def auth_status(self) -> dict:
        return self.json("GET", "/api/auth/me", auth=False)

    def setup(self, setup_token: str | None = None) -> dict:
        body = {"username": self.username, "password": self.password}
        if setup_token:
            body["setup_token"] = setup_token
        r = self.req("POST", "/api/setup", body, auth=False)
        if r.status_code != 201:
            raise RuntimeError(f"setup -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def login(self) -> dict:
        r = self.req("POST", "/api/login", {"username": self.username, "password": self.password},
                     auth=False)
        if r.status_code != 200:
            raise RuntimeError(f"login -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def ensure_admin(self, setup_token: str | None = None) -> dict:
        st = self.auth_status()
        if st.get("needs_setup"):
            return self.setup(setup_token)
        if st.get("authenticated"):
            return {"ok": True, "username": st.get("username")}
        return self.login()

    def patch_config(self, patch: dict) -> dict:
        return self.json("PUT", "/api/config", patch)

    def snapshot(self) -> dict:
        return self.json("GET", "/api/snapshot")

    def wait_until(self, predicate: Callable[[dict], bool], timeout: float = 60.0,
                   interval: float = 0.4) -> tuple[bool, float, dict]:
        """轮询快照直到条件成立，返回 (是否成立, 收敛耗时, 最后快照)。"""
        t0 = time.perf_counter()
        last = {}
        while time.perf_counter() - t0 < timeout:
            try:
                last = self.snapshot()
                if predicate(last):
                    return True, round(time.perf_counter() - t0, 2), last
            except Exception:
                pass
            time.sleep(interval)
        return False, round(time.perf_counter() - t0, 2), last


def save_results(all_reports: list[Report]) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    path = RESULTS / f"reliability-{ts}.json"
    payload = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "binary": str(EXE),
        "overall_ok": all(r.ok for r in all_reports),
        "suites": [r.to_dict() for r in all_reports],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
