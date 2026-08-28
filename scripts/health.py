#!/usr/bin/env python3
"""
CTFWithAI Health Dashboard

Usage:
  python scripts/health.py              # single snapshot
  python scripts/health.py --watch      # auto-refresh every 5s
  python scripts/health.py --watch 10   # auto-refresh every 10s

Reads BACKEND_URL and ENGINE_URL from environment, or falls back to localhost defaults.
"""

import argparse
import os
import socket
import sys
import time
from datetime import datetime

try:
    import requests
except ImportError:
    print("Missing dependency: pip install requests")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.columns import Columns
    from rich.text import Text
    from rich.live import Live
    from rich.layout import Layout
    from rich import box
except ImportError:
    print("Missing dependency: pip install rich")
    sys.exit(1)

console = Console()

BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:8000")
ENGINE_URL  = os.environ.get("ENGINE_URL",  "http://localhost:9001")
MYSQL_HOST  = os.environ.get("DB_HOST",     "localhost")
MYSQL_PORT  = int(os.environ.get("DB_PORT", "3306"))

# ── Colour helpers ────────────────────────────────────────────────────────────

def status_dot(ok: bool) -> Text:
    return Text("● ", style="bold green" if ok else "bold red")

def ok_text(ok: bool, label_ok="healthy", label_fail="unreachable") -> Text:
    label = label_ok if ok else label_fail
    return Text(label, style="green" if ok else "red")

def latency_bar(ms: float | None, width: int = 22) -> Text:
    """Horizontal bar that fills proportionally up to 500 ms."""
    if ms is None:
        return Text("─" * width + "  timeout", style="red")
    cap   = 500.0
    ratio = min(ms / cap, 1.0)
    filled = int(ratio * width)
    empty  = width - filled

    if ms < 150:
        style = "green"
    elif ms < 350:
        style = "yellow"
    else:
        style = "red"

    bar = Text()
    bar.append("█" * filled, style=style)
    bar.append("░" * empty,  style="bright_black")
    bar.append(f"  {ms:.0f} ms", style=style)
    return bar

def count_bar(value: int, total: int, width: int = 18, style: str = "cyan") -> Text:
    """Horizontal bar scaled against a total."""
    if total == 0:
        filled = 0
    else:
        filled = max(1, int((value / total) * width)) if value else 0
    empty = width - filled
    bar = Text()
    bar.append("█" * filled, style=style)
    bar.append("░" * empty,  style="bright_black")
    bar.append(f"  {value}", style=style)
    return bar


# ── Probes ────────────────────────────────────────────────────────────────────

def probe(url: str, timeout: int = 5) -> tuple[bool, float | None, dict]:
    try:
        t0 = time.monotonic()
        r  = requests.get(url, timeout=timeout)
        ms = (time.monotonic() - t0) * 1000
        return r.status_code < 500, ms, r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    except Exception:
        return False, None, {}

def probe_mysql(host: str, port: int, timeout: int = 3) -> tuple[bool, float | None]:
    try:
        t0 = time.monotonic()
        with socket.create_connection((host, port), timeout=timeout):
            pass
        ms = (time.monotonic() - t0) * 1000
        return True, ms
    except Exception:
        return False, None


# ── Panels ────────────────────────────────────────────────────────────────────

def build_services_panel(
    backend_ok, backend_ms,
    engine_ok,  engine_ms,
    mysql_ok,   mysql_ms,
) -> Panel:
    t = Table.grid(padding=(0, 2))
    t.add_column(justify="left",  no_wrap=True)
    t.add_column(justify="left",  no_wrap=True)
    t.add_column(justify="left",  no_wrap=True)
    t.add_column(justify="left",  no_wrap=True)
    t.add_column(justify="left",  no_wrap=True, min_width=30)

    t.add_row(
        status_dot(backend_ok),
        Text("Backend API", style="bold"),
        Text(f":{BACKEND_URL.rsplit(':', 1)[-1]}", style="bright_black"),
        ok_text(backend_ok),
        latency_bar(backend_ms),
    )
    t.add_row(
        status_dot(engine_ok),
        Text("Engine",      style="bold"),
        Text(f":{ENGINE_URL.rsplit(':', 1)[-1]}",  style="bright_black"),
        ok_text(engine_ok),
        latency_bar(engine_ms),
    )
    t.add_row(
        status_dot(mysql_ok),
        Text("MySQL",       style="bold"),
        Text(f":{MYSQL_PORT}",           style="bright_black"),
        ok_text(mysql_ok, "reachable"),
        latency_bar(mysql_ms),
    )

    return Panel(t, title="[bold]Services[/bold]", border_style="bright_blue", padding=(0, 1))


def build_engine_panel(data: dict) -> Panel:
    if not data:
        return Panel(
            Text("Engine unreachable", style="red"),
            title="[bold]Engine Internals[/bold]",
            border_style="bright_blue",
            padding=(0, 1),
        )

    llm_ok    = data.get("llm_connected", False)
    docker_ok = data.get("docker_connected", False)
    val_on    = data.get("phase4_validation") == "enabled"
    model     = data.get("model", "n/a")
    vuln_cnt  = data.get("total_vuln_types", "?")

    left = Table.grid(padding=(0, 2))
    left.add_column(no_wrap=True)
    left.add_column(no_wrap=True)
    left.add_column(no_wrap=True)

    def row(label, value, ok):
        icon = Text("✓", style="bold green") if ok else Text("✗", style="bold red")
        left.add_row(Text(label, style="dim"), Text(str(value)), icon)

    row("LLM",        model,                              llm_ok)
    row("Docker",     data.get("docker_message", "")[:30], docker_ok)
    row("Validator",  "enabled" if val_on else "disabled", val_on)
    left.add_row(Text("Vuln Types", style="dim"), Text(str(vuln_cnt), style="cyan"), Text(""))

    models = data.get("agent_models", {})
    right = Table(show_header=True, header_style="bold dim", box=box.SIMPLE, padding=(0, 1))
    right.add_column("Agent",  style="dim", no_wrap=True)
    right.add_column("Model",  style="cyan")

    agent_order = ["researcher", "architect", "coder", "critic", "devops", "validator"]
    for a in agent_order:
        m = models.get(a, "")
        short = m.split("/")[-1] if "/" in m else m
        right.add_row(a.capitalize(), short or "inherited")

    content = Columns([left, right], equal=False, expand=True)
    return Panel(content, title="[bold]Engine Internals[/bold]", border_style="bright_blue", padding=(0, 1))


def build_jobs_panel(engine_ok: bool) -> Panel:
    if not engine_ok:
        return Panel(
            Text("Engine unreachable", style="red"),
            title="[bold]Active Jobs[/bold]",
            border_style="bright_blue",
            padding=(0, 1),
        )

    try:
        r = requests.get(f"{ENGINE_URL}/jobs", timeout=5)
        jobs = r.json().get("jobs", [])
    except Exception:
        jobs = []

    running = sum(1 for j in jobs if j["status"] == "running")
    pending = sum(1 for j in jobs if j["status"] == "pending")
    done    = sum(1 for j in jobs if j["status"] == "done")
    failed  = sum(1 for j in jobs if j["status"] == "failed")
    total   = len(jobs)

    t = Table.grid(padding=(0, 2))
    t.add_column(justify="left", no_wrap=True, min_width=10)
    t.add_column(justify="left", no_wrap=True, min_width=30)

    t.add_row(Text("Running", style="bold yellow"), count_bar(running, max(total, 1), style="yellow"))
    t.add_row(Text("Pending", style="bold cyan"),   count_bar(pending, max(total, 1), style="cyan"))
    t.add_row(Text("Done",    style="bold green"),  count_bar(done,    max(total, 1), style="green"))
    t.add_row(Text("Failed",  style="bold red"),    count_bar(failed,  max(total, 1), style="red"))

    return Panel(t, title=f"[bold]Jobs  (total: {total})[/bold]", border_style="bright_blue", padding=(0, 1))


# ── Full render ───────────────────────────────────────────────────────────────

def render(watch: bool = False, interval: int = 5) -> object:
    backend_ok, backend_ms, _   = probe(f"{BACKEND_URL}/api/health")
    engine_ok,  engine_ms,  eng = probe(f"{ENGINE_URL}/health")
    mysql_ok,   mysql_ms        = probe_mysql(MYSQL_HOST, MYSQL_PORT)

    services = build_services_panel(
        backend_ok, backend_ms,
        engine_ok,  engine_ms,
        mysql_ok,   mysql_ms,
    )
    engine_panel = build_engine_panel(eng if engine_ok else {})
    jobs_panel   = build_jobs_panel(engine_ok)

    now = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
    footer_text = f"  Checked at {now}"
    if watch:
        footer_text += f"   [dim]auto-refresh every {interval}s   Ctrl+C to exit[/dim]"

    all_ok = backend_ok and engine_ok and mysql_ok
    overall = Text()
    overall.append("  System status: ")
    if all_ok:
        overall.append("all systems operational", style="bold green")
    elif backend_ok or engine_ok:
        overall.append("degraded", style="bold yellow")
    else:
        overall.append("down", style="bold red")

    from rich.console import Group
    return Group(
        Text(""),
        Panel(
            Text("CTFWithAI  -  Health Dashboard", justify="center", style="bold"),
            border_style="bright_blue",
            padding=(0, 0),
        ),
        overall,
        Text(""),
        services,
        engine_panel,
        jobs_panel,
        Text(footer_text, style="dim"),
        Text(""),
    )


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="CTFWithAI Health Dashboard")
    parser.add_argument("--watch",    action="store_true", help="Auto-refresh mode")
    parser.add_argument("interval",   nargs="?", type=int, default=5, help="Refresh interval in seconds (default 5)")
    args = parser.parse_args()

    if args.watch:
        with Live(render(watch=True, interval=args.interval), refresh_per_second=1, screen=False) as live:
            try:
                while True:
                    time.sleep(args.interval)
                    live.update(render(watch=True, interval=args.interval))
            except KeyboardInterrupt:
                pass
    else:
        console.print(render(watch=False))


if __name__ == "__main__":
    main()
