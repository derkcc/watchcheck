"""Read-only macOS system collectors.

Every function here is strictly read-only: it shells out to standard macOS
inspection tools (``ps``, ``launchctl``, ``systemextensionsctl``, ``kextstat``,
``profiles``, ``security``) or reads plist files, and never modifies anything.

All collectors degrade gracefully: if a command is missing, blocked by SIP, or
needs privileges we don't have, the collector returns whatever it could read
plus a human-readable ``note`` explaining the gap. This honesty matters — the
whole point of the tool is to tell the user what we *can* and *cannot* prove.
"""

from __future__ import annotations

import glob
import os
import plistlib
import subprocess
from dataclasses import dataclass, field
from typing import Any


def _run(cmd: list[str], timeout: int = 15) -> tuple[str, str | None]:
    """Run a command read-only. Returns (stdout, note_if_failed)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout:
            return "", f"`{' '.join(cmd)}` exited {proc.returncode}: {proc.stderr.strip()[:200]}"
        return proc.stdout, None
    except FileNotFoundError:
        return "", f"`{cmd[0]}` not found on this system"
    except subprocess.TimeoutExpired:
        return "", f"`{' '.join(cmd)}` timed out after {timeout}s"
    except Exception as exc:  # pragma: no cover - defensive
        return "", f"`{' '.join(cmd)}` failed: {exc}"


@dataclass
class Inventory:
    """Everything we read from the machine, normalized for matching."""

    processes: list[dict[str, Any]] = field(default_factory=list)
    launch_items: list[dict[str, Any]] = field(default_factory=list)
    system_extensions: list[str] = field(default_factory=list)
    kexts: list[str] = field(default_factory=list)
    certificates: list[str] = field(default_factory=list)
    mdm: dict[str, Any] = field(default_factory=dict)
    gpu: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "processes": self.processes,
            "launch_items": self.launch_items,
            "system_extensions": self.system_extensions,
            "kexts": self.kexts,
            "certificates": self.certificates,
            "mdm": self.mdm,
            "gpu": self.gpu,
            "notes": self.notes,
        }


def collect_processes() -> tuple[list[dict[str, Any]], str | None]:
    """Running processes via ``ps`` (read-only).

    Two passes, both with ``-ww`` (no column-width truncation) and the
    space-containing column LAST so splitting is safe:
      * pid+comm — executable path (may contain spaces, e.g. "Google Chrome")
      * pid+user+args — full command line, joined back by pid
    A single ``...,comm,args`` is unparseable because BOTH comm and args contain
    spaces; the old whitespace split mangled "Google Chrome" into "Google" and
    truncated names to 16 chars. This replaces that.
    """
    comm_out, note = _run(["ps", "-axww", "-o", "pid=,comm="])
    comm_by_pid: dict[str, str] = {}
    order: list[str] = []
    for line in comm_out.splitlines():
        if not line.strip():
            continue
        parts = line.strip().split(None, 1)
        if len(parts) < 2:
            continue
        comm_by_pid[parts[0]] = parts[1]
        order.append(parts[0])

    # numeric resource fields (no spaces) before args (which has spaces, kept last)
    meta_out, _ = _run(["ps", "-axww", "-o", "pid=,user=,%cpu=,%mem=,rss=,args="])
    meta_by_pid: dict[str, dict[str, Any]] = {}
    for line in meta_out.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 5:
            continue
        pid = parts[0]
        try:
            cpu = float(parts[2]); mem = float(parts[3]); rss_kb = int(parts[4])
        except ValueError:
            cpu = 0.0; mem = 0.0; rss_kb = 0
        meta_by_pid[pid] = {
            "user": parts[1], "cpu": cpu, "mem": mem,
            "rss_mb": round(rss_kb / 1024, 1),
            "args": parts[5] if len(parts) > 5 else "",
        }

    procs: list[dict[str, Any]] = []
    for pid in order:
        comm = comm_by_pid.get(pid, "")
        m = meta_by_pid.get(pid, {})
        procs.append(
            {
                "pid": pid,
                "user": m.get("user", ""),
                "comm": comm,
                "name": os.path.basename(comm) if comm else "",
                "args": m.get("args") or comm,
                "cpu": m.get("cpu", 0.0),
                "mem": m.get("mem", 0.0),
                "rss_mb": m.get("rss_mb", 0.0),
            }
        )
    return procs, note


def collect_gpu() -> tuple[dict[str, Any], str | None]:
    """System-wide GPU utilization via ioreg (read-only, no sudo).

    macOS exposes no per-process GPU accounting without elevated tooling
    (`sudo powermetrics`), so we honestly report the WHOLE-DEVICE figures only.
    """
    out, note = _run(["ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"])
    info: dict[str, Any] = {}
    import re as _re

    for key, label in [
        ("Device Utilization %", "device"),
        ("Renderer Utilization %", "renderer"),
        ("Tiler Utilization %", "tiler"),
    ]:
        m = _re.search(rf'"{key}"=(\d+)', out)
        if m:
            info[label] = int(m.group(1))
    if not info and not note:
        note = "GPU utilization not exposed by ioreg on this system"
    info["per_process"] = None  # not available without sudo powermetrics
    return info, note


_LAUNCH_DIRS = [
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
    os.path.expanduser("~/Library/LaunchAgents"),
]


def collect_launch_items() -> tuple[list[dict[str, Any]], str | None]:
    """Persistent launchd jobs (third-party only; system dirs skipped)."""
    items: list[dict[str, Any]] = []
    skipped = 0
    for d in _LAUNCH_DIRS:
        for path in glob.glob(os.path.join(d, "*.plist")):
            try:
                with open(path, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception:
                skipped += 1
                continue
            program = pl.get("Program", "")
            argv = pl.get("ProgramArguments", [])
            items.append(
                {
                    "label": pl.get("Label", os.path.basename(path)),
                    "path": path,
                    "program": program or (argv[0] if argv else ""),
                    "args": " ".join(argv) if argv else program,
                }
            )
    note = f"{skipped} plist(s) unreadable (likely permissions)" if skipped else None
    return items, note


def collect_system_extensions() -> tuple[list[str], str | None]:
    """System extensions (network/endpoint-security) via systemextensionsctl."""
    out, note = _run(["systemextensionsctl", "list"])
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    # Keep lines that look like extension entries (they contain bundle ids).
    ext = [ln for ln in lines if "." in ln and ("activated" in ln or "[" in ln or "enabled" in ln)]
    return ext or lines, note


def collect_kexts() -> tuple[list[str], str | None]:
    """Loaded kernel extensions via kextstat (deprecated but still works)."""
    out, note = _run(["kextstat", "-l"])
    kexts = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        # last column is the bundle id; skip Apple's own com.apple.* to reduce noise
        toks = ln.split()
        bundle = toks[-2] if len(toks) >= 2 else ln
        if bundle.startswith("com.apple."):
            continue
        kexts.append(bundle)
    if not out and not note:
        note = "kextstat returned nothing (normal on recent Apple Silicon with no third-party kexts)"
    return kexts, note


def collect_mdm() -> tuple[dict[str, Any], str | None]:
    """MDM / DEP enrollment status via `profiles status` (no sudo needed)."""
    out, note = _run(["profiles", "status", "-type", "enrollment"])
    info: dict[str, Any] = {"raw": out.strip()}
    low = out.lower()
    info["dep_enrolled"] = "dep: yes" in low or "via dep: yes" in low
    info["mdm_enrolled"] = "mdm enrollment: yes" in low
    return info, note


def collect_certificates() -> tuple[list[str], str | None]:
    """Trusted certificate labels in the System keychain (read-only).

    We only read the human-readable labels/CNs so the matcher can spot
    corporate root CAs (e.g. a private root that enables HTTPS interception).
    """
    out, note = _run(
        ["security", "find-certificate", "-a", "/Library/Keychains/System.keychain"]
    )
    labels: list[str] = []
    for ln in out.splitlines():
        ln = ln.strip()
        # security prints lines like:  "labl"<blob>="Acme Corp Root CA"
        if ln.startswith('"labl"') and "=" in ln:
            val = ln.split("=", 1)[1].strip().strip('"')
            if val and val != "<NULL>":
                labels.append(val)
    # de-dup, preserve order
    seen: set[str] = set()
    uniq = [x for x in labels if not (x in seen or seen.add(x))]
    return uniq, note


def collect_all() -> Inventory:
    """Run every collector and assemble a normalized Inventory."""
    inv = Inventory()

    inv.processes, n = collect_processes()
    if n:
        inv.notes.append(f"processes: {n}")

    inv.launch_items, n = collect_launch_items()
    if n:
        inv.notes.append(f"launch_items: {n}")

    inv.system_extensions, n = collect_system_extensions()
    if n:
        inv.notes.append(f"system_extensions: {n}")

    inv.kexts, n = collect_kexts()
    if n:
        inv.notes.append(f"kexts: {n}")

    inv.mdm, n = collect_mdm()
    if n:
        inv.notes.append(f"mdm: {n}")

    inv.certificates, n = collect_certificates()
    if n:
        inv.notes.append(f"certificates: {n}")

    inv.gpu, n = collect_gpu()
    if n:
        inv.notes.append(f"gpu: {n}")

    return inv
