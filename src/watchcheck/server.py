"""watchcheck MCP server.

Exposes a small set of read-only tools so an AI assistant (Claude Desktop,
Claude Code, Cursor, any MCP client) can answer: *what monitoring software is
running on this Mac, what is it capable of, and is my data leaving?* — and turn
the structured facts below into plain language for a non-technical user.

Design: tools return structured FACTS. The host LLM is the "mouth" that explains
them. The signature DB is the "brains". This server is just the wiring.
"""

from __future__ import annotations

import platform
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import collectors, matcher

mcp = FastMCP("watchcheck")

_DISCLAIMER = (
    "watchcheck is read-only. It identifies monitoring/EDR/DLP/MDM software and "
    "describes what that CLASS of software is CAPABLE of per vendor docs — it does "
    "NOT prove any tool is actively capturing your activity right now, and it cannot "
    "see the CONTENT of any data being sent. Use it to understand your device, not "
    "to evade legitimate corporate policy."
)


def _platform_guard() -> dict[str, Any] | None:
    if platform.system() != "Darwin":
        return {
            "error": "unsupported_platform",
            "message": (
                f"watchcheck v0.1 supports macOS only. Detected: {platform.system()}. "
                "Windows/Linux collectors are on the roadmap; contributions welcome."
            ),
        }
    return None


@mcp.tool()
def scan() -> dict[str, Any]:
    """Scan this Mac (read-only) and report identified monitoring software.

    Inspects running processes, launchd jobs, system/kernel extensions, MDM
    enrollment and trusted certificates, then matches them against the
    watchcheck signature database. Returns identified EDR/DLP/MDM/network-audit
    software with evidence, capabilities and privacy impact. Group the result by
    category and explain each finding in plain language for the user.
    """
    guard = _platform_guard()
    if guard:
        return guard

    inv = collectors.collect_all()
    findings = matcher.match(inv.as_dict())

    by_impact: dict[str, int] = {}
    for f in findings:
        by_impact[f.privacy_impact] = by_impact.get(f.privacy_impact, 0) + 1

    return {
        "disclaimer": _DISCLAIMER,
        "summary": {
            "monitoring_tools_found": len(findings),
            "by_privacy_impact": by_impact,
            "mdm_enrolled": inv.mdm.get("mdm_enrolled"),
            "dep_enrolled": inv.mdm.get("dep_enrolled"),
            "processes_scanned": len(inv.processes),
        },
        "findings": [f.as_dict() for f in findings],
        "collection_notes": inv.notes,
        "honest_limits": [
            "We can show software is INSTALLED and RUNNING with sufficient privilege.",
            "We CANNOT prove a specific URL/file is being captured at this moment.",
            "We do NOT inspect the content of any outbound data.",
            "Some artifacts may be hidden from us without elevated permissions (Full Disk Access).",
        ],
    }


@mcp.tool()
def explain_process(name: str) -> dict[str, Any]:
    """Explain one process / launchd label / bundle id in plain language.

    Built for non-technical users who paste a single name from Activity Monitor
    (e.g. "WindowServer", "EasyConnect", "GoogleSoftwareUpdate"). Resolution order:
    monitoring signature → common benign catalog → returns `unknown` so the host
    LLM can explain the long tail. Always answers something useful.
    """
    mon = matcher.lookup(name)
    if mon:
        return {
            "query": name, "kind": "monitoring", "found": True,
            "monitoring_matches": mon, "note": _DISCLAIMER,
        }
    common = matcher.lookup_common(name)
    if common:
        return {
            "query": name, "kind": "common", "found": True,
            "info": common,
            "note": "常见/良性进程。watchcheck 收录的说明，仅供参考。",
        }
    return {
        "query": name, "kind": "unknown", "found": False,
        "note": (
            "watchcheck 暂未收录此进程。它可能是无害的系统/应用进程（可让我直接解释），"
            "也可能是尚未收录的监控/工具——若你在公司设备上见到且可疑，欢迎贡献一条特征。"
        ),
    }


@mcp.tool()
def overview() -> dict[str, Any]:
    """Friendly typed overview of EVERYTHING running on this Mac (read-only).

    For users who don't understand processes: classifies every running process
    into types (Apple system / browser / cloud-sync / updater / communication /
    your own VPN / monitoring / unknown ...), collapses duplicates (e.g. 30
    Chrome helpers -> 1), and flags monitoring software. Present the type counts
    first, reassure that most are normal, then call out anything flagged.
    """
    guard = _platform_guard()
    if guard:
        return guard
    inv = collectors.collect_all()
    ov = matcher.overview(inv.as_dict())
    ov["disclaimer"] = _DISCLAIMER
    ov["how_to_read"] = (
        "counts_by_type 是按类型的进程数；大多数类型(apple-system/browser/updater 等)都是正常的。"
        "重点看 monitoring_flagged，以及 type=unknown 的条目。"
    )
    return ov


@mcp.tool()
def list_signatures() -> dict[str, Any]:
    """List everything watchcheck can currently identify (transparency).

    Returns the signature catalog (vendor, product, category, origin, coverage)
    without the raw match tokens. Use this to tell the user what the tool knows —
    and what gaps remain (especially Chinese enterprise tools).
    """
    sigs = matcher.load_signatures()
    catalog = []
    for s in sigs:
        catalog.append(
            {
                "id": s.get("id"),
                "vendor": s.get("vendor"),
                "product": s.get("product"),
                "category": s.get("category"),
                "origin": s.get("origin"),
                "privacy_impact": s.get("privacy_impact"),
                "platforms": s.get("platforms", []),
                "verified": s.get("verified", False),
                "confidence": s.get("confidence"),
            }
        )
    cn = sum(1 for s in sigs if s.get("origin") == "CN")
    return {
        "total": len(catalog),
        "chinese_vendors": cn,
        "international_vendors": len(catalog) - cn,
        "signatures": catalog,
    }


@mcp.tool()
def raw_inventory() -> dict[str, Any]:
    """Return the raw read-only inventory with NO matching (power users).

    Dumps processes, launchd jobs, extensions, kexts, certs and MDM status as
    collected. Use this to investigate something watchcheck didn't recognize, or
    to gather artifacts for a new signature contribution.
    """
    guard = _platform_guard()
    if guard:
        return guard
    inv = collectors.collect_all()
    return inv.as_dict()


def main() -> None:
    """Console-script entrypoint.

    `watchcheck`                    -> run the MCP server over stdio (for Claude etc.)
    `watchcheck report`             -> one-shot static HTML report + terminal summary
    `watchcheck panel`              -> LIVE auto-refreshing dashboard (Activity-Monitor style)
    `watchcheck report --lang en`   -> English (also works for `panel`)
    `watchcheck report --no-open`   -> don't auto-open the browser
    """
    import sys

    args = sys.argv[1:]

    def _lang() -> str:
        if "--lang" in args:
            i = args.index("--lang")
            if i + 1 < len(args):
                return args[i + 1]
        if "en" in args:
            return "en"
        return "zh"

    if args and args[0] == "report":
        from . import report
        report.run_report(open_browser="--no-open" not in args, lang=_lang())
        return
    if args and args[0] == "panel":
        from . import live
        port = 8787
        if "--port" in args:
            j = args.index("--port")
            if j + 1 < len(args):
                port = int(args[j + 1])
        interval = 2.0
        if "--interval" in args:
            k = args.index("--interval")
            if k + 1 < len(args):
                interval = float(args[k + 1])
        live.run_panel(lang=_lang(), port=port, interval=interval, open_browser="--no-open" not in args)
        return
    if args and args[0] in ("-h", "--help"):
        print(main.__doc__)
        return
    mcp.run()


if __name__ == "__main__":
    main()
