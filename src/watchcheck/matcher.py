"""Signature loading and matching.

The signature database (``data/signatures.yaml``) is the heart of the project —
the part Western tools and general-purpose LLMs get wrong. Everything else is a
thin, replaceable shell. Matching is deliberately simple and explainable:
case-insensitive substring matching of signature tokens against collected fields,
with every hit recorded as *evidence* so output is auditable, never a black box.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import yaml


@lru_cache(maxsize=512)
def _token_re(token: str) -> re.Pattern[str]:
    """Compile a word-boundary matcher for a signature token.

    A token matches only when it is NOT surrounded by other alphanumerics, so
    ``confer`` will not match inside ``avconferenced`` but will match ``confer``,
    ``com.confer.x``, ``/opt/confer/bin``. Boundaries are path/punctuation/space.
    """
    return re.compile(rf"(?<![a-z0-9]){re.escape(token.lower())}(?![a-z0-9])")

_DATA = os.path.join(os.path.dirname(__file__), "data", "signatures.yaml")
_COMMON = os.path.join(os.path.dirname(__file__), "data", "common_processes.yaml")

# Which inventory field each match rule looks at.
_FIELD_RULES = {
    "process": "processes",
    "launchd": "launch_items",
    "extension": "system_extensions",
    "kext": "kexts",
    "cert_cn": "certificates",
    "path": "processes",  # also checked against launch_items below
}


@lru_cache(maxsize=1)
def load_signatures(path: str | None = None) -> list[dict[str, Any]]:
    """Load and lightly validate the signature DB."""
    p = path or _DATA
    with open(p, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    sigs = raw.get("signatures", [])
    for s in sigs:
        s.setdefault("match", {})
        s.setdefault("capabilities", [])
        s.setdefault("confidence", "medium")
        s.setdefault("privacy_impact", "unknown")
    return sigs


@lru_cache(maxsize=1)
def load_common(path: str | None = None) -> list[dict[str, Any]]:
    """Load the common/benign process catalog."""
    p = path or _COMMON
    with open(p, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return raw.get("processes", [])


def _proc_haystack(proc: dict[str, Any]) -> str:
    """Searchable text for a process: name + executable path (never args)."""
    return f"{proc.get('name','')} {proc.get('comm','')}".lower()


def classify(
    proc: dict[str, Any],
    signatures: list[dict[str, Any]] | None = None,
    common: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Type a single process for a non-technical overview.

    Resolution order: monitoring signature → common catalog → heuristic → unknown.
    Returns {type, label, vendor, what, normal, source}. `source` makes the
    decision auditable (we never silently pretend certainty).
    """
    sigs = signatures if signatures is not None else load_signatures()
    cat = common if common is not None else load_common()
    blob = _proc_haystack(proc)
    comm = (proc.get("comm") or "").lower()

    # 1) monitoring signatures (the things people most need flagged).
    #    Check both process-name and install-path tokens against the binary path,
    #    since some agents run as a generically-named binary under /opt/<vendor>/.
    for sig in sigs:
        m = sig.get("match", {})
        for tok in (m.get("process") or []) + (m.get("path") or []):
            if _token_re(tok).search(blob):
                return {
                    "type": "monitoring",
                    "label": f"{sig.get('vendor')} / {sig.get('product')}",
                    "vendor": sig.get("vendor"),
                    "what": f"⚠️ 监控类软件（{sig.get('category')}），隐私影响 {sig.get('privacy_impact')}。",
                    "normal": False,
                    "source": "monitoring",
                    "signature_id": sig.get("id"),
                }

    # 2) common benign catalog
    for entry in cat:
        for tok in entry.get("match", []) or []:
            if _token_re(tok).search(blob):
                return {
                    "type": entry.get("type", "utility"),
                    "label": entry.get("name"),
                    "vendor": entry.get("vendor"),
                    "what": entry.get("what", ""),
                    "normal": entry.get("normal", True),
                    "source": "catalog",
                }

    # 3) heuristics for the long tail
    if "com.apple." in comm or comm.startswith(("/system/", "/usr/libexec/", "/usr/sbin/", "/sbin/")):
        return {
            "type": "apple-system", "label": proc.get("name"), "vendor": "Apple",
            "what": "macOS 系统进程（Apple 自带）。绝大多数属正常后台服务。",
            "normal": True, "source": "heuristic-apple",
        }
    # /Applications/Foo.app/... → a normal third-party app
    if "/applications/" in comm and ".app/" in comm:
        try:
            app = comm.split("/applications/", 1)[1].split(".app/", 1)[0]
        except Exception:
            app = proc.get("name", "")
        return {
            "type": "app", "label": app or proc.get("name"), "vendor": "第三方",
            "what": f"已安装的第三方应用（{app}）。", "normal": True,
            "source": "heuristic-app",
        }

    return {
        "type": "unknown", "label": proc.get("name"), "vendor": None,
        "what": "watchcheck 暂不认识；可能无害，也可能是没收录的工具。可让 AI 助手进一步解释，或贡献一条特征。",
        "normal": None, "source": "unknown",
    }


@dataclass
class Finding:
    signature_id: str
    vendor: str
    product: str
    category: str
    origin: str
    privacy_impact: str
    confidence: str
    capabilities: list[str]
    can_disable: str
    notes: str
    evidence: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "vendor": self.vendor,
            "product": self.product,
            "category": self.category,
            "origin": self.origin,
            "privacy_impact": self.privacy_impact,
            "detection_confidence": self.confidence,
            "capabilities": self.capabilities,
            "can_disable": self.can_disable,
            "evidence": self.evidence,
            "notes": self.notes,
        }


def _haystacks(inventory: dict[str, Any], field_name: str) -> list[tuple[str, str]]:
    """Return (searchable_text, human_label) pairs for a given inventory field."""
    out: list[tuple[str, str]] = []
    if field_name == "processes":
        for p in inventory.get("processes", []):
            # Match on the binary NAME and executable PATH only — never the full
            # argument string. Args contain arbitrary user/script content (a dev
            # running watchcheck, a grep for a vendor name) and would produce
            # false positives. Monitoring agents are identified by their binary.
            blob = f"{p.get('name','')} {p.get('comm','')}"
            out.append((blob, f"process {p.get('name','?')} (pid {p.get('pid','?')})"))
    elif field_name == "launch_items":
        for it in inventory.get("launch_items", []):
            blob = f"{it.get('label','')} {it.get('program','')} {it.get('args','')} {it.get('path','')}"
            out.append((blob, f"launchd {it.get('label','?')}"))
    elif field_name == "system_extensions":
        for e in inventory.get("system_extensions", []):
            out.append((e, f"system extension: {e[:80]}"))
    elif field_name == "kexts":
        for k in inventory.get("kexts", []):
            out.append((k, f"kernel extension: {k}"))
    elif field_name == "certificates":
        for c in inventory.get("certificates", []):
            out.append((c, f"trusted certificate: {c}"))
    return out


def match(inventory: dict[str, Any], signatures: list[dict[str, Any]] | None = None) -> list[Finding]:
    """Match the inventory against signatures, returning detected findings."""
    sigs = signatures if signatures is not None else load_signatures()
    findings: list[Finding] = []

    for sig in sigs:
        evidence: list[dict[str, str]] = []
        rules = sig.get("match", {})

        for rule_name, tokens in rules.items():
            if not tokens:
                continue
            field_name = _FIELD_RULES.get(rule_name)
            if not field_name:
                continue
            # `path` is checked against both processes and launch items
            targets = ["processes", "launch_items"] if rule_name == "path" else [field_name]
            for target in targets:
                for blob, label in _haystacks(inventory, target):
                    low = blob.lower()
                    for tok in tokens:
                        if _token_re(tok).search(low):
                            evidence.append(
                                {"rule": rule_name, "matched": tok, "where": label}
                            )

        if evidence:
            # de-dup evidence
            seen: set[tuple[str, str, str]] = set()
            uniq = []
            for e in evidence:
                key = (e["rule"], e["matched"], e["where"])
                if key not in seen:
                    seen.add(key)
                    uniq.append(e)
            findings.append(
                Finding(
                    signature_id=sig.get("id", "?"),
                    vendor=sig.get("vendor", "?"),
                    product=sig.get("product", "?"),
                    category=sig.get("category", "?"),
                    origin=sig.get("origin", "?"),
                    privacy_impact=sig.get("privacy_impact", "unknown"),
                    confidence=sig.get("confidence", "medium"),
                    capabilities=sig.get("capabilities", []),
                    can_disable=sig.get("can_disable", "unknown"),
                    notes=sig.get("notes", ""),
                    evidence=uniq,
                )
            )

    # Surface highest privacy impact first.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    findings.sort(key=lambda f: order.get(f.privacy_impact, 9))
    return findings


def lookup(query: str, signatures: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Explain a single process/label/bundle id without scanning the machine."""
    sigs = signatures if signatures is not None else load_signatures()
    q = query.lower().strip()
    hits: list[dict[str, Any]] = []
    for sig in sigs:
        tokens: list[str] = []
        for toks in sig.get("match", {}).values():
            tokens.extend(toks or [])
        if any(t.lower() in q or q in t.lower() for t in tokens):
            d = dict(sig)
            d.pop("match", None)
            hits.append(d)
    return hits


def lookup_common(query: str, common: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Look up a common/benign process by name without scanning."""
    cat = common if common is not None else load_common()
    q = query.lower().strip()
    for entry in cat:
        for tok in entry.get("match", []) or []:
            if tok.lower() in q or q in tok.lower():
                d = dict(entry)
                d.pop("match", None)
                return d
    return None


def overview(inventory: dict[str, Any]) -> dict[str, Any]:
    """Classify every running process into types for a friendly summary.

    Built for non-technical users: 'here is everything running, grouped by what
    it is, with monitoring flagged'. Heavy lifting is the cheap classify() call;
    the host LLM (or the local HTML report) renders it.
    """
    sigs = load_signatures()
    cat = load_common()
    by_type: dict[str, list[dict[str, Any]]] = {}
    counts: dict[str, int] = {}
    # Authoritative monitoring list comes from full match() (uses launchd/cert/
    # extension/kext too), not just per-process tokens.
    findings = match(inventory, sigs)

    # de-dup identical (name, comm) so 30 Chrome helpers collapse to one row
    seen: set[tuple[str, str]] = set()
    for p in inventory.get("processes", []):
        key = (p.get("name", ""), p.get("comm", ""))
        if key in seen:
            counts_dup = True
        else:
            counts_dup = False
            seen.add(key)
        c = classify(p, sigs, cat)
        counts[c["type"]] = counts.get(c["type"], 0) + 1
        if counts_dup:
            continue
        row = {"name": p.get("name"), "type": c["type"], "label": c["label"],
               "vendor": c["vendor"], "what": c["what"], "normal": c["normal"],
               "source": c["source"]}
        by_type.setdefault(c["type"], []).append(row)

    monitoring = [
        {"vendor": f.vendor, "product": f.product, "category": f.category,
         "privacy_impact": f.privacy_impact, "evidence": len(f.evidence)}
        for f in findings
    ]

    # resource hot-lists: CPU% and memory by process (labelled via classify)
    procs = inventory.get("processes", [])

    def _resrow(p: dict[str, Any]) -> dict[str, Any]:
        c = classify(p, sigs, cat)
        return {"name": p.get("name"), "label": c["label"] or p.get("name"),
                "type": c["type"], "cpu": round(p.get("cpu", 0.0), 1),
                "mem_mb": round(p.get("rss_mb", 0.0), 1)}

    top_cpu = sorted((_resrow(p) for p in procs if p.get("cpu", 0) > 0),
                     key=lambda r: r["cpu"], reverse=True)[:8]
    top_mem = sorted((_resrow(p) for p in procs if p.get("rss_mb", 0) > 0),
                     key=lambda r: r["mem_mb"], reverse=True)[:8]
    total_cpu = round(sum(p.get("cpu", 0.0) for p in procs), 1)
    total_mem_mb = round(sum(p.get("rss_mb", 0.0) for p in procs), 1)

    return {
        "total_processes": len(procs),
        "unique_programs": len(seen),
        "counts_by_type": counts,
        "monitoring_flagged": monitoring,
        "by_type": by_type,
        "resources": {
            "total_cpu_percent": total_cpu,  # sum across cores; >100% is normal
            "total_memory_mb": total_mem_mb,
            "top_cpu": top_cpu,
            "top_memory": top_mem,
            "gpu": inventory.get("gpu", {}),
        },
    }
