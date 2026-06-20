"""Local panel: a no-LLM, no-network, read-only report.

Visual language: Swiss International / typographic grid — hairline rules, a
mono type-scale for all numbers and identifiers, IKB-blue as the single accent,
signal colour used sparingly. Deliberately NOT the "left colour-bar + big rounded
box card" template. Bilingual (zh/en).

No data leaves the machine; the HTML is fully self-contained (system fonts only,
no remote assets).
"""

from __future__ import annotations

import datetime
import html
import os
import webbrowser
from typing import Any

from . import collectors, matcher

# --------------------------------------------------------------------------- i18n
_TYPE_LABELS = {
    "zh": {
        "apple-system": "Apple 系统", "browser": "浏览器", "cloud-sync": "网盘/同步",
        "updater": "更新器", "communication": "通讯/办公", "media": "影音",
        "developer": "开发工具", "productivity": "效率办公", "security-personal": "个人安全",
        "vpn-proxy": "你的 VPN/代理", "driver-peripheral": "驱动/外设",
        "runtime": "运行时", "app": "第三方应用", "monitoring": "监控软件", "unknown": "未知",
    },
    "en": {
        "apple-system": "Apple system", "browser": "Browser", "cloud-sync": "Cloud / sync",
        "updater": "Updater", "communication": "Comms / office", "media": "Media",
        "developer": "Developer", "productivity": "Productivity", "security-personal": "Personal security",
        "vpn-proxy": "Your VPN / proxy", "driver-peripheral": "Driver / peripheral",
        "runtime": "Runtime", "app": "Third-party app", "monitoring": "Monitoring", "unknown": "Unknown",
    },
}

_S = {
    "zh": {
        "title": "watchcheck 报告", "procs": "进程", "unique": "独立程序",
        "mdm": "MDM 纳管", "dep": "DEP 自动注册", "yes": "是", "no": "否",
        "s1": "监控软件", "s2": "资源占用", "s3": "进程类型分布", "s4": "全部进程",
        "c_soft": "软件", "c_type": "类型", "c_impact": "隐私影响", "c_ev": "证据",
        "none": "未识别到已知监控软件（仅代表当前特征库未命中，不等于绝对没有）。",
        "cpu_total": "CPU 合计", "mem_total": "内存合计", "cores_note": "（跨核求和，>100% 正常）",
        "top_cpu": "CPU 占用前列", "top_mem": "内存占用前列",
        "gpu": "GPU 利用率（系统级）", "gpu_dev": "整体", "gpu_rend": "渲染", "gpu_tile": "分块",
        "gpu_note": "GPU 为系统级数据；macOS 无法在不提权的情况下给出按进程 GPU 占用。",
        "c_prog": "程序", "c_vendor": "厂商", "c_note": "说明",
        "foot": "🟢 正常 ｜ 🔴 监控类 ｜ ⚪ 未知。watchcheck 只读、不联网、不修改系统；"
                "它识别软件并依厂商资料描述其能力，不证明此刻正在采集你，也看不到外传数据内容。"
                "监控识别可能漏报，或需更高权限才能看全。报告完全在本机生成。",
        "caps": "可能具备的能力（据厂商资料，非“正在对你执行”）",
        "candisable": "能否关闭",
    },
    "en": {
        "title": "watchcheck report", "procs": "processes", "unique": "unique programs",
        "mdm": "MDM enrolled", "dep": "DEP auto-enrolled", "yes": "yes", "no": "no",
        "s1": "Monitoring software", "s2": "Resource usage", "s3": "Process types", "s4": "All processes",
        "c_soft": "Software", "c_type": "Type", "c_impact": "Privacy impact", "c_ev": "Evidence",
        "none": "No known monitoring software identified (means the current signature DB didn't match — not a guarantee none exists).",
        "cpu_total": "Total CPU", "mem_total": "Total memory", "cores_note": "(summed across cores; >100% is normal)",
        "top_cpu": "Top by CPU", "top_mem": "Top by memory",
        "gpu": "GPU utilization (system-wide)", "gpu_dev": "device", "gpu_rend": "renderer", "gpu_tile": "tiler",
        "gpu_note": "GPU figures are system-wide; macOS can't report per-process GPU without elevated tooling.",
        "c_prog": "Program", "c_vendor": "Vendor", "c_note": "Note",
        "foot": "🟢 normal ｜ 🔴 monitoring ｜ ⚪ unknown. watchcheck is read-only, offline, and never "
                "modifies the system; it identifies software and describes capabilities per vendor docs — it "
                "does not prove active capture and cannot see the content of any data sent. Detection may miss "
                "tools or need more privilege to see everything. Generated entirely on your Mac.",
        "caps": "Capabilities this class of software may have (per vendor docs — not proof it's acting on you)",
        "candisable": "Can disable",
    },
}

_IMPACT = {"critical": "#a3281f", "high": "#c0531f", "medium": "#8a6d00", "low": "#2d6a3f", "unknown": "#6b6b66"}

# colours for the proportion bar — restrained: grey system, IKB blues, signal
_TYPE_COLOR = {
    "apple-system": "#cbcbc6", "monitoring": "#a3281f", "unknown": "#caa12e",
    "browser": "#002FA7", "communication": "#2b5bd0", "developer": "#5478d8",
    "app": "#8aa3e0", "vpn-proxy": "#0f6e56", "cloud-sync": "#7b8794",
    "updater": "#9aa3ad", "media": "#b0408a", "productivity": "#586072",
    "runtime": "#a8aeb6", "driver-peripheral": "#90969e", "security-personal": "#3b6d11",
}

_CSS = """
* { box-sizing: border-box; }
body { margin:0; background:#fafaf8; color:#0a0a0a;
  font-family:"Inter","Helvetica Neue",-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
  font-size:15px; line-height:1.55; -webkit-font-smoothing:antialiased; }
.wrap { max-width:860px; margin:0 auto; padding:40px 28px 80px; }
.mono { font-family:"JetBrains Mono","SF Mono",ui-monospace,Menlo,monospace; font-variant-numeric:tabular-nums; }
.masthead { border-bottom:2px solid #0a0a0a; padding-bottom:10px; margin-bottom:6px; display:flex; align-items:baseline; justify-content:space-between; gap:16px; flex-wrap:wrap; }
.masthead h1 { font-size:21px; font-weight:500; margin:0; letter-spacing:-.01em; }
.meta { font-size:12px; color:#5b5b55; letter-spacing:.02em; }
.sec { margin-top:38px; }
.seclabel { display:flex; align-items:baseline; gap:10px; border-bottom:1px solid #0a0a0a; padding-bottom:6px; margin-bottom:14px; }
.seclabel .num { font-size:12px; color:#002FA7; letter-spacing:.08em; }
.seclabel h2 { font-size:13px; font-weight:500; margin:0; text-transform:uppercase; letter-spacing:.12em; }
table { width:100%; border-collapse:collapse; }
th { text-align:left; font-size:11px; font-weight:500; color:#8a8a82; text-transform:uppercase; letter-spacing:.08em; padding:4px 10px 4px 0; border-bottom:1px solid #d9d2c0; }
td { padding:9px 10px 9px 0; border-bottom:1px solid #ececdf; vertical-align:top; font-size:14px; }
td.r, th.r { text-align:right; }
.tag { font-size:11px; letter-spacing:.06em; text-transform:uppercase; }
.dot { display:inline-block; width:7px; height:7px; border-radius:50%; margin-right:7px; vertical-align:1px; }
.bar { height:8px; display:flex; width:100%; margin:2px 0 14px; border:1px solid #e3ddcf; }
.bar span { display:block; height:100%; }
.legend { display:flex; flex-wrap:wrap; gap:4px 16px; font-size:12px; color:#3a3a35; }
.legend i { width:9px; height:9px; display:inline-block; margin-right:6px; vertical-align:0; }
.kv { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:1px; background:#e3ddcf; border:1px solid #e3ddcf; margin-bottom:18px; }
.kv div { background:#fafaf8; padding:10px 12px; }
.kv .lbl { font-size:11px; color:#8a8a82; text-transform:uppercase; letter-spacing:.06em; }
.kv .val { font-size:22px; font-weight:500; }
.rb { position:relative; background:#efe9da; height:6px; margin-top:5px; }
.rb i { position:absolute; left:0; top:0; height:100%; background:#002FA7; }
.caps { font-size:13px; color:#4a4a44; margin:6px 0 2px; }
.caps ul { margin:3px 0 0; padding-left:18px; }
details { border-bottom:1px solid #ececdf; }
summary { cursor:pointer; padding:9px 0; font-size:14px; display:flex; justify-content:space-between; }
summary .ct { color:#8a8a82; font-size:12px; }
.foot { margin-top:42px; padding-top:14px; border-top:1px solid #d9d2c0; font-size:12px; color:#6b6b66; line-height:1.7; }
.sr-only { position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); }
"""


def build_report() -> dict[str, Any]:
    inv = collectors.collect_all()
    d = inv.as_dict()
    findings = [f.as_dict() for f in matcher.match(d)]
    ov = matcher.overview(d)
    return {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "mdm": d.get("mdm", {}),
        "findings": findings,
        "overview": ov,
        "notes": d.get("notes", []),
    }


def _esc(x: Any) -> str:
    return html.escape(str(x if x is not None else ""))


def render_html(data: dict[str, Any], lang: str = "zh") -> str:
    L = _S.get(lang, _S["zh"])
    TL = _TYPE_LABELS.get(lang, _TYPE_LABELS["zh"])
    ov = data["overview"]
    res = ov.get("resources", {})
    mdm = data["mdm"]
    findings = data["findings"]

    # ---- section 1: monitoring (a table, not boxed cards)
    if findings:
        rows = ""
        for f in findings:
            col = _IMPACT.get(f["privacy_impact"], "#6b6b66")
            caps = "".join(f"<li>{_esc(c)}</li>" for c in f.get("capabilities", []))
            rows += f"""<tr>
              <td><span class="mono">{_esc(f['vendor'])}</span> · {_esc(f['product'])}
                  <div class="caps">{_esc(L['caps'])}<ul>{caps}</ul>
                  <span style="color:#8a8a82">{_esc(L['candisable'])}:</span> {_esc(f.get('can_disable'))}</div></td>
              <td class="mono">{_esc(f['category'])}</td>
              <td class="tag" style="color:{col}"><span class="dot" style="background:{col}"></span>{_esc(f['privacy_impact'].upper())}</td>
              <td class="r mono">{len(f.get('evidence', []))}</td></tr>"""
        sec1 = f"""<table><thead><tr>
          <th>{_esc(L['c_soft'])}</th><th>{_esc(L['c_type'])}</th><th>{_esc(L['c_impact'])}</th><th class="r">{_esc(L['c_ev'])}</th>
          </tr></thead><tbody>{rows}</tbody></table>"""
    else:
        sec1 = f'<p style="color:#2d6a3f">{_esc(L["none"])}</p>'

    # ---- section 2: resources
    def _reslist(items: list[dict[str, Any]], field: str, unit: str) -> str:
        if not items:
            return "<p style='color:#8a8a82'>—</p>"
        mx = max((i[field] for i in items), default=1) or 1
        out = ""
        for i in items:
            w = round(i[field] / mx * 100)
            val = f"{i[field]:.1f}{unit}" if unit == "%" else f"{int(i[field])}{unit}"
            out += f"""<tr><td>{_esc(i['label'])} <span class="mono" style="color:#8a8a82">{_esc(TL.get(i['type'], i['type']))}</span>
              <div class="rb"><i style="width:{w}%"></i></div></td>
              <td class="r mono">{_esc(val)}</td></tr>"""
        return f"<table><tbody>{out}</tbody></table>"

    gpu = res.get("gpu", {})
    gpu_html = ""
    if gpu.get("device") is not None:
        gpu_html = (f'<div class="kv"><div><div class="lbl">{_esc(L["gpu_dev"])}</div><div class="val mono">{gpu.get("device",0)}%</div></div>'
                    f'<div><div class="lbl">{_esc(L["gpu_rend"])}</div><div class="val mono">{gpu.get("renderer",0)}%</div></div>'
                    f'<div><div class="lbl">{_esc(L["gpu_tile"])}</div><div class="val mono">{gpu.get("tiler",0)}%</div></div></div>'
                    f'<p style="font-size:12px;color:#8a8a82;margin:2px 0 0">{_esc(L["gpu_note"])}</p>')

    sec2 = f"""
      <div class="kv">
        <div><div class="lbl">{_esc(L['cpu_total'])}</div><div class="val mono">{res.get('total_cpu_percent',0)}%</div></div>
        <div><div class="lbl">{_esc(L['mem_total'])}</div><div class="val mono">{int(res.get('total_memory_mb',0))} MB</div></div>
      </div>
      <p style="font-size:12px;color:#8a8a82;margin:-12px 0 16px">{_esc(L['cores_note'])}</p>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:24px">
        <div><div class="seclabel" style="border-color:#d9d2c0"><h2>{_esc(L['top_cpu'])}</h2></div>{_reslist(res.get('top_cpu',[]),'cpu','%')}</div>
        <div><div class="seclabel" style="border-color:#d9d2c0"><h2>{_esc(L['top_mem'])}</h2></div>{_reslist(res.get('top_memory',[]),'mem_mb','MB')}</div>
      </div>
      <div class="seclabel" style="border-color:#d9d2c0;margin-top:22px"><h2>{_esc(L['gpu'])}</h2></div>{gpu_html}"""

    # ---- section 3: proportion bar + legend
    counts = ov["counts_by_type"]
    total = sum(counts.values()) or 1
    segs, legend = "", ""
    for t, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        c = _TYPE_COLOR.get(t, "#9aa3ad")
        segs += f'<span style="width:{n/total*100:.1f}%;background:{c}" title="{_esc(TL.get(t,t))} {n}"></span>'
        legend += f'<span><i style="background:{c}"></i>{_esc(TL.get(t,t))} <span class="mono">{n}</span></span>'
    sec3 = f'<div class="bar">{segs}</div><div class="legend">{legend}</div>'

    # ---- section 4: all processes grouped (en hides zh "what" column)
    order = ["monitoring", "unknown", "vpn-proxy"] + [t for t in ov["by_type"] if t not in ("monitoring", "unknown", "vpn-proxy")]
    groups = ""
    show_what = lang == "zh"
    for t in order:
        rws = ov["by_type"].get(t)
        if not rws:
            continue
        body = ""
        for r in rws:
            mark = "🟢" if r["normal"] is True else ("🔴" if r["normal"] is False else "⚪")
            whatcol = f"<td style='color:#5b5b55'>{_esc(r['what'])}</td>" if show_what else ""
            body += f"<tr><td>{mark} {_esc(r['label'] or r['name'])}</td><td class='mono' style='color:#8a8a82'>{_esc(r['vendor'])}</td>{whatcol}</tr>"
        cols = f"<th>{_esc(L['c_prog'])}</th><th>{_esc(L['c_vendor'])}</th>" + (f"<th>{_esc(L['c_note'])}</th>" if show_what else "")
        groups += (f'<details {"open" if t in ("monitoring","unknown") else ""}>'
                   f'<summary>{_esc(TL.get(t,t))} <span class="ct mono">{len(rws)}</span></summary>'
                   f'<table><thead><tr>{cols}</tr></thead><tbody>{body}</tbody></table></details>')

    meta = (f'{ov["total_processes"]} {L["procs"]} · {ov["unique_programs"]} {L["unique"]} ｜ '
            f'{L["mdm"]} {L["yes"] if mdm.get("mdm_enrolled") else L["no"]} ｜ '
            f'{L["dep"]} {L["yes"] if mdm.get("dep_enrolled") else L["no"]}')

    def block(num: str, label: str, content: str) -> str:
        return (f'<div class="sec"><div class="seclabel"><span class="num mono">{num}</span>'
                f'<h2>{_esc(label)}</h2></div>{content}</div>')

    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_esc(L['title'])}</title>
<style>{_CSS}</style></head><body><div class="wrap">
<h2 class="sr-only">{_esc(L['title'])}: {_esc(meta)}</h2>
<div class="masthead"><h1>{_esc(L['title'])}</h1><span class="meta mono">{_esc(data['generated_at'])}</span></div>
<div class="meta mono">{_esc(meta)}</div>
{block("01", L['s1'], sec1)}
{block("02", L['s2'], sec2)}
{block("03", L['s3'], sec3)}
{block("04", L['s4'], groups)}
<div class="foot">{_esc(L['foot'])}</div>
</div></body></html>"""


def render_terminal(data: dict[str, Any], lang: str = "zh") -> str:
    L = _S.get(lang, _S["zh"])
    TL = _TYPE_LABELS.get(lang, _TYPE_LABELS["zh"])
    ov = data["overview"]
    res = ov.get("resources", {})
    lines = ["", f"watchcheck · {data['generated_at']}",
             f"  {ov['total_processes']} {L['procs']} / {ov['unique_programs']} {L['unique']}",
             f"  CPU {res.get('total_cpu_percent',0)}% · MEM {int(res.get('total_memory_mb',0))}MB", "",
             f"{L['s1']}:"]
    if data["findings"]:
        for f in data["findings"]:
            lines.append(f"  [{f['privacy_impact'].upper():<8}] {f['vendor']} / {f['product']}  ({f['category']})")
    else:
        lines.append(f"  {L['none']}")
    lines += ["", f"{L['top_cpu']}:"]
    for i in res.get("top_cpu", [])[:5]:
        lines.append(f"  {i['cpu']:>5.1f}%  {i['label']}")
    lines += ["", f"{L['s3']}:"]
    for t, n in sorted(ov["counts_by_type"].items(), key=lambda kv: -kv[1]):
        flag = "  <!>" if t == "monitoring" else ""
        lines.append(f"  {TL.get(t,t):<14} {n}{flag}")
    return "\n".join(lines)


def run_report(open_browser: bool = True, out_path: str | None = None, lang: str = "zh") -> str:
    import platform
    if platform.system() != "Darwin":
        print("watchcheck report currently supports macOS only.")
        return ""
    if lang not in ("zh", "en"):
        lang = "zh"
    data = build_report()
    print(render_terminal(data, lang))
    suffix = "" if lang == "zh" else f".{lang}"
    path = out_path or os.path.join(os.path.expanduser("~"), f"watchcheck-report{suffix}.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(data, lang))
    print(f"\nReport: {path}")
    if open_browser:
        try:
            webbrowser.open(f"file://{path}")
        except Exception:
            pass
    return path
