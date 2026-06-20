"""Live panel: a local, read-only, auto-refreshing dashboard.

Unlike `report` (a one-shot static HTML snapshot), this runs a tiny HTTP server
bound to 127.0.0.1 that re-collects processes/CPU/memory/GPU on every poll, so
the page updates like Activity Monitor — with tabs (processes / CPU / memory /
GPU / monitoring) and click-to-expand plain-language explanations.

Strictly local: binds loopback only, never reaches the network, never writes or
modifies anything. The heavy-but-stable artifacts (launchd, kexts, extensions,
certs, MDM) are collected once at startup; only the fast, changing bits
(processes + GPU) are refreshed each poll.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import collectors, matcher, report

_STR = {
    "zh": {
        "title": "watchcheck 实时面板", "live": "实时", "updated": "更新于",
        "t_monitor": "监控", "t_cpu": "CPU", "t_mem": "内存", "t_gpu": "GPU", "t_proc": "全部进程",
        "procs": "进程", "unique": "独立程序", "mdm": "MDM 纳管", "yes": "是", "no": "否",
        "cpu_total": "CPU 合计", "mem_total": "内存合计",
        "col_name": "程序", "col_type": "类型", "col_note": "说明", "col_cpu": "CPU", "col_mem": "内存",
        "none": "未识别到已知监控软件（不等于绝对没有）。",
        "caps": "可能具备的能力（据厂商资料，非正在对你执行）", "candisable": "能否关闭", "evidence": "命中证据",
        "gpu_note": "GPU 为系统级数据；macOS 无法在不提权下给出按进程 GPU 占用。",
        "gpu_dev": "整体", "gpu_rend": "渲染", "gpu_tile": "分块",
        "click_hint": "点击任意行展开解释",
    },
    "en": {
        "title": "watchcheck live", "live": "live", "updated": "updated",
        "t_monitor": "Monitoring", "t_cpu": "CPU", "t_mem": "Memory", "t_gpu": "GPU", "t_proc": "All processes",
        "procs": "processes", "unique": "unique", "mdm": "MDM", "yes": "yes", "no": "no",
        "cpu_total": "Total CPU", "mem_total": "Total memory",
        "col_name": "Program", "col_type": "Type", "col_note": "What it is", "col_cpu": "CPU", "col_mem": "Memory",
        "none": "No known monitoring software identified (not a guarantee none exists).",
        "caps": "Capabilities this class may have (per vendor docs)", "candisable": "Can disable", "evidence": "Evidence",
        "gpu_note": "GPU is system-wide; macOS can't report per-process GPU without sudo.",
        "gpu_dev": "device", "gpu_rend": "renderer", "gpu_tile": "tiler",
        "click_hint": "click any row to expand",
    },
}


class _State:
    """Caches stable inventory; refreshes only the fast-changing parts."""

    def __init__(self, lang: str):
        self.lang = lang if lang in ("zh", "en") else "zh"
        self.lock = threading.Lock()
        inv = collectors.collect_all().as_dict()
        self.static = {
            "launch_items": inv.get("launch_items", []),
            "system_extensions": inv.get("system_extensions", []),
            "kexts": inv.get("kexts", []),
            "certificates": inv.get("certificates", []),
            "mdm": inv.get("mdm", {}),
        }

    def snapshot(self) -> dict[str, Any]:
        import datetime

        procs, _ = collectors.collect_processes()
        gpu, _ = collectors.collect_gpu()
        inv = {**self.static, "processes": procs, "gpu": gpu}

        sigs = matcher.load_signatures()
        cat = matcher.load_common()
        findings = [f.as_dict() for f in matcher.match(inv)]
        tl = report._TYPE_LABELS.get(self.lang, report._TYPE_LABELS["zh"])

        plist = []
        counts: dict[str, int] = {}
        for p in procs:
            c = matcher.classify(p, sigs, cat)
            counts[c["type"]] = counts.get(c["type"], 0) + 1
            plist.append({
                "pid": p.get("pid"), "name": p.get("name"),
                "label": c["label"] or p.get("name"),
                "type": c["type"], "type_label": tl.get(c["type"], c["type"]),
                "what": c["what"], "normal": c["normal"],
                "monitoring": c["type"] == "monitoring",
                "cpu": round(p.get("cpu", 0.0), 1),
                "mem_mb": round(p.get("rss_mb", 0.0), 1),
            })

        return {
            "generated_at": datetime.datetime.now().strftime("%H:%M:%S"),
            "summary": {
                "total_processes": len(procs),
                "unique_programs": len({(p["name"], p.get("comm", "")) for p in procs}),
                "total_cpu": round(sum(p.get("cpu", 0.0) for p in procs), 1),
                "total_mem_mb": round(sum(p.get("rss_mb", 0.0) for p in procs)),
                "mdm_enrolled": self.static["mdm"].get("mdm_enrolled"),
                "dep_enrolled": self.static["mdm"].get("dep_enrolled"),
                "gpu": {k: gpu.get(k) for k in ("device", "renderer", "tiler")},
            },
            "findings": findings,
            "processes": plist,
            "type_counts": counts,
        }


def _page(lang: str, interval_ms: int) -> str:
    L = _STR.get(lang, _STR["zh"])
    return (
        _PAGE.replace("__STR__", json.dumps(L, ensure_ascii=False))
        .replace("__INTERVAL__", str(interval_ms))
        .replace("__LANG__", lang)
        .replace("__TITLE__", L["title"])
    )


def make_handler(state: _State, interval_ms: int):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _send(self, body: bytes, ctype: str):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/api/data"):
                with state.lock:
                    data = state.snapshot()
                self._send(json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
            else:
                self._send(_page(state.lang, interval_ms).encode("utf-8"), "text/html; charset=utf-8")

    return Handler


def run_panel(lang: str = "zh", port: int = 8787, interval: float = 2.0, open_browser: bool = True) -> None:
    import platform

    if platform.system() != "Darwin":
        print("watchcheck panel currently supports macOS only.")
        return
    state = _State(lang)
    interval_ms = int(interval * 1000)

    httpd = None
    for p in range(port, port + 20):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), make_handler(state, interval_ms))
            port = p
            break
        except OSError:
            continue
    if httpd is None:
        print("Could not bind a local port.")
        return

    url = f"http://127.0.0.1:{port}/"
    print(f"watchcheck live panel: {url}  (Ctrl-C to stop)")
    if open_browser:
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
        httpd.shutdown()


_PAGE = r"""<!doctype html><html lang="__LANG__"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#fafaf8;color:#0a0a0a;font-family:"Inter","Helvetica Neue",-apple-system,"PingFang SC",sans-serif;font-size:14px;line-height:1.5}
.mono{font-family:"JetBrains Mono","SF Mono",ui-monospace,Menlo,monospace;font-variant-numeric:tabular-nums}
.wrap{max-width:880px;margin:0 auto;padding:28px 26px 70px}
.mast{display:flex;align-items:baseline;justify-content:space-between;border-bottom:2px solid #0a0a0a;padding-bottom:9px;gap:12px;flex-wrap:wrap}
.mast h1{font-size:19px;font-weight:500;margin:0}
.live{font-size:12px;color:#2d6a3f}.live .dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#2d6a3f;margin-right:6px;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
.meta{font-size:12px;color:#5b5b55;margin-top:7px;letter-spacing:.02em}
.tabs{display:flex;gap:2px;margin:18px 0 0;border-bottom:1px solid #d9d2c0}
.tab{padding:8px 14px;font-size:13px;cursor:pointer;border:1px solid transparent;border-bottom:none;color:#5b5b55;letter-spacing:.03em}
.tab.on{color:#0a0a0a;border-color:#d9d2c0;background:#fff;position:relative;top:1px}
.tab .b{display:inline-block;min-width:18px;text-align:center;font-size:11px;color:#8a8a82;margin-left:5px}
.tab.on .b{color:#002FA7}
.hint{font-size:12px;color:#8a8a82;margin:10px 0 4px}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:11px;font-weight:500;color:#8a8a82;text-transform:uppercase;letter-spacing:.07em;padding:6px 10px 6px 0;border-bottom:1px solid #d9d2c0}
th.r{text-align:right}th.s{cursor:pointer}
td{padding:7px 10px 7px 0;border-bottom:1px solid #ececdf;vertical-align:top}
td.r{text-align:right}
table.proc{table-layout:fixed}
.note-cell{font-size:12.5px;color:#5b5b55;line-height:1.5;word-break:break-word}
tr.row{cursor:pointer}tr.row:hover td{background:#f3efe3}
.rb{position:relative;background:#efe9da;height:5px;margin-top:4px;width:140px}
.rb i{position:absolute;left:0;top:0;height:100%;background:#002FA7}
.dot7{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:7px;vertical-align:1px}
.det{background:#f6f3ea;font-size:13px;color:#3a3a35;padding:10px 12px;line-height:1.6}
.det ul{margin:4px 0 0;padding-left:18px}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:1px;background:#e3ddcf;border:1px solid #e3ddcf;margin:14px 0}
.kv div{background:#fafaf8;padding:10px 12px}.kv .l{font-size:11px;color:#8a8a82;text-transform:uppercase}.kv .v{font-size:22px;font-weight:500}
.tag{font-size:11px;letter-spacing:.05em}
.note{font-size:12px;color:#8a8a82;margin-top:8px}
</style></head><body><div class="wrap">
<div class="mast"><h1>__TITLE__</h1><span class="live"><span class="dot"></span><span id="upd"></span></span></div>
<div class="meta mono" id="meta"></div>
<div class="tabs" id="tabs"></div>
<div id="body"></div>
</div>
<script>
const STR=__STR__, INTERVAL=__INTERVAL__;
const IMPACT={critical:"#a3281f",high:"#c0531f",medium:"#8a6d00",low:"#2d6a3f",unknown:"#6b6b66"};
let DATA=null, TAB="monitor", SORT={proc:"cpu"}, OPEN=new Set();
const TABS=[["monitor",STR.t_monitor],["cpu",STR.t_cpu],["mem",STR.t_mem],["gpu",STR.t_gpu],["proc",STR.t_proc]];
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));

function fetchData(){fetch("/api/data").then(r=>r.json()).then(d=>{DATA=d;render()}).catch(()=>{})}

function render(){
  if(!DATA)return;
  const s=DATA.summary;
  document.getElementById("upd").textContent=STR.updated+" "+DATA.generated_at;
  document.getElementById("meta").textContent=
    s.total_processes+" "+STR.procs+" · "+s.unique_programs+" "+STR.unique+" ｜ "+
    STR.cpu_total+" "+s.total_cpu+"% ｜ "+STR.mem_total+" "+s.total_mem_mb+"MB ｜ "+
    STR.mdm+" "+(s.mdm_enrolled?STR.yes:STR.no);
  const cnt={monitor:DATA.findings.length,cpu:DATA.processes.length,mem:DATA.processes.length,gpu:"",proc:DATA.processes.length};
  document.getElementById("tabs").innerHTML=TABS.map(([k,n])=>
    `<div class="tab ${k==TAB?"on":""}" data-tab="${k}">${esc(n)}${cnt[k]!==""?`<span class="b">${cnt[k]}</span>`:""}</div>`).join("");
  document.getElementById("body").innerHTML=
    TAB=="monitor"?viewMonitor():TAB=="gpu"?viewGpu():viewProcs(TAB);
}

function rowsTable(list){
  return `<table class="proc"><colgroup><col style="width:21%"><col style="width:11%"><col style="width:46%"><col style="width:11%"><col style="width:11%"></colgroup><thead><tr>
    <th>${esc(STR.col_name)}</th><th>${esc(STR.col_type)}</th><th>${esc(STR.col_note)}</th>
    <th class="r s" data-sort="cpu">${esc(STR.col_cpu)}</th>
    <th class="r s" data-sort="mem">${esc(STR.col_mem)}</th></tr></thead><tbody>`+
    list.map(p=>{
      const mk=p.normal===false?"#a3281f":(p.normal===true?"#2d6a3f":"#caa12e");
      return `<tr><td><span class="dot7" style="background:${mk}"></span>${esc(p.label)}</td>`+
        `<td class="mono" style="color:#8a8a82;font-size:12px">${esc(p.type_label)}</td>`+
        `<td class="note-cell">${esc(p.what)}</td>`+
        `<td class="r mono">${p.cpu}%</td><td class="r mono">${p.mem_mb}</td></tr>`;
    }).join("")+`</tbody></table>`;
}
function viewProcs(tab){
  let list=DATA.processes.slice();
  const key=tab=="mem"?"mem_mb":(tab=="cpu"?"cpu":SORT.proc);
  list.sort((a,b)=>b[key]-a[key]);
  if(tab!="proc")list=list.filter(p=>p[key]>0).slice(0,30);
  return rowsTable(list);
}
function viewMonitor(){
  if(!DATA.findings.length)return `<p style="color:#2d6a3f">${esc(STR.none)}</p>`;
  return DATA.findings.map(f=>{
    const c=IMPACT[f.privacy_impact]||"#6b6b66";
    const caps=(f.capabilities||[]).map(x=>`<li>${esc(x)}</li>`).join("");
    return `<div style="border-bottom:1px solid #ececdf;padding:14px 0">
      <div><span class="mono">${esc(f.vendor)}</span> · ${esc(f.product)}
        <span class="mono" style="color:#8a8a82;font-size:12px;margin-left:8px">${esc(f.category)}</span>
        <span class="tag" style="color:${c};margin-left:8px"><span class="dot7" style="background:${c}"></span>${esc((f.privacy_impact||"").toUpperCase())}</span></div>
      <div class="det" style="margin-top:8px">${esc(STR.caps)}<ul>${caps}</ul>
        <div style="margin-top:6px"><span style="color:#8a8a82">${esc(STR.candisable)}:</span> ${esc(f.can_disable)}</div>
        <div><span style="color:#8a8a82">${esc(STR.evidence)}:</span> <span class="mono">${(f.evidence||[]).length||f.evidence||0}</span></div></div></div>`;
  }).join("");
}
function viewGpu(){
  const g=DATA.summary.gpu||{};
  return `<div class="kv">
    <div><div class="l">${esc(STR.gpu_dev)}</div><div class="v mono">${g.device==null?"—":g.device+"%"}</div></div>
    <div><div class="l">${esc(STR.gpu_rend)}</div><div class="v mono">${g.renderer==null?"—":g.renderer+"%"}</div></div>
    <div><div class="l">${esc(STR.gpu_tile)}</div><div class="v mono">${g.tiler==null?"—":g.tiler+"%"}</div></div></div>
    <div class="note">${esc(STR.gpu_note)}</div>`;
}

document.addEventListener("click",e=>{
  const tab=e.target.closest(".tab"); if(tab){TAB=tab.dataset.tab;render();return;}
  const th=e.target.closest("th.s"); if(th){SORT.proc=th.dataset.sort;render();return;}
  const row=e.target.closest("tr.row"); if(row){const pid=row.dataset.pid; OPEN.has(pid)?OPEN.delete(pid):OPEN.add(pid); render();}
});
fetchData(); setInterval(fetchData, INTERVAL);
</script></body></html>"""
