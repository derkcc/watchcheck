"""Matcher tests — pure functions, no system access."""

from watchcheck import matcher


def test_signatures_load_and_are_wellformed():
    sigs = matcher.load_signatures()
    assert len(sigs) >= 10
    for s in sigs:
        assert s.get("id")
        assert s.get("vendor")
        assert s.get("category")
        assert s.get("match"), f"{s['id']} has no match rules"


def test_detects_sangfor_by_process():
    inventory = {
        "processes": [
            {"pid": "501", "user": "root", "comm": "/Applications/EasyConnect.app/Contents/MacOS/EasyConnect",
             "name": "EasyConnect", "args": "/Applications/EasyConnect.app/Contents/MacOS/EasyConnect"},
        ],
        "launch_items": [],
        "system_extensions": [],
        "kexts": [],
        "certificates": [],
    }
    findings = matcher.match(inventory)
    ids = {f.signature_id for f in findings}
    assert "sangfor-edr-dlp" in ids
    sf = next(f for f in findings if f.signature_id == "sangfor-edr-dlp")
    assert sf.privacy_impact == "high"
    assert sf.evidence and sf.evidence[0]["rule"] == "process"


def test_detects_by_certificate_cn():
    inventory = {
        "processes": [], "launch_items": [], "system_extensions": [],
        "kexts": [], "certificates": ["Sangfor Technologies Root CA"],
    }
    findings = matcher.match(inventory)
    assert any(f.signature_id == "sangfor-edr-dlp" for f in findings)


def test_clean_machine_finds_nothing():
    inventory = {
        "processes": [
            {"pid": "1", "user": "root", "comm": "/sbin/launchd",
             "name": "launchd", "args": "/sbin/launchd"},
            {"pid": "99", "user": "me", "comm": "Safari", "name": "Safari", "args": "Safari"},
        ],
        "launch_items": [], "system_extensions": [], "kexts": [], "certificates": [],
    }
    assert matcher.match(inventory) == []


def test_lookup_without_scan():
    hits = matcher.lookup("acnvmagent")
    assert hits and hits[0]["id"] == "cisco-nvm"
    assert matcher.lookup("definitely-not-a-real-process-xyz") == []


def test_common_catalog_loads():
    cat = matcher.load_common()
    assert len(cat) >= 30
    for e in cat:
        assert e.get("name") and e.get("type") and e.get("match")


def test_classify_monitoring_beats_everything():
    proc = {"name": "EasyConnect", "comm": "/Applications/EasyConnect.app/Contents/MacOS/EasyConnect"}
    c = matcher.classify(proc)
    assert c["type"] == "monitoring" and c["normal"] is False


def test_classify_common_catalog():
    proc = {"name": "Google Chrome", "comm": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
    c = matcher.classify(proc)
    assert c["type"] == "browser" and c["source"] == "catalog"


def test_classify_heuristic_apple():
    proc = {"name": "somethingd", "comm": "/usr/libexec/somethingd"}
    c = matcher.classify(proc)
    assert c["type"] == "apple-system" and c["source"] == "heuristic-apple"


def test_classify_unknown():
    proc = {"name": "zzz-weird", "comm": "/opt/zzz/zzz-weird"}
    c = matcher.classify(proc)
    assert c["type"] == "unknown" and c["normal"] is None


def test_overview_counts_and_dedup():
    inv = {
        "processes": [
            {"name": "Google Chrome", "comm": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
            {"name": "Google Chrome", "comm": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
            {"name": "EasyConnect", "comm": "/Applications/EasyConnect.app/Contents/MacOS/EasyConnect"},
        ],
        "launch_items": [], "system_extensions": [], "kexts": [], "certificates": [],
    }
    ov = matcher.overview(inv)
    assert ov["total_processes"] == 3
    assert ov["unique_programs"] == 2  # 2 chromes collapse
    assert len(ov["monitoring_flagged"]) == 1


def test_lookup_common_by_name():
    assert matcher.lookup_common("WindowServer")["type"] == "apple-system"
    assert matcher.lookup_common("totally-unknown-xyz") is None


def test_priority_ordering_high_before_low():
    inventory = {
        "processes": [
            {"pid": "1", "name": "EasyConnect", "comm": "/Applications/EasyConnect.app/Contents/MacOS/EasyConnect", "args": ""},
            {"pid": "2", "name": "safeq", "comm": "/usr/local/safeq/safeq", "args": ""},
        ],
        "launch_items": [{"label": "com.ysoft.safeq", "path": "/Library/LaunchDaemons/com.ysoft.safeq.plist", "program": "", "args": "ysoft safeq"}],
        "system_extensions": [], "kexts": [], "certificates": [],
    }
    findings = matcher.match(inventory)
    # high (Sangfor) must sort before low (SafeQ)
    assert findings[0].privacy_impact == "high"
    assert findings[-1].privacy_impact == "low"
