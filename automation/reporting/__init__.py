"""Read-only file inventory and inline assets for the dashboard's Control reports view."""
from hashlib import sha256
import json
from pathlib import Path
from threading import Lock


HERE = Path(__file__).resolve().parent
FILES = {"wazuh": "results/results.json", "s1": "s1-ability-correlation.json"}


def _label(value):
    return value.strip() if isinstance(value, str) else ""


def saved_identity(run_dir):
    """Read the same scenario labels even when a saved folder has only one control."""
    def read_object(filename):
        try:
            doc = json.loads((run_dir / filename).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, RecursionError):
            return {}
        return doc if isinstance(doc, dict) else {}

    meta = read_object("run-metadata.json")
    # Manual operations can share a generic name. Use the saved scenario profile.
    profile = read_object("caldera-report.json").get("adversary")
    identity = {k: profile[k] for k in ("adversary_id", "name")
                if isinstance(profile, dict) and profile.get(k)}
    return meta, identity


def _receipt(path):
    """Return only provenance and row count. No source records enter the inventory."""
    info = {"status": "missing", "rows": None, "size": None, "sha256": None}
    try:
        raw = path.read_bytes()
        info.update(size=len(raw), sha256=sha256(raw).hexdigest())
        doc = json.loads(raw.decode("utf-8-sig"))
    except FileNotFoundError:
        return info, {}
    except (OSError, ValueError, RecursionError):
        info["status"] = "unreadable"
        return info, {}
    rows = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        info["status"] = "invalid"
        return info, {}
    info.update(status="saved", rows=len(rows))
    identity = {key: _label(doc.get(key)) for key in
                ("operation_id", "windows_host", "generated_at", "s1_agent_status_collected_at")}
    identity["scenario_name"] = _label(doc.get("scenario_name")) or _label(doc.get("scenario"))
    if not identity["windows_host"]:
        hosts = {_label(row.get("host") or row.get("windows_host")) for row in rows}
        hosts.discard("")
        if len(hosts) == 1:
            identity["windows_host"] = hosts.pop()
    return info, identity


def _folders(root):
    return sorted({p.relative_to(root).parts[0] for name in FILES.values()
                   for p in root.glob("*/" + name)})


def catalog(runs_dir, runs=()):
    """Include one-sided folders too. Never join separate runs by name, host or timestamp."""
    root = Path(runs_dir)
    known = {run["run_id"]: run for run in runs}
    entries = []
    for folder in _folders(root):
        run = known.get(folder)
        if run is None:
            meta, profile = saved_identity(root / folder)
        else:
            meta, profile = run.get("meta") or {}, run.get("profile") or {}
        wz, wazuh_meta = _receipt(root / folder / FILES["wazuh"])
        s1, s1_meta = _receipt(root / folder / FILES["s1"])
        scenario = (_label(profile.get("name")) or _label(meta.get("scenario_name"))
                    or _label(meta.get("scenario")) or wazuh_meta.get("scenario_name")
                    or s1_meta.get("scenario_name") or "")
        host = _label(meta.get("windows_host")) or wazuh_meta.get("windows_host", "")
        operation = _label(meta.get("operation_id")) or wazuh_meta.get("operation_id", "")
        issues = []
        if host and s1_meta.get("windows_host") and host.casefold() != s1_meta["windows_host"].casefold():
            issues.append("Endpoint names differ between the saved reports.")
        if operation and s1_meta.get("operation_id") and operation != s1_meta["operation_id"]:
            issues.append("Operation IDs differ between the saved reports.")
        if wz["status"] == s1["status"] == "saved" and wz["rows"] != s1["rows"]:
            issues.append("The two files list different numbers of rows.")
        entries.append({
            "run_id": folder,
            "name": scenario or folder,
            "scenario_name": scenario,
            "operation_id": operation or s1_meta.get("operation_id", ""),
            "endpoint": host or s1_meta.get("windows_host", ""),
            "saved_at": _label(meta.get("collected_at")) or wazuh_meta.get("generated_at")
                        or s1_meta.get("s1_agent_status_collected_at") or "",
            "files": {"wazuh": wz, "s1": s1}, "issues": issues,
        })
    return entries


class ReportIndex:
    """Keep only report metadata in memory. Re-read exports when their files change."""
    def __init__(self):
        self._lock = Lock()
        self._signature = None
        self._body = None

    @staticmethod
    def _stamp(path):
        try:
            stat = path.stat()
        except FileNotFoundError:
            return None
        return stat.st_mtime_ns, stat.st_size, stat.st_ino

    def snapshot(self, runs_dir):
        root = Path(runs_dir)
        names = (*FILES.values(), "run-metadata.json", "caldera-report.json")
        with self._lock:
            signature = tuple((folder, *(self._stamp(root / folder / name) for name in names))
                              for folder in _folders(root))
            if (root, signature) != self._signature:
                self._body = json.dumps(catalog(root), separators=(",", ":")).encode("utf-8")
                self._signature = root, signature
            return self._body


def preview_server(runs_dir, render_page, port):
    """Read-only loopback view. Serve the dashboard and its file index only."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit

    index = ReportIndex()

    class Preview(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                if path in ("/", "/index.html"):
                    body, kind = render_page().encode("utf-8"), "text/html"
                elif path == "/api/report-files":
                    body, kind = index.snapshot(runs_dir), "application/json"
                elif path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return
                else:
                    return self.send_error(404)
            except OSError:
                return self.send_error(503, "Cannot read saved reports")
            self.send_response(200)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_request(self, code="-", size="-"):
            if code not in (200, 204):
                super().log_request(code, size)

    return ThreadingHTTPServer(("127.0.0.1", port), Preview)


def embed(template):
    """Bundle text assets at render time so the same view works from file:// and localhost."""
    for key, filename in (("STYLE", "view.css"), ("VIEW", "view.html"),
                          ("CODE", "view.js"), ("FORMAT", "format.js"),
                          ("SCHEMA", "detection-report.schema.json")):
        marker = "/*__REPORT_" + key + "__*/"
        if marker not in template:
            continue
        content = (HERE / filename).read_text(encoding="utf-8")
        if key == "SCHEMA":
            marker += "null"
            content = json.dumps(json.loads(content), ensure_ascii=True).replace("<", "\\u003c")
        template = template.replace(marker, content)
    return template
