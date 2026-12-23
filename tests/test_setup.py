"""Runs setup.ps1 against a small fake Elasticsearch and Kibana. Usage: python tests/test_setup.py"""
import json, os, pathlib, shutil, subprocess, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOOK = "/_ingest/pipeline/logs-osquery_manager.result@custom"
SHELLS = [s for s in ("powershell", "pwsh") if shutil.which(s)]


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        s, p = self.server, self.path.split("?")[0]
        if p == "/": return self.reply(200, {"version": {"number": "9.5.7"}})
        if p == "/api/fleet/agent_policies/pol-1": return self.reply(200, {"item": {"name": "Pilot", "package_policies": s.integrations}})
        if p == "/api/osquery/packs": return self.reply(200, {"data": [json.loads(b) for m, q, b in s.writes if q == p]})
        if p.endswith("/_stats"):
            started = any(q == p.replace("_stats", "_start") for _, q, _ in s.writes)
            return self.reply(200, {"transforms": [{"state": "started" if started else "stopped"}]})
        if p == HOOK and s.hook: return self.reply(200, {"x@custom": s.hook})
        done = [b for _, q, b in s.writes if q == p]
        if not done: return self.reply(404, {"error": "missing"})
        if p.startswith("/api/fleet/epm"): return self.reply(200, {"item": {"status": "installed"}})
        self.reply(200, {"x": json.loads(done[-1])})

    def write(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        assert self.headers["Authorization"] == "ApiKey secret"
        if body: json.loads(body)
        self.server.writes.append((self.command, self.path, body))
        self.reply(200, {})

    do_PUT = do_POST = do_DELETE = write


def osquery(*perms):
    return {"package": {"name": "osquery_manager"}, "additional_datastreams_permissions": list(perms) or None}


def main(shell):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"

    def reset(*integrations, hook=None):
        srv.writes, srv.integrations, srv.hook = [], list(integrations), hook

    def run(target, *extra):
        cmd = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "setup.ps1"), "-Target", target,
               "-PolicyId", "pol-1", "-ElasticsearchUrl", url, "-KibanaUrl", url, *extra]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env={**os.environ, "ELASTIC_API_KEY": "secret"})
        assert "secret" not in p.stdout + p.stderr
        return p.returncode, " ".join((p.stdout + p.stderr).split())

    ready = osquery("logs-system_audit.package-*")
    paths = lambda: [p for _, p, _ in srv.writes]

    # Refuses, before changing anything.
    for target, integrations, hook, word in [
        ("Windows", [], None, "Osquery Manager"),
        ("Windows", [osquery()], None, "reroute permission"),
        ("Windows", [ready, {"package": {"name": "system_audit"}}], None, "Remove System Audit"),
        ("Windows", [ready], {"processors": [{"set": {"field": "a", "value": "b"}}]}, "already have a pipeline"),
        ("Kubernetes", [ready], None, "PermissionsChecked"),
    ]:
        reset(*integrations, hook=hook)
        code, out = run(target)
        assert code != 0 and word in out and not srv.writes, (word, code, out, srv.writes)

    reset(ready)
    code, out = run("Windows", "-WhatIf")
    assert code == 0 and not srv.writes, (out, srv.writes)

    # A hook that already calls this project's pipeline is left alone, including its other steps.
    reset(ready, hook={"processors": [{"set": {"field": "a"}}, {"pipeline": {"name": "system-audit-osquery"}}]})
    code, out = run("Windows")
    assert code == 0 and HOOK not in paths() and paths()[-1] == "/api/osquery/packs", out

    for target, extra, pack in [("Windows", [], "windows"), ("Docker", [], "docker"), ("Kubernetes", ["-PermissionsChecked"], "kubernetes")]:
        reset(ready)
        code, out = run(target, *extra)
        assert code == 0, out
        packs = [json.loads(b) for _, p, b in srv.writes if p == "/api/osquery/packs"]
        assert len(packs) == 1 and packs[0]["name"] == f"{pack}-system-audit" and packs[0]["policy_ids"] == ["pol-1"]
        assert paths()[-1] == "/api/osquery/packs" and HOOK in paths()
        # The triple-quoted scripts arrive exactly as written in the file.
        sent = json.loads(next(b for _, p, b in srv.writes if p.endswith("/system-audit-osquery")))
        text = (ROOT / "console/setup.txt").read_text(encoding="utf-8")
        assert sent["processors"][0]["script"]["source"].strip() == text.split('"""')[1].strip()

        # A second run only refreshes the two pipelines.
        first = len(srv.writes)
        code, out = run(target, *extra)
        assert code == 0, out
        assert paths()[first:] == ["/_ingest/pipeline/system-audit-osquery", "/_ingest/pipeline/system-audit-osquery-changes"], paths()[first:]
    srv.shutdown()


if __name__ == "__main__":
    assert SHELLS, "PowerShell not found"
    for shell in SHELLS:
        main(shell)
        print("ok:", shell)
