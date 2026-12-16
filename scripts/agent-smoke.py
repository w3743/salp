#!/usr/bin/env python3
"""Linux/desktop CLI and MCP process acceptance test. Takes the built salp path."""
import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

exe = str(pathlib.Path(sys.argv[1]).resolve())
env = {k: v for k, v in os.environ.items() if k not in
       ("SALP_API", "SALP_TOKEN", "SALP_ADMIN_TOKEN")}
with tempfile.TemporaryDirectory() as tmp:
    node = subprocess.Popen([exe, "serve", "--role", "leaf", "--listen", "127.0.0.1:0",
                             "--data-dir", tmp], env=env, stderr=subprocess.PIPE, text=True)
    try:
        logs = []
        m = None
        for _ in range(32):
            line = node.stderr.readline()
            if not line:
                break
            logs.append(line)
            m = re.search(r"listening api=(127\.0\.0\.1:\d+)", line)
            if m:
                break
        assert m, "".join(logs)
        api = "http://" + m[1]
        admin = (pathlib.Path(tmp) / "agent" / "admin-token").read_text().strip()

        def cli(*args, token="", code=0):
            p = subprocess.run([exe, "--json", *args], env={**env, "SALP_API": api,
                               "SALP_TOKEN": token}, capture_output=True, text=True, timeout=12)
            assert p.returncode == code, (args[0], p.returncode, p.stdout, p.stderr)
            msg = json.loads(p.stdout)
            assert msg["ok"] == (code == 0)
            return msg.get("data") if code == 0 else msg["error"]["code"]

        def mint(name, scopes):
            return cli("token", "create", "--name", name, "--scope", scopes, "--ttl",
                       "10m", token=admin)

        assert len(cli("schema")["commands"]) >= 20
        reader = mint("smoke-reader", "readonly")
        writer = mint("smoke-writer", "readonly,network,cas,recovery")
        readonly, rw = reader["token"], writer["token"]
        assert cli("status", token=readonly)["mode"] == "serve"
        assert cli("traffic", "set-ratio", "0.41", token=readonly, code=4) == "PERMISSION_DENIED"
        old = cli("traffic", token=readonly)["shaper"]
        assert cli("--dry-run", "traffic", "set-ratio", "0.41", token=rw)["dry_run"]
        assert cli("traffic", token=readonly)["shaper"] == old
        assert cli("traffic", "set-ratio", "0.41", token=rw)["ok"]
        data = b"salp smoke"
        digest = hashlib.sha256(data).hexdigest()
        cli("cas", "put", digest, base64.b64encode(data).decode(), token=rw)
        assert base64.b64decode(cli("cas", "get", digest, token=rw)["data_base64"]) == data
        assert cli("update", "--fallback", token=rw, code=6) == "CONFIRMATION_REQUIRED"

        child = subprocess.Popen([exe, "mcp"], env={**env, "SALP_API": api, "SALP_TOKEN": readonly},
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            def rpc(i, method, params=None):
                msg = {"jsonrpc": "2.0", "id": i, "method": method}
                if params is not None:
                    msg["params"] = params
                child.stdin.write(json.dumps(msg) + "\n")
                child.stdin.flush()
                answer = json.loads(child.stdout.readline())
                assert answer["id"] == i
                return answer

            assert rpc(1, "initialize", {"protocolVersion": "2025-11-25",
                       "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}})["result"]
            tools = {x["name"] for x in rpc(2, "tools/list")["result"]["tools"]}
            assert "salp_status" in tools and "salp_traffic_set_ratio" not in tools and "salp_cas_get" not in tools
            assert rpc(3, "tools/call", {"name": "salp_status", "arguments": {}})["result"].get("isError") is not True
            resources = {x["uri"] for x in rpc(4, "resources/list")["result"]["resources"]}
            assert "salp://node/status" in resources and "salp://node/audit/recent" not in resources
            cli("token", "revoke", reader["id"], token=admin)
            assert cli("status", token=readonly, code=4) == "PERMISSION_DENIED"
            assert "error" in rpc(5, "tools/list")
        finally:
            child.terminate()
            child.wait(timeout=5)
        audit = cli("audit", token=admin)
        assert any(x["status"] == 403 and x["token_name"] == "smoke-reader" for x in audit)
        print("PASS: Salp CLI schema/status/CAS/dry-run, MCP discovery/call/resources, denial/audit/revocation")
    finally:
        node.terminate()
        node.wait(timeout=10)
