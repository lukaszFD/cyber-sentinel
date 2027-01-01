"""mitmproxy add-on: the only way from n8n to the internet (#83).

- refuses what the list in the database does not allow (rules.py), before a
  connection is made; a change of the list counts within seconds (#220)
- puts the API keys into the requests: n8n only has a placeholder (#147)
- writes one row per request to cyber_sentinel_ai.egress_log and one line to
  the container log; no query string, no header, no body
- relays the mail server (the e-mail node of n8n knows no proxy) and n8n's own
  port for the host, as plain TCP: TLS to the mail server is not opened
"""
import asyncio
import json
import logging
import os
import queue
import shutil
import socket
import sys
import threading
import time
from datetime import datetime, timezone

import psycopg2
from mitmproxy import http

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rules import PROVIDERS, Rules, loggable_path, private_address, put_key  # noqa: E402

DB = {"host": os.environ["EGRESS_DB_HOST"], "dbname": os.environ["EGRESS_DB_NAME"], "user": os.environ["EGRESS_DB_USER"],
      "password": os.environ["EGRESS_DB_PASSWORD"], "connect_timeout": 5, "application_name": "egress"}
MAIL = os.environ["EGRESS_SMTP"]     # host:port
N8N = os.environ["EGRESS_N8N"]       # host:port
INSERT = ("INSERT INTO cyber_sentinel_ai.egress_log (at, method, host, path, provider, status, bytes_out, bytes_in, duration_ms, denied) "
          "VALUES (%(at)s, %(method)s, %(host)s, %(path)s, %(provider)s, %(status)s, %(bytes_out)s, %(bytes_in)s, %(duration_ms)s, %(denied)s)")
SELECT = "SELECT host, methods, paths FROM cyber_sentinel_ai.egress_rules WHERE enabled"
RELOAD_SECONDS = 5
logging.getLogger("mitmproxy.proxy.server").setLevel(logging.WARNING)


class Writer(threading.Thread):
    """Writes rows in the background. Without the database they wait in memory
    (the newest 5000); the container log has them in any case."""

    def __init__(self):
        super().__init__(daemon=True)
        self.rows = queue.Queue(maxsize=5000)

    def add(self, row):
        print(json.dumps({**row, "at": row["at"].isoformat(timespec="milliseconds")}), flush=True)
        while True:
            try:
                return self.rows.put_nowait(row)
            except queue.Full:
                self.rows.get_nowait()

    def run(self):
        conn = row = None
        while True:
            row = row or self.rows.get()
            try:
                if conn is None or conn.closed:
                    conn = psycopg2.connect(**DB)
                    conn.autocommit = True
                with conn.cursor() as cur:
                    cur.execute(INSERT, row)
                row = None
            except psycopg2.DataError as exc:
                print(f"egress_log refused a row: {type(exc).__name__}", flush=True)
                row = None
            except psycopg2.Error as exc:
                print(f"egress_log not reachable: {type(exc).__name__}", flush=True)
                if conn is not None:
                    conn.close()
                conn = None
                time.sleep(5)


class Reader(threading.Thread):
    """Reads the list again and again. Without the database the last list
    stays in use; before the first one nothing is allowed."""

    def __init__(self, rules):
        super().__init__(daemon=True)
        self.rules = rules

    def run(self):
        conn = problem = None
        while True:
            try:
                if conn is None or conn.closed:
                    conn = psycopg2.connect(**DB)
                    conn.autocommit = True
                with conn.cursor() as cur:
                    cur.execute(SELECT)
                    if self.rules.load(cur.fetchall()):
                        print(f"allow-list: {len(self.rules.hosts)} hosts", flush=True)
                problem = None
            except psycopg2.Error as exc:
                if problem != type(exc).__name__:
                    problem = type(exc).__name__
                    print(f"allow-list not readable: {problem}", flush=True)
                if conn is not None:
                    conn.close()
                conn = None
            time.sleep(RELOAD_SECONDS)


class Egress:
    def __init__(self):
        self.rules = Rules()
        self.writer = Writer()
        self.servers = []

    def log(self, method, host, path="", status=None, bytes_out=None, bytes_in=None, start=None, denied=None):
        self.writer.add({"at": datetime.now(timezone.utc), "method": method[:10], "host": host[:255], "path": path,
                         "provider": PROVIDERS.get(host), "status": status, "bytes_out": bytes_out, "bytes_in": bytes_in,
                         "duration_ms": int((time.time() - start) * 1000) if start else None, "denied": denied})

    async def running(self):
        if self.servers:
            return
        self.writer.start()
        Reader(self.rules).start()
        shutil.copyfile("/ca/mitmproxy-ca-cert.pem", "/public/ca.pem")
        for port, target, logged in ((465, MAIL, True), (5678, N8N, False)):
            self.servers.append(await asyncio.start_server(
                lambda r, w, t=target, lg=logged: self.relay(r, w, t, lg), "0.0.0.0", port))

    # --- HTTP ------------------------------------------------------------
    def refuse(self, flow, reason):
        flow.metadata["denied"] = reason
        flow.response = http.Response.make(403, json.dumps({"error": f"egress denied ({reason}): {flow.request.host}"}),
                                           {"content-type": "application/json"})

    def http_connect(self, flow):
        reason = self.rules.deny_connect(flow.request.host.lower(), flow.request.port)
        if reason:
            self.refuse(flow, reason)
            self.log("CONNECT", flow.request.host.lower(), status=403, denied=reason)

    async def requestheaders(self, flow):
        r = flow.request
        reason = self.rules.deny_request(r.scheme, r.host.lower(), r.port, r.method, r.path)
        if not reason and r.pretty_host.lower() != r.host.lower():
            reason = "host header"
        flow.metadata["path"] = loggable_path(r.path)
        if reason:
            self.refuse(flow, reason)
            return
        try:
            found = await asyncio.get_running_loop().getaddrinfo(r.host, r.port, type=socket.SOCK_STREAM)
        except OSError:
            flow.response = http.Response.make(502, json.dumps({"error": f"name not found: {r.host}"}), {"content-type": "application/json"})
            return
        if private_address([a[4][0] for a in found]):
            self.refuse(flow, "private address")
            return
        filled = put_key(r.host.lower(), r.path, dict(r.headers.items()), os.environ)
        if filled:
            r.path = filled[0]
            for name, value in filled[1].items():
                r.headers[name] = value

    def response(self, flow):
        r, a = flow.request, flow.response
        if "denied" not in flow.metadata and 300 <= a.status_code < 400:
            self.rules.learn_redirect(r.host.lower(), a.headers.get("location"))
        self.log(r.method, r.host.lower(), flow.metadata.get("path", ""), a.status_code, len(r.raw_content or b""),
                 len(a.raw_content or b""), r.timestamp_start, flow.metadata.get("denied"))

    def error(self, flow):
        r = flow.request
        self.log(r.method, r.host.lower(), flow.metadata.get("path", ""), None, len(r.raw_content or b""), None, r.timestamp_start,
                 flow.metadata.get("denied"))

    # --- plain TCP -------------------------------------------------------
    async def relay(self, reader, writer, target, logged):
        host, port = target.rsplit(":", 1)
        start, sent, status = time.time(), [0, 0], None
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 15)
            status = 200
            await asyncio.gather(self.pump(reader, up_writer, sent, 0), self.pump(up_reader, writer, sent, 1))
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            if logged:
                self.log("SMTP", host, status=status, bytes_out=sent[0], bytes_in=sent[1], start=start)

    @staticmethod
    async def pump(source, sink, sent, i):
        try:
            while data := await source.read(65536):
                sent[i] += len(data)
                sink.write(data)
                await sink.drain()
        except OSError:
            pass
        finally:
            sink.close()


addons = [Egress()]
