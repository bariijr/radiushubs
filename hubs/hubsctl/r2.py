"""Off-server copies to Cloudflare R2 (S3 API, AWS Signature V4, standard library only).

Config: var/control/r2.json (0600): account_id, access_key, secret_key, bucket (optional endpoint for tests).
Uploaded: finished days of browsing data as gzip CSV under dnslog/<site>/<day>.csv.gz. A bucket lifecycle rule expires them
after core.DNS_RETENTION_DAYS so the off-server copy is deleted on the same schedule as the local data.
"""
from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from . import core, dnslog
from .core import HubsError

CFG = lambda: core.VAR / "control" / "r2.json"  # noqa: E731
STATE = lambda: core.VAR / "control" / "r2-pushed.json"  # noqa: E731
REGION = "auto"


def load() -> dict:
    p = CFG()
    return json.loads(p.read_text()) if p.exists() else {}


def save(cfg: dict) -> None:
    p = CFG()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    os.chmod(p, 0o600)


def configured() -> bool:
    c = load()
    return bool(c.get("access_key") and c.get("secret_key") and c.get("bucket") and (c.get("endpoint") or c.get("account_id")))


def _endpoint(c: dict) -> str:
    return (c.get("endpoint") or f"https://{c['account_id']}.r2.cloudflarestorage.com").rstrip("/")


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_headers(method: str, host: str, path: str, query: str, payload: bytes, access: str, secret: str,
                  extra: dict | None = None, when: datetime.datetime | None = None, region: str = REGION) -> dict:
    t = when or datetime.datetime.now(datetime.timezone.utc)
    amz, day = t.strftime("%Y%m%dT%H%M%SZ"), t.strftime("%Y%m%d")
    h = {"host": host, "x-amz-content-sha256": hashlib.sha256(payload).hexdigest(), "x-amz-date": amz}
    h.update({k.lower(): v.strip() for k, v in (extra or {}).items()})
    names = sorted(h)
    canon = "\n".join([method, urllib.parse.quote(path, safe="/-_.~"), query, "".join(f"{k}:{h[k]}\n" for k in names),
                       ";".join(names), h["x-amz-content-sha256"]])
    scope = f"{day}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = _sign(_sign(_sign(_sign(("AWS4" + secret).encode(), day), region), "s3"), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={';'.join(names)}, Signature={sig}"
    return h


def _request(method: str, key: str, body: bytes = b"", query: str = "", extra: dict | None = None) -> bytes:
    c = load()
    if not configured():
        raise HubsError("R2 is not set up: run `./hubs r2 set`")
    ep = _endpoint(c)
    host = urllib.parse.urlparse(ep).netloc
    path = f"/{c['bucket']}" + (f"/{key}" if key else "")
    hdr = sigv4_headers(method, host, path, query, body, c["access_key"], c["secret_key"], extra)
    hdr.pop("host")
    req = urllib.request.Request(ep + urllib.parse.quote(path, safe="/-_.~") + (f"?{query}" if query else ""),
                                 data=body if method in ("PUT", "POST") else None, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    except urllib.error.HTTPError as ex:
        raise HubsError(f"R2 answered HTTP {ex.code}: {ex.read(300).decode('utf-8', 'replace')[:200]}") from None
    except OSError as ex:
        raise HubsError(f"R2 unreachable: {type(ex).__name__}") from None


def put(key: str, data: bytes, content_type: str = "application/gzip") -> None:
    _request("PUT", key, data, extra={"content-type": content_type})


def apply_lifecycle(days: int = core.DNS_RETENTION_DAYS) -> None:
    xml = (f'<LifecycleConfiguration><Rule><ID>hubs-dnslog-expire</ID><Filter><Prefix>dnslog/</Prefix></Filter><Status>Enabled</Status>'
           f'<Expiration><Days>{days}</Days></Expiration></Rule></LifecycleConfiguration>').encode()
    md5 = base64.b64encode(hashlib.md5(xml).digest()).decode()
    _request("PUT", "", xml, query="lifecycle=", extra={"content-md5": md5, "content-type": "application/xml"})


def test() -> str:
    c = load()
    _request("GET", "", query="list-type=2&max-keys=1")
    return f"bucket {c['bucket']} reachable"


def push_dnslog() -> dict:
    """Upload every finished day not yet uploaded. Safe to run daily; re-running only sends new days."""
    done = set(json.loads(STATE().read_text())) if STATE().exists() else set()
    sent = 0
    con = core.control()
    sites = [r["id"] for r in con.execute("SELECT id FROM sites")]
    con.close()
    for sid in sites:
        for day in dnslog.finished_days(sid):
            key = f"dnslog/{sid}/{day}.csv.gz"
            if key in done:
                continue
            put(key, gzip.compress(dnslog.day_csv(sid, day).encode()))
            done.add(key)
            sent += 1
    p = STATE()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(sorted(done), f)
    return {"sent": sent, "total": len(done)}
