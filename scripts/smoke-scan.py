#!/usr/bin/env python3
"""Checks that the OSV scanner in a running registry scans.

smoke-scan.py feed <dir>          writes <dir>/all.zip, an OSV feed that
                                  calls the PyPI project `smokebad` malicious
smoke-scan.py <base url> <token>  uploads two wheels: `smokegood` is to be
                                  listed, `smokebad` quarantined for the feed

The registry is configured with `[scanners.osv]` required and embedded for
wheels, and the feed. For an installation that may lack what the scanner
needs, as the OCI image, which has no /tmp.
"""

import base64
import hashlib
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
import zipfile

BOUNDARY = "openseat-smoke"


def feed(directory):
    entry = {
        "id": "MAL-0000-1",
        "summary": "Malicious code in smokebad (PyPI)",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "smokebad"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            }
        ],
    }
    with zipfile.ZipFile(os.path.join(directory, "all.zip"), "w") as z:
        z.writestr("MAL-0000-1.json", json.dumps(entry))


def wheel(name):
    info = f"{name}-1.0.dist-info"
    files = {
        f"{name}/__init__.py": "",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: smoke\n"
        "Root-Is-Purelib: true\nTag: py3-none-any\n",
    }
    out, record = io.BytesIO(), ""
    with zipfile.ZipFile(out, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
            digest = hashlib.sha256(text.encode()).digest()
            digest = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            record += f"{path},sha256={digest},{len(text)}\n"
        z.writestr(f"{info}/RECORD", record + f"{info}/RECORD,,\n")
    return out.getvalue()


class Registry:
    def __init__(self, base, token):
        self.base = base
        self.token = token

    def ask(self, method, path, body=None, kind="application/json"):
        basic = base64.b64encode(f"__token__:{self.token}".encode()).decode()
        auth = f"Basic {basic}" if "/legacy/" in path else f"Bearer {self.token}"
        request = urllib.request.Request(
            self.base + path,
            data=body,
            method=method,
            headers={"Authorization": auth, "Content-Type": kind},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def upload(self, name):
        data = wheel(name)
        fields = {
            ":action": "file_upload",
            "protocol_version": "1",
            "metadata_version": "2.1",
            "name": name,
            "version": "1.0",
            "filetype": "bdist_wheel",
            "pyversion": "py3",
            "sha256_digest": hashlib.sha256(data).hexdigest(),
        }
        body = b""
        for key, value in fields.items():
            body += (
                f"--{BOUNDARY}\r\nContent-Disposition: form-data; "
                f'name="{key}"\r\n\r\n{value}\r\n'
            ).encode()
        body += (
            f"--{BOUNDARY}\r\nContent-Disposition: form-data; "
            f'name="content"; filename="{name}-1.0-py3-none-any.whl"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        body += data + f"\r\n--{BOUNDARY}--\r\n".encode()
        kind = f"multipart/form-data; boundary={BOUNDARY}"
        return self.ask("POST", "/smoke/py/legacy/", body, kind)


def main(base, token):
    registry = Registry(base, token)
    registry.ask("POST", "/api/v1/orgs", b'{"name":"smoke"}')
    repo = {"name": "py", "kind": "hosted", "repo_type": "pypi", "visibility": "public"}
    made = registry.ask("POST", "/api/v1/orgs/smoke/repos", json.dumps(repo).encode())
    assert made[0] == 201, made
    for name in ("smokegood", "smokebad"):
        sent = registry.upload(name)
        assert sent[0] == 201, sent
    jobs = ""
    for _ in range(120):
        jobs = registry.ask("GET", "/api/v1/jobs?kind=scan&limit=10")[1]
        listed = json.loads(jobs)
        listed = listed["items"] if isinstance(listed, dict) else listed
        states = [j["state"] for j in listed]
        good = registry.ask("GET", "/smoke/py/simple/smokegood/")
        if good[0] == 200 and states == ["done", "done"]:
            bad = registry.ask("GET", "/smoke/py/simple/smokebad/")
            assert "smokebad-1.0" not in bad[1], bad
            print("the clean wheel is listed, the malicious one is not")
            return
        time.sleep(0.5)
    sys.exit(f"the wheels were not scanned: {jobs}")


if __name__ == "__main__":
    if sys.argv[1] == "feed":
        feed(sys.argv[2])
    else:
        main(sys.argv[1], sys.argv[2])
