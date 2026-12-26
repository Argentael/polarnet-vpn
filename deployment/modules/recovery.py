"""Private, local write journal. Never serialize the API client or credentials."""
import fcntl
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID

if __package__:
    from .panel import require, safe, yes
else:
    from panel import require, safe, yes


class Journal:
    def __init__(self, path):
        self.path = Path(path)
        self.data = {}

    def __enter__(self):
        folder = self.path.parent
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
                and not folder.stat().st_mode & 0o077, "Unsafe recovery directory")
        self.lock = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.path.exists():
                self.data = json.loads(self.path.read_text())
        except BaseException:
            os.close(self.lock)
            raise
        return self

    def __exit__(self, *exc):
        os.close(self.lock)

    def save(self):
        with NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False) as f:
            json.dump(self.data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, self.path)
        os.fsync(self.lock)

    def write(self, api, route, body, patch=False):
        key = route + "/" + (str(body["port"]) if route == "hosts" else
                             body["uuid"] if patch else body["name"])
        done = self.data["done"]
        if key in done or self.data.get("pending") == key:
            rows = api.request(route)
            if route == "config-profiles":
                rows = rows["configProfiles"]
            if route == "hosts":
                matches = [r for r in rows if r["address"] == body["address"] and r["port"] == body["port"]]
            elif patch:
                matches = [r for r in rows if r["uuid"] == body["uuid"]]
            else:
                matches = [r for r in rows if r["name"] == body["name"] or
                           (route == "nodes" and r["address"] == body["address"])]
            require(len(matches) <= 1, "Ambiguous recovery target. Inspect Panel.")
            if matches and same_object(route, matches[0], body):
                uid = str(UUID(matches[0]["uuid"]))
                require(done.get(key, uid) == uid, "Object replaced. Inspect Panel.")
                done[key] = uid
                if self.data.get("pending") == key:
                    self.data.pop("pending")
                    self.save()
                print("  Verified", safe(key))
                return uid
            require(key not in done and (not matches or patch), "Object changed. Inspect Panel.")
            require(yes("Previous write unconfirmed. Verify absence in Panel and retry " + safe(key) + "?"),
                    "Recovery paused")
        self.data["pending"] = key
        self.save()
        response = api.request(route, body, **({"patch": True} if patch else {}))
        uid = str(UUID(response["uuid"]))
        require(not patch or uid == body["uuid"], "Unexpected node ID")
        done[key] = uid
        self.data.pop("pending")
        self.save()
        return uid


def same_object(route, row, body):
    if route == "nodes":
        a, b = row["configProfile"], body["configProfile"]
        return (not row.get("isDisabled") and row["address"] == body["address"]
                and all(row.get(k) == body[k] for k in ("name", "port", "countryCode") if k in body)
                and a["activeConfigProfileUuid"] == b["activeConfigProfileUuid"]
                and {i["uuid"] for i in a["activeInbounds"]} == set(b["activeInbounds"]))
    if route == "hosts":
        return (all(row.get(k) == body[k] for k in ("address", "port", "remark", "sni", "nodes"))
                and all(row["inbound"].get(k) == v for k, v in body["inbound"].items()))
    return row["config"] == body["config"]
