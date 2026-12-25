"""Optional Remnawave 3.4.11 enrollment. No panel credentials on disk."""
import argparse
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit
from uuid import UUID


class Problem(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Problem(message)


def ask(label, default=""):
    suffix = f" [{default}]" if default else ""
    return input(f"  {label}{suffix} > ").strip() or default


def yes(label):
    return ask(label + " [y/N]").lower() in {"y", "yes"}


def safe(value):
    return "".join(c for c in str(value) if c.isprintable())[:100]


class Panel:
    def __init__(self, origin, token):
        url = urlsplit(origin)
        require(url.scheme == "https" and url.hostname and url.username is None
                and url.path in ("", "/", "/api", "/api/") and not url.query
                and not url.fragment, "Use https://panel.example.com")
        require(re.fullmatch(r"[!-~]+", token), "Invalid token")
        self.host, self.port, self.token = url.hostname, url.port or 443, token

    def request(self, route, payload=None):
        require(payload is None or route in {"nodes", "hosts", "config-profiles"}, "Unexpected write")
        connection = http.client.HTTPSConnection(self.host, self.port, timeout=12,
                                                 context=ssl.create_default_context())
        try:
            headers = {"Authorization": "Bearer " + self.token,
                       "Content-Type": "application/json", "Accept": "application/json"}
            body = json.dumps(payload).encode() if payload is not None else None
            connection.request("POST" if body else "GET", "/api/" + route, body, headers)
            reply = connection.getresponse()
            require(reply.status in (200, 201),
                    f"/api/{route} HTTP {reply.status}. Check panel URL, token scopes and input.")
            return json.loads(reply.read(16 * 1024 * 1024))["response"]
        except ssl.SSLError:
            raise Problem("Panel TLS failed. Check certificate and URL.") from None
        except (OSError, http.client.HTTPException):
            raise Problem(f"Panel connection failed at /api/{route}. Check DNS and HTTPS.") from None
        except (ValueError, KeyError, TypeError):
            raise Problem(f"Expected a JSON response from /api/{route}. Check reverse proxy.") from None
        finally:
            connection.close()


def local_addresses():
    data = subprocess.check_output(["ip", "-j", "-4", "addr", "show", "scope", "global"])
    return {entry["local"] for interface in json.loads(data) for entry in interface["addr_info"]}


def country(address, site):
    default = "RU" if site else "XX"
    if yes("Look up this IPv4 via ipwho.is (shares IP only)?"):
        conn = http.client.HTTPSConnection("ipwho.is", timeout=5)
        try:
            conn.request("GET", "/" + address)
            info = json.loads(conn.getresponse().read(65536))
            if isinstance(info, dict) and re.fullmatch("[A-Z]{2}", str(info.get("country_code"))):
                default = info["country_code"]
        except (OSError, ValueError, http.client.HTTPException):
            print("  Lookup unavailable. Enter country manually.")
        finally:
            conn.close()
    code = ask("Country code", default).upper()
    require(re.fullmatch("[A-Z]{2}", code), "Expected two letters")
    return code


def select(items, label, describe, multiple=False):
    require(items, "No available " + label)
    for i, item in enumerate(items, 1):
        print(f"  [{i}] {safe(describe(item))}")
    while True:
        answer = ask(label + (" numbers, comma separated" if multiple else " number"))
        parts = re.split("[, ]+", answer)
        if all(p.isdecimal() and len(p) <= 6 and 1 <= int(p) <= len(items) for p in parts):
            indices = list(dict.fromkeys(int(p) - 1 for p in parts))
            if multiple or len(indices) == 1:
                return [items[i] for i in indices]
        print("  Select from the list. Ctrl+C cancels.")


def validate_inbounds(profile, inbounds, site, ports):
    seen = set()
    for inbound in inbounds:
        port = inbound["port"]
        require(inbound["profileUuid"] == profile["uuid"], "Inbound from another profile")
        require(port in ports and port not in seen, "Inbound port conflict or missing UFW rule")
        seen.add(port)
        raw = inbound.get("rawInbound") or next(
            (v for v in (profile.get("config") or {}).get("inbounds", [])
             if v.get("tag") == inbound["tag"]), {})
        stream = raw.get("streamSettings", {})
        require(stream.get("network", inbound.get("network")) in ("raw", "tcp", "xhttp"),
                "Expected a supported TCP transport")
        if site:
            reality = stream.get("realitySettings", {})
            require(stream.get("security") == "reality" and site in reality.get("serverNames", [])
                    and reality.get("target", reality.get("dest")) == "127.0.0.1:9443"
                    and reality.get("xver", 0) == 0,
                    "RU profile must match this domain and Caddy target 127.0.0.1:9443, xver 0.")


def options():
    result = {}
    if not yes("Configure optional parameters?"):
        return result
    tags = ask("Tags, comma separated")
    if tags:
        tags = [s.strip().upper() for s in tags.split(",")]
        require(len(tags) <= 10 and all(re.fullmatch("[A-Z0-9_:]{1,36}", t) for t in tags),
                "Invalid tags")
        result["tags"] = tags
    note = ask("Note (optional)")
    require(len(note) <= 255, "Note too long")
    if note:
        result["note"] = note
    for field in ("consumptionMultiplier", "nodeConsumptionMultiplier"):
        value = float(ask(field, "1"))
        require(0 <= value <= 100, "Multiplier outside 0..100")
        result[field] = round(value, 1)
    if yes("Track traffic?"):
        limit = int(ask("Limit in GiB"))
        day = int(ask("Reset day", "1"))
        percent = int(ask("Notify at %", "90"))
        require(0 < limit < 2**23 and 1 <= day <= 31 and 0 <= percent <= 100,
                "Invalid traffic options")
        result.update(isTrafficTrackingActive=True, trafficLimitBytes=limit * 2**30,
                      trafficResetDay=day, notifyPercent=percent)
    return result


def duplicate(nodes, body):
    require(isinstance(nodes, list), "Unexpected node list")
    for node in nodes:
        if node["name"].casefold() == body["name"].casefold() or (
            node["address"].casefold() == body["address"].casefold()
            and node["port"] == body["port"]
        ):
            print("  Existing node:", safe(node["name"]), "Online:", node["isConnected"])
            raise Problem("Name or endpoint already registered. No node created.")


def resolve(domain):
    require(len(domain) <= 253 and re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain),
        "Enter a DNS name without scheme or port")
    try:
        ips = set(socket.gethostbyname_ex(domain)[2])
    except socket.gaierror:
        raise Problem(f"Cannot resolve {domain}. Check its DNS A record.") from None
    require(len(ips) == 1, "Use a single A record for " + domain)
    return str(ipaddress.IPv4Address(ips.pop()))


def enroll(api, site, port, ports):
    nodes = api.request("nodes")
    profiles = api.request("config-profiles")["configProfiles"]
    domain = site or ask("Node domain").lower()
    address = resolve(domain)
    require(address in local_addresses(), "DNS must point to this VPS")
    name = ask("Internal name", domain.split(".")[0].upper())
    require(3 <= len(name) <= 30 and name.isprintable(), "Name must be 3..30 characters")
    body = dict(name=name, address=domain, port=port)
    duplicate(nodes, dict(body, address=address))
    duplicate(nodes, body)
    body["countryCode"] = country(address, site)
    profile, = select(profiles, "Config Profile", lambda p: p["name"])
    pid = str(UUID(profile["uuid"]))
    rows = api.request(f"config-profiles/{pid}/inbounds")["inbounds"]
    chosen = select(rows, "Inbound", lambda i:
                    f"{i['tag']} / TCP {i['port']} / squads {len(i['activeSquads'])}", True)
    validate_inbounds(profile, chosen, site, ports)
    body["configProfile"] = dict(activeConfigProfileUuid=pid,
                                 activeInbounds=[str(UUID(i["uuid"])) for i in chosen])
    body.update(options())
    print("\n  REVIEW /", safe(profile["name"]), "/", ", ".join(safe(i["tag"]) for i in chosen))
    print(json.dumps({k: v for k, v in body.items() if k != "configProfile"}, indent=2))
    if any(i["activeSquads"] for i in chosen):
        print("  WARNING: selected inbounds are linked to squads. Check access before continuing.")
    if not yes("Create this node in Panel?"):
        raise Problem("Cancelled. Local installation retained.")
    duplicate(api.request("nodes"), body)
    print("  Sending one create request. If interrupted, check Nodes before retrying.")
    node = api.request("nodes", body)
    uid = str(UUID(node["uuid"]))
    print("  Created:", safe(name))
    for _ in range(15):
        node = api.request("nodes/" + uid)
        if node["isConnected"] is True:
            print("  [+] Panel reports Online. Test VPN traffic separately.")
            return
        time.sleep(3)
    raise Problem("Created but Online not confirmed. Check Node API firewall and Panel status.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["key", "register", "pair", "attach"])
    parser.add_argument("origin")
    parser.add_argument("--site", default="")
    parser.add_argument("--port", type=int)
    parser.add_argument("--ports", nargs="+", type=int)
    args = parser.parse_args()
    with open(3, encoding="ascii") as source:
        api = Panel(args.origin, source.readline().strip())
    if args.action in ("pair", "attach"):
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        sys.modules.setdefault("panel", sys.modules[__name__])
        from pair import provision
        provision(api, attach=args.action == "attach")
    elif args.action == "key":
        require(not sys.stdout.isatty(), "Secret output must be captured")
        key = api.request("keygen")["secretKey"]
        require(re.fullmatch(r"[a-zA-Z0-9_+/=-]{32,}", key), "Unexpected key format")
        print(key)
    else:
        require(args.ports and args.port and 1 <= args.port <= 65535, "Missing node ports")
        enroll(api, args.site, args.port, args.ports)


if __name__ == "__main__":
    try:
        main()
    except Problem as error:
        sys.exit("  [!] " + str(error))
    except (KeyboardInterrupt, EOFError):
        sys.exit("  Cancelled. Check Panel before retrying.")
    except (KeyError, TypeError, AttributeError, IndexError):
        sys.exit("  [!] Unexpected Panel or template fields. Check profile format and API version.")
    except ValueError:
        sys.exit("  [!] Invalid number, address or UUID. Check input and template.")
    except (OSError, http.client.HTTPException):
        sys.exit("  [!] Check HTTPS, network, input and Panel API schema. No automatic retry.")
