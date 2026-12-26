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
    return field(label + " [y/N]", "", str.lower,
                 lambda v: v in ("", "n", "no", "y", "yes"), "Enter y or n") in ("y", "yes")


def field(label, default, parse, valid, message):
    while True:
        try:
            value = parse(ask(label, default))
            if valid(value):
                return value
            print("  [!]", message)
        except Problem as exc:
            print("  [!]", exc)
        except ValueError:
            print("  [!]", message)


def number(label, default, low, high, parse=int):
    return field(label, default, parse, lambda n: low <= n <= high,
                 f"Expected a number from {low} to {high}")


def domain_input(label, default="", valid=lambda domain, ip: True):
    def lookup(text):
        domain = text.lower().rstrip(".")
        return domain, resolve(domain)
    return field(label, default, lookup, lambda pair: valid(*pair), "Check the domain and its A record")


def safe(value):
    return "".join(c for c in str(value) if c.isprintable())[:100]


class Panel:
    def __init__(self, origin, token):
        url = urlsplit(origin)
        require(url.scheme == "https" and url.hostname and url.username is None
                and url.path in ("", "/", "/api", "/api/") and not url.query
                and not url.fragment, "Use https://panel.example.com")
        require(re.fullmatch(r"[!-~]+", token), "Invalid token")
        self.started_write = False
        self.host, self.port, self.token = url.hostname, url.port or 443, token

    def request(self, route, payload=None, *, patch=False):
        require(not patch or (route == "nodes" and payload and payload.get("uuid")), "Unexpected update")
        require(payload is None or route in {"nodes", "hosts", "config-profiles"}, "Unexpected write")
        if payload is not None:
            self.started_write = True
        connection = http.client.HTTPSConnection(self.host, self.port, timeout=12,
                                                 context=ssl.create_default_context())
        try:
            headers = {"Authorization": "Bearer " + self.token,
                       "Content-Type": "application/json", "Accept": "application/json"}
            body = json.dumps(payload).encode() if payload is not None else None
            connection.request("PATCH" if patch else "POST" if body else "GET", "/api/" + route, body, headers)
            reply = connection.getresponse()
            if reply.status in (401, 403) and not self.started_write and sys.stdin.isatty():
                sys.exit(77)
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
    return field("Country code", default, str.upper, lambda c: re.fullmatch("[A-Z]{2}", c), "Expected two letters")


def select(items, label, describe, multiple=False):
    require(items, "No available " + label)
    for i, item in enumerate(items, 1):
        print(f"  [{i:02d}] {safe(describe(item))}")
    while True:
        hint = " (e.g. 1,2 or 1-2)" if multiple and len(items) > 1 else ""
        answer = ask("Select " + label + hint + f" [1-{len(items)}]")
        indices = {}
        for part in re.split("[, ]+", answer):
            match = re.fullmatch(r"([0-9]{1,6})(?:-([0-9]{1,6}))?", part)
            if not match or (not multiple and match[2]):
                break
            first, last = int(match[1]), int(match[2] or match[1])
            if not 1 <= first <= last <= len(items):
                break
            indices.update(dict.fromkeys(range(first - 1, last)))
        else:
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
            names = reality.get("serverNames") or []
            target = reality.get("target", reality.get("dest"))
            prefix = f"RU profile {safe(profile['name'])} / {safe(inbound['tag'])}"
            require(stream.get("security") == "reality", prefix + " requires REALITY.")
            require(site in names, f"{prefix} has serverNames {safe(names)}. Expected {site}.")
            require(target == "127.0.0.1:9443",
                    f"{prefix} targets {safe(target)}. Expected 127.0.0.1:9443.")
            require(reality.get("xver", 0) == 0, prefix + " requires xver 0.")


def options():
    result = {}
    if not yes("Configure optional parameters?"):
        return result
    tags = field("Tags, comma separated", "",
                 lambda v: [t.strip().upper() for t in v.split(",")] if v else [],
                 lambda v: len(v) <= 10 and all(re.fullmatch("[A-Z0-9_:]{1,36}", t) for t in v),
                 "Use up to 10 tags of 1..36 letters, numbers, underscores or colons")
    if tags:
        result["tags"] = tags
    note = field("Note (optional)", "", str, lambda v: len(v) <= 255, "Note too long")
    if note:
        result["note"] = note
    for field_name in ("consumptionMultiplier", "nodeConsumptionMultiplier"):
        result[field_name] = round(number(field_name, "1", 0, 100, float), 1)
    if yes("Track traffic?"):
        limit = number("Limit in GiB", "", 1, 2**23 - 1)
        day = number("Reset day", "1", 1, 31)
        percent = number("Notify at %", "90", 0, 100)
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
    local = local_addresses()
    if site:
        domain, address = site, resolve(site)
        require(address in local, "DNS must point to this VPS")
    else:
        domain, address = domain_input("Node domain", valid=lambda d, ip: ip in local)
    duplicate(nodes, dict(name="", address=address, port=port))
    duplicate(nodes, dict(name="", address=domain, port=port))
    default_name = re.sub(r"^([A-Z]{2})([0-9]+)$", r"\1-\2", domain.split(".")[0].upper())
    name = field("Node name in Panel", default_name, str,
                 lambda n: 3 <= len(n) <= 30 and n.isprintable() and
                 all(x["name"].casefold() != n.casefold() for x in nodes),
                 "Use an available name of 3..30 characters")
    body = dict(name=name, address=domain, port=port)
    body["countryCode"] = country(address, site)
    if site:
        print("  Use a profile already configured for", site)
        print("  To copy another bridge as a template, use menu 5 (new exit) or 6 (existing exit).")
    while True:
        profile, = select(profiles, "existing profile", lambda p: p["name"])
        pid = str(UUID(profile["uuid"]))
        rows = api.request(f"config-profiles/{pid}/inbounds")["inbounds"]
        if site:
            compatible = []
            for row in rows:
                try:
                    validate_inbounds(profile, [row], site, ports)
                    compatible.append(row)
                except Problem as exc:
                    print("  [!]", exc)
            if not compatible:
                message = "No compatible RU profile inputs. Use menu 5 or 6 to copy a template."
                if not sys.stdin.isatty():
                    raise Problem(message)
                print("  [!]", message)
                if yes("Choose a different existing profile?"):
                    continue
                raise Problem("Cancelled. Run bash install.sh and choose 5 or 6.")
            rows = compatible
        chosen = select(rows, "inbounds", lambda i:
                        f"{i['tag']} / TCP {i['port']} / squads {len(i['activeSquads'])}", True)
        try:
            validate_inbounds(profile, chosen, site, ports)
            break
        except Problem as exc:
            if not sys.stdin.isatty():
                raise
            print("  [!]", exc)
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
        from pair import provision, Journal
        path = Path.home() / ".polarnet-installer" / "pending.json"
        with Journal(path) as journal:
            provision(api, attach=args.action == "attach", journal=journal)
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
