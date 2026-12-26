"""Provision a bridge with a new or existing exit."""
import copy
import re
import secrets
import sys
import time
from base64 import urlsafe_b64encode
from uuid import UUID

if __package__:
    from .panel import Problem, domain_input, field, number, require, resolve, safe, select, yes
else:
    from panel import Problem, domain_input, field, number, require, resolve, safe, select, yes


def keys():
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    except ImportError:
        raise Problem("Install python3-cryptography on this machine first") from None
    key = X25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return tuple(urlsafe_b64encode(k).decode().rstrip("=") for k in (private, public))


def rotate(inbound, network, tag):
    stream = inbound["streamSettings"]
    require(inbound["protocol"] == "vless" and stream["network"] == network
            and stream["security"] == "reality" and not inbound["settings"].get("clients"),
            "Expected VLESS REALITY with empty clients and " + network)
    inbound["tag"] = tag
    reality = stream["realitySettings"]
    require(not any(k in reality for k in ("mldsa65Seed", "mldsa65Verify", "dest")),
            "Unsupported REALITY template")
    private, public = keys()
    sid = secrets.token_hex(8)
    reality.update(privateKey=private, shortIds=[sid])
    return reality, public, sid


def choose_exit(api, templates):
    candidates = []
    profiles = {p["uuid"]: p for p in templates}
    for node in api.request("nodes"):
        active = node.get("configProfile") or {}
        profile = profiles.get(active.get("activeConfigProfileUuid"))
        if not profile or node.get("countryCode") == "RU" or not node["isConnected"] or node.get("isDisabled"):
            continue
        incoming = profile["config"].get("inbounds", [])
        if len(incoming) != 1:
            continue
        inbound = incoming[0]
        stream = inbound.get("streamSettings", {})
        if (inbound.get("protocol") == "vless" and stream.get("network") == "xhttp"
                and stream.get("security") == "reality" and any(
                    row["tag"] == inbound["tag"] for row in active["activeInbounds"])):
            candidates.append((node, profile))
    return select(candidates, "existing EU Exit", lambda pair:
                  f"{pair[0]['name']} / {pair[0]['address']} / {pair[1]['name']}")[0]


def check_link(server, stream, eu, ip, inbound):
    require(server["address"].lower() in (eu, ip) and server["port"] == inbound["port"],
            "Choose a working RU template already using this exit address and port")
    dest = inbound["streamSettings"]
    reality = dest["realitySettings"]
    client = stream["realitySettings"]
    require(client.get("serverName") in reality["serverNames"]
            and client.get("shortId", "") in reality["shortIds"]
            and stream["xhttpSettings"]["path"] == dest["xhttpSettings"]["path"],
            "Exit SNI, shortId or XHTTP path mismatch. Check the RU template.")
    try:
        import cryptography
    except ImportError:
        raise Problem("Install python3-cryptography on this machine first") from None
    from base64 import urlsafe_b64decode
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = X25519PrivateKey.from_private_bytes(urlsafe_b64decode(reality["privateKey"] + "=="))
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    require(client.get("password", client.get("publicKey")) == urlsafe_b64encode(public).decode().rstrip("="),
            "RU template uses a different exit key")


def build(bridge, exit_config, ru, eu, num, existing_ip=None):
    bridge, exit_config = copy.deepcopy((bridge, exit_config))
    transit, local, out = "TRANSIT-" + num, "LOCAL-" + num, "EXIT"
    require(len(exit_config["inbounds"]) == 1 and len(bridge["inbounds"]) == 2,
            "Expected two RU inbounds and one exit inbound")
    inbound = exit_config["inbounds"][0]
    if not existing_ip:
        old = inbound["tag"]
        reality, public, sid = rotate(inbound, "xhttp", "EU-IN-" + num)
        for rule in exit_config["routing"]["rules"]:
            if "inboundTag" in rule:
                require(rule["inboundTag"] == [old], "Unexpected exit route")
                rule["inboundTag"] = [inbound["tag"]]
        require(reality["serverNames"] and reality["target"], "Missing exit SNI or target")
    require(all(v["protocol"] in ("freedom", "blackhole") for v in exit_config["outbounds"]),
            "Unexpected exit outbound")
    links = [v for v in bridge["outbounds"] if v["protocol"] == "vless"]
    require(len(links) == 1, "Expected one VLESS bridge outbound")
    link = links[0]
    require(not any(v is not link and v["tag"] == out for v in bridge["outbounds"]),
            "EXIT is already used by another outbound")
    old_link = link["tag"]
    link["tag"] = out
    settings = link["settings"]
    if "vnext" in settings:
        require(len(settings["vnext"]) == 1, "Expected a single exit")
        server = settings["vnext"][0]
        require(len(server["users"]) == 1, "Expected one service UUID")
        user = server["users"][0]
    else:
        user = server = settings
    UUID(user["id"])
    stream = link["streamSettings"]
    require(stream["network"] == "xhttp" and stream["security"] == "reality",
            "Expected XHTTP REALITY outbound")
    if not existing_ip:
        source = inbound["streamSettings"]["xhttpSettings"]
        stream["xhttpSettings"]["path"] = source["path"]
        target = stream["realitySettings"]
        target.pop("publicKey", None)
        target.update(password=public, shortId=sid, serverName=reality["serverNames"][0])
    else:
        check_link(server, stream, eu, existing_ip, inbound)
    server.update(address=eu, port=inbound["port"])
    ports = {}
    rules = bridge["routing"]["rules"]
    for entry in bridge["inbounds"]:
        matches = [r for r in rules if entry["tag"] in r.get("inboundTag", [])]
        require(len(matches) == 1 and matches[0]["inboundTag"] == [entry["tag"]],
                "Expected one explicit routing rule per RU inbound")
        rule = matches[0]
        dest = rule["outboundTag"]
        require(dest in (old_link, "DIRECT"), "Unexpected bridge route")
        tag = transit if dest == old_link else local
        rule.update(inboundTag=[tag], outboundTag=out if tag == transit else "DIRECT")
        reality, _, _ = rotate(entry, "raw", tag)
        reality.update(target="127.0.0.1:9443", serverNames=[ru], xver=0)
        ports[tag] = entry["port"]
    for rule in rules:
        if rule.get("outboundTag") == old_link:
            rule["outboundTag"] = out
    require(len(set(ports.values())) == 2 and any(
        v["tag"] == "DIRECT" and v["protocol"] == "freedom" for v in bridge["outbounds"]),
        "Check LOCAL and TRANSIT routes and ports")
    return bridge, exit_config, [(transit, ports[transit]), (local, ports[local])]


def check_free(api, nodes, profiles, ips, reuse):
    current = api.request("config-profiles")["configProfiles"]
    names = {p["name"].casefold() for p in profiles}
    tags = {i["tag"] for p in profiles for i in p["config"]["inbounds"]}
    for p in current:
        require(p["name"].casefold() not in names and
                not tags.intersection(i["tag"] for i in p["inbounds"]),
                "Profile name or inbound tag already exists")
    endpoints = set(ips) | {n["address"] for n in nodes}
    registered = api.request("nodes")
    if reuse:
        require(any(snapshot(n) == snapshot(reuse) and not n.get("isDisabled")
                    for n in registered if n["uuid"] == reuse["uuid"]), "RU node changed. Check Nodes.")
    for existing in registered:
        if reuse and existing["uuid"] == reuse["uuid"]:
            continue
        require(existing["address"].lower() not in endpoints and all(
            existing["name"].casefold() != n["name"].casefold() for n in nodes),
            "Node name or address already registered")
    for existing in api.request("hosts"):
        require(not reuse or reuse["uuid"] not in (existing.get("nodes") or []), "RU node has linked Hosts")
        require(existing["address"].lower() not in endpoints, "Host address already registered")



def snapshot(node):
    cfg = node.get("configProfile") or {}
    return (node["uuid"], node["name"], node["address"], node["port"], node["countryCode"],
            cfg.get("activeConfigProfileUuid"), sorted(i["uuid"] for i in cfg.get("activeInbounds", [])))


def host_fields(code, endpoints, ru):
    used = set()
    hosts = []
    for country, (_, port) in zip((code, "RU"), endpoints):
        city = field(country + " city (English)", {"RU": "Moscow", "IT": "Milan"}.get(country, ""),
                     str, lambda c: re.fullmatch(r"[A-Za-z][A-Za-z .'-]{0,49}", c),
                     "Use English letters, e.g. Milan")
        flag = "".join(chr(0x1F1E6 + ord(c) - 65) for c in country)
        bold = "".join(chr(0x1D400 + ord(c)-65) if c.isupper() else
                       chr(0x1D41A + ord(c)-97) if c.islower() else c for c in city)
        label = f"{flag} 𝐏𝐨𝐥𝐚𝐫𝐧𝐞𝐭 | {bold}"
        if country == "RU":
            label += " · 𝐑𝐔 𝐎𝐧𝐥𝐲"
        remark = field(country + " host label", label, str,
                       lambda v: v.isprintable() and 1 <= len(v) <= 100 and v.casefold() not in used,
                       "Label already used or invalid. Enter a unique label up to 100 characters.")
        used.add(remark.casefold())
        hosts.append(dict(remark=remark, address=ru, sni=ru, port=port))
    return hosts


def prepare(api, attach):
    ru, ip = domain_input("Bridge domain (ru02.example.com)")
    ips = [ip]
    registered = api.request("nodes")
    existing_hosts = api.request("hosts")
    matches = [n for n in registered if n["address"].lower() in (ru, ip)]
    require(len(matches) <= 1, "Multiple registrations for this bridge. Check Nodes.")
    reuse = matches[0] if matches else None
    if reuse:
        print("  Registered bridge:", safe(reuse["name"]), safe(reuse["address"]), "API", reuse["port"])
        require(reuse["countryCode"] == "RU" and not reuse.get("isDisabled"),
                "Only an enabled RU node can be reused")
    require(not any(h["address"].lower() in (ru, ip) or
                    (reuse and reuse["uuid"] in (h.get("nodes") or [])) for h in existing_hosts),
            "Bridge already has Hosts. Check the existing setup before changing it.")
    if reuse:
        print("  This replaces its active profile and inbounds. Existing connections may drop.")
        if not yes("Reuse this RU node and set its address to " + ru + "?"):
            raise Problem("Cancelled before writing")
    templates = api.request("config-profiles")["configProfiles"]
    match = re.fullmatch(r"ru([0-9]{2,4})(\..+)", ru)
    taken = {p["name"].casefold() for p in templates}
    tags = {i["tag"] for p in templates for i in p["inbounds"]}
    names = {n["name"].casefold() for n in registered if n is not reuse}

    def free(n):
        return (re.fullmatch("[0-9]{2,4}", n) and int(n) and
                not names.intersection({f"ru-{n}", f"ru-node-{n}", f"ru{n}"})
                and not taken.intersection({f"ru bridge {n}", f"ru-entry-{n}"})
                and not tags.intersection({"PROXY-"+n, "TRANSIT-"+n, "LOCAL-"+n})
                and (attach or (not taken.intersection({f"eu exit {n}", f"eu-exit-{n}"}) and "EU-IN-"+n not in tags)))

    preferred = str(int(match[1])).zfill(2) if match else ""
    suggested = preferred if free(preferred) else next(
        (f"{i:02d}" for i in range(1, 10000) if free(f"{i:02d}")), None)
    require(suggested, "No available pair numbers")
    if preferred and preferred != suggested:
        print("  Number", preferred, "is taken. Suggested free number:", suggested)
    num = field("Pair number", suggested,
                lambda s: str(int(s)).zfill(2) if re.fullmatch("[0-9]{1,4}", s) else "", free,
                "Invalid or occupied number. Choose another number from 01 to 9999.")
    if attach:
        selected, exit_tpl = choose_exit(api, templates)
        code = selected["countryCode"]
        address = selected["address"].lower()
        eu, exit_ip = domain_input("Exit domain", "" if re.fullmatch(r"[0-9.]+", address) else address,
                                   lambda d, a: a != ip and address in (d, a))
    else:
        code = field("Exit country code", "IT", str.upper,
                     lambda c: re.fullmatch("[A-Z]{2}", c) and c != "RU", "Use a two-letter exit country code")
        require(f"{code.lower()}-{num}" not in names, "Exit name already registered")
        occupied = {n["address"].lower() for n in registered + existing_hosts}
        eu, exit_ip = domain_input("New exit domain", code.lower() + num + ru[ru.index("."):],
                                   lambda d, a: a != ip and not occupied.intersection((d, a)))
    require(re.fullmatch("[A-Z]{2}", code) and code != "RU", "Invalid exit country")
    while True:
        bridge, = select(templates, "RU Bridge template", lambda p: p["name"])
        if not attach:
            exit_tpl, = select(templates, "EU Exit template", lambda p: p["name"])
        try:
            b, e, endpoints = build(bridge["config"], exit_tpl["config"], ru, eu, num,
                                    existing_ip=exit_ip if attach else None)
            break
        except (Problem, KeyError, TypeError, AttributeError, IndexError, ValueError) as exc:
            print("  [!]", str(exc) if isinstance(exc, Problem) else "Incompatible template format")
            if not yes("Choose templates again?"):
                raise Problem("Cancelled before writing") from None
    profiles = [dict(name="RU-ENTRY-" + num, config=b)]
    machines = [("RU", ru)]
    if not attach:
        profiles.append(dict(name="EU-EXIT-" + num, config=e))
        machines.append((code, eu))
        ips.append(exit_ip)
    nodes = []
    for country, address in machines:
        if country == "RU" and reuse:
            nodes.append(dict(name=reuse["name"], address=ru, port=reuse["port"], countryCode="RU"))
        else:
            port = number(country + " API port", "2222", 1, 65535)
            nodes.append(dict(name=f"{country}-{num}", address=address, port=port, countryCode=country))
    hosts = host_fields(code, endpoints, ru)
    for node, profile, ip in zip(nodes, profiles, ips):
        print(" ", safe(node["name"]), node["address"], ip, "API", node["port"], "/", profile["name"])
        for entry in profile["config"]["inbounds"]:
            print("    ", entry["tag"], "TCP", entry["port"])
    for host in hosts:
        print("  Host", safe(host["remark"]), host["address"], host["port"])
    print("  Fresh REALITY keys. Reusing bridge service UUID and exit TLS target.")
    print("  Verify DNS, API access, VPN ports and exit firewall. Squads remain unchanged.")
    if attach:
        print("  Existing exit unchanged:", safe(selected["name"]), eu, exit_ip)
        print("  Allow", ips[0], "on exit TCP", e["inbounds"][0]["port"], "before testing.")
    count = len(nodes) * 2 + 2 - int(bool(reuse))
    action = f" and reconfigure {safe(reuse['name'])}" if reuse else ""
    if not yes(f"Create {count} new objects{action}?"):
        raise Problem("Cancelled before writing")
    require(resolve(ru) == ips[0] and resolve(eu) == exit_ip, "DNS changed")
    check_free(api, nodes, profiles, ips, reuse)
    return profiles, nodes, hosts, endpoints, reuse


def provision(api, attach=False):
    while True:
        try:
            profiles, nodes, hosts, endpoints, reuse = prepare(api, attach)
            break
        except Problem as exc:
            if str(exc).startswith("Cancelled") or not sys.stdin.isatty():
                raise
            print("  [!]", exc)
            if not yes("Start setup again without writing?"):
                raise Problem("Cancelled before writing") from None
    print("  Partial failure: inspect Panel before retrying. No automatic deletion.")
    for profile, node in zip(profiles, nodes):
        print("  Creating", profile["name"], flush=True)
        pid = str(UUID(api.request("config-profiles", profile)["uuid"]))
        rows = api.request(f"config-profiles/{pid}/inbounds")["inbounds"]
        require({(i["tag"], i["port"]) for i in rows} ==
                {(i["tag"], i["port"]) for i in profile["config"]["inbounds"]}
                and all(i["profileUuid"] == pid for i in rows), "Unexpected created inbounds")
        ids = {i["tag"]: str(UUID(i["uuid"])) for i in rows}
        node["configProfile"] = dict(activeConfigProfileUuid=pid, activeInbounds=list(ids.values()))
        if node is nodes[0]:
            for host, (tag, _) in zip(hosts, endpoints):
                host["inbound"] = dict(configProfileUuid=pid, configProfileInboundUuid=ids[tag])
    created = []
    for node in reversed(nodes):
        if node is nodes[0] and reuse:
            uid = str(UUID(reuse["uuid"]))
            current = api.request("nodes/" + uid)
            require(snapshot(current) == snapshot(reuse) and not current.get("isDisabled"),
                    "RU node changed during setup. Inspect Panel before retrying.")
            body = dict(uuid=uid, address=node["address"], configProfile=node["configProfile"])
            print("  Updating", safe(node["name"]), flush=True)
            require(api.request("nodes", body, patch=True)["uuid"] == uid, "Unexpected updated node")
        else:
            print("  Creating", node["name"], flush=True)
            uid = str(UUID(api.request("nodes", node)["uuid"]))
        if node is nodes[0]:
            for host in hosts:
                host["nodes"] = [uid]
        created.append(dict(node, uuid=uid))
    for host in hosts:
        print("  Creating host", safe(host["remark"]), flush=True)
        api.request("hosts", host)
    for _ in range(15):
        pending = [n["name"] for n in created if not api.request("nodes/" + n["uuid"])["isConnected"]]
        if not pending:
            print("  New nodes Online. Assign access manually before testing traffic.")
            return
        time.sleep(3)
    raise Problem("Objects created. Online not confirmed for " + ", ".join(pending))
