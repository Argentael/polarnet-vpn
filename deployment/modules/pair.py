"""Create-only provisioning of a dedicated RU/exit pair."""
import copy
import re
import secrets
import time
from base64 import urlsafe_b64encode
from uuid import UUID

if __package__:
    from .panel import Problem, ask, require, resolve, safe, select, yes
else:
    from panel import Problem, ask, require, resolve, safe, select, yes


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
        if not profile or not node["isConnected"] or node.get("isDisabled"):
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
    return select(candidates, "Online XHTTP exit", lambda pair:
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
    proxy, local, out = "PROXY-" + num, "LOCAL-" + num, "EXIT-" + num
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
        tag = proxy if dest == old_link else local
        rule.update(inboundTag=[tag], outboundTag=out if tag == proxy else "DIRECT")
        reality, _, _ = rotate(entry, "raw", tag)
        reality.update(target="127.0.0.1:9443", serverNames=[ru], xver=0)
        ports[tag] = entry["port"]
    require(len(set(ports.values())) == 2 and any(
        v["tag"] == "DIRECT" and v["protocol"] == "freedom" for v in bridge["outbounds"]),
        "Check LOCAL and PROXY routes and ports")
    return bridge, exit_config, [(proxy, ports[proxy]), (local, ports[local])]


def check_free(api, nodes, profiles, hosts, ips):
    current = api.request("config-profiles")["configProfiles"]
    names = {p["name"].casefold() for p in profiles}
    tags = {i["tag"] for p in profiles for i in p["config"]["inbounds"]}
    for p in current:
        require(p["name"].casefold() not in names and
                not tags.intersection(i["tag"] for i in p["inbounds"]),
                "Profile name or inbound tag already exists")
    endpoints = set(ips) | {n["address"] for n in nodes}
    for existing in api.request("nodes"):
        require(existing["address"].lower() not in endpoints and all(
            existing["name"].casefold() != n["name"].casefold() for n in nodes),
            "Node name or address already registered")
    for existing in api.request("hosts"):
        require(existing["address"].lower() not in endpoints and all(
            existing["remark"].casefold() != h["remark"].casefold() for h in hosts),
            "Host remark or address already registered")


def provision(api, attach=False):
    ru = ask("Bridge domain (ru02.example.com)").lower()
    ips = [resolve(ru)]
    match = re.fullmatch(r"ru([0-9]{2,4})(\..+)", ru)
    num = ask("Pair number", match[1] if match else "").zfill(2)
    require(re.fullmatch("[0-9]{2,4}", num) and int(num), "Invalid pair number")
    templates = api.request("config-profiles")["configProfiles"]
    if attach:
        selected, exit_tpl = choose_exit(api, templates)
        code = selected["countryCode"]
        address = selected["address"].lower()
        eu = ask("Exit domain", "" if re.fullmatch(r"[0-9.]+", address) else address).lower()
    else:
        code = ask("Exit country code", "IT").upper()
        eu = ask("Exit domain", code.lower() + num + ru[ru.index("."):]).lower()
    require(re.fullmatch("[A-Z]{2}", code) and code != "RU", "Invalid exit country")
    exit_ip = resolve(eu)
    require(ips[0] != exit_ip, "Expected two distinct VPS addresses")
    if attach:
        require(address in (eu, exit_ip), "Exit domain must match the selected node")
    bridge, = select(templates, "RU template", lambda p: p["name"])
    if not attach:
        exit_tpl, = select(templates, "Exit template", lambda p: p["name"])
    b, e, endpoints = build(bridge["config"], exit_tpl["config"], ru, eu, num,
                            existing_ip=exit_ip if attach else None)
    profiles = [dict(name="RU Bridge " + num, config=b)]
    machines = [("RU", ru)]
    if not attach:
        profiles.append(dict(name="EU Exit " + num, config=e))
        machines.append((code, eu))
        ips.append(exit_ip)
    nodes = []
    for country, address in machines:
        port = int(ask(country + " API port", "2222"))
        require(1 <= port <= 65535, "Invalid API port")
        nodes.append(dict(name=f"{country}-Node-{num}", address=address, port=port, countryCode=country))
    hosts = [dict(remark=ask("Host label", label + " " + num), address=ru, sni=ru, port=port)
             for label, (_, port) in zip((code, "RU"), endpoints)]
    require(len({h["remark"].casefold() for h in hosts}) == 2 and all(
        1 <= len(h["remark"]) <= 100 and h["remark"].isprintable() for h in hosts),
        "Use two different host labels (1..100 characters)")
    check_free(api, nodes, profiles, hosts, ips)
    for node, profile, ip in zip(nodes, profiles, ips):
        print(" ", node["name"], node["address"], ip, "API", node["port"], "/", profile["name"])
        for entry in profile["config"]["inbounds"]:
            print("    ", entry["tag"], "TCP", entry["port"])
    for host in hosts:
        print("  Host", safe(host["remark"]), host["address"], host["port"])
    print("  Fresh REALITY keys. Reusing bridge service UUID and exit TLS target.")
    print("  Verify DNS, API access, VPN ports and exit firewall. Squads remain unchanged.")
    if attach:
        print("  Existing exit unchanged:", safe(selected["name"]), eu, exit_ip)
        print("  Allow", ips[0], "on exit TCP", e["inbounds"][0]["port"], "before testing.")
    if not yes(f"Create {len(nodes) * 2 + 2} new objects?"):
        raise Problem("Cancelled before writing")
    require(resolve(ru) == ips[0] and resolve(eu) == exit_ip, "DNS changed")
    check_free(api, nodes, profiles, hosts, ips)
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
