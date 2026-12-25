import copy
import unittest
from base64 import urlsafe_b64decode
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from deployment.modules import pair


def inbound(tag, network, port):
    return dict(tag=tag, port=port, protocol="vless", settings=dict(clients=[]),
                streamSettings=dict(network=network, security="reality",
                                    realitySettings=dict(privateKey="old", shortIds=["old"],
                                                         target="example.com:443", serverNames=["example.com"]),
                                    xhttpSettings=dict(path="/test")))


class Fake:
    def __init__(self):
        link = dict(tag="old", protocol="vless",
                    settings=dict(vnext=[dict(users=[dict(id=str(uuid4()))])]),
                    streamSettings=dict(network="xhttp", security="reality",
                                        realitySettings=dict(publicKey="old"), xhttpSettings={}))
        direct = dict(tag="DIRECT", protocol="freedom")
        ru = dict(inbounds=[inbound("local", "raw", 8443), inbound("proxy", "raw", 443)],
                  outbounds=[direct, link], routing=dict(rules=[
                      dict(inboundTag=["local"], outboundTag="DIRECT"),
                      dict(inboundTag=["proxy"], outboundTag="old")]))
        eu = dict(inbounds=[inbound("exit", "xhttp", 443)], outbounds=[direct], routing=dict(rules=[]))
        self.profiles = [dict(name=n, config=c, inbounds=c["inbounds"]) for n, c in [("RU", ru), ("EU", eu)]]
        self.writes = []
        self.rows = {}

    def request(self, route, payload=None):
        if payload is not None:
            assert route in ("config-profiles", "nodes", "hosts")
            self.writes.append((route, copy.deepcopy(payload)))
            uid = str(uuid4())
            if route == "config-profiles":
                rows = [dict(tag=i["tag"], port=i["port"], uuid=str(uuid4()), profileUuid=uid)
                        for i in payload["config"]["inbounds"]]
                self.rows[f"config-profiles/{uid}/inbounds"] = dict(inbounds=rows)
                self.profiles.append(dict(**payload, inbounds=rows))
            if route == "nodes":
                self.rows["nodes/" + uid] = dict(isConnected=True)
            return dict(uuid=uid)
        if route == "config-profiles":
            return dict(configProfiles=self.profiles)
        if route in ("hosts", "nodes"):
            return []
        return self.rows[route]


class PairTest(unittest.TestCase):
    def flow(self, api, answer="y"):
        answers = ["ru02.example.org", "", "", "", "1", "2", "", "", "", "", answer]
        with patch("builtins.input", side_effect=answers), patch.object(
                pair, "resolve", side_effect=lambda d: d[:2]), redirect_stdout(StringIO()):
            pair.provision(api)

    def test_create(self):
        api = Fake()
        orig = copy.deepcopy(api.profiles)
        self.flow(api)
        self.assertEqual(api.profiles[:2], orig)
        self.assertEqual([r for r, _ in api.writes], ["config-profiles"]*2 + ["nodes"]*2 + ["hosts"]*2)
        ru, eu, it, bridge, proxy, local = [p for _, p in api.writes]
        self.assertEqual([it["address"], bridge["address"]], ["it02.example.org", "ru02.example.org"])
        self.assertEqual(proxy["address"], bridge["address"])
        self.assertEqual([proxy["port"], local["port"]], [443, 8443])
        self.assertEqual(proxy["nodes"], local["nodes"])
        self.assertEqual(proxy["inbound"]["configProfileInboundUuid"], bridge["configProfile"]["activeInbounds"][1])
        link = ru["config"]["outbounds"][1]
        self.assertEqual(link["settings"]["vnext"][0]["address"], it["address"])
        self.assertEqual(link["tag"], ru["config"]["routing"]["rules"][1]["outboundTag"])
        params = [i["streamSettings"]["realitySettings"] for p in (ru, eu) for i in p["config"]["inbounds"]]
        for field in ("shortIds", "privateKey"):
            self.assertEqual(len({str(p[field]) for p in params}), 3)
        dest = link["streamSettings"]["realitySettings"]
        self.assertEqual(dest["shortId"], params[-1]["shortIds"][0])
        key = X25519PrivateKey.from_private_bytes(urlsafe_b64decode(params[-1]["privateKey"]+"="))
        self.assertEqual(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
                         urlsafe_b64decode(dest["password"]+"="))
        with self.assertRaises(pair.Problem):
            self.flow(api)
        self.assertEqual(len(api.writes), 6)

    def test_cancel(self):
        api = Fake()
        with self.assertRaises(pair.Problem):
            self.flow(api, "n")
        self.assertFalse(api.writes)

    def test_bad_route(self):
        api = Fake()
        api.profiles[0]["config"]["routing"]["rules"][1]["outboundTag"] = "missing"
        with self.assertRaises(pair.Problem):
            self.flow(api)
        self.assertFalse(api.writes)


if __name__ == "__main__":
    unittest.main()
