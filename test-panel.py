import contextlib
import io
import unittest
from unittest.mock import patch
from uuid import uuid4

from deployment.modules import panel as p


class Api:
    def __init__(self, ru):
        self.pid = str(uuid4())
        self.rows = []
        self.nodes = []
        self.writes = []
        for port in ([443, 8443] if ru else [443]):
            stream = dict(network="xhttp", security="reality")
            if ru:
                stream.update(network="raw", realitySettings=dict(
                    serverNames=["ru02.example.com"], target="127.0.0.1:9443", xver=0))
            self.rows.append(dict(uuid=str(uuid4()), tag=str(port), profileUuid=self.pid,
                                  port=port, activeSquads=[], rawInbound=dict(streamSettings=stream)))

    def request(self, route, payload=None):
        if route == "nodes" and payload:
            self.writes.append(payload)
            self.nodes.append(dict(**payload, uuid=str(uuid4()), isConnected=True))
            return self.nodes[0]
        if route == "nodes":
            return self.nodes
        if route == "config-profiles":
            return dict(configProfiles=[dict(uuid=self.pid, name="Test")])
        if route == f"config-profiles/{self.pid}/inbounds":
            return dict(inbounds=self.rows)
        if self.nodes and route == "nodes/" + self.nodes[0]["uuid"]:
            return self.nodes[0]
        raise AssertionError(route)


class Enrollment(unittest.TestCase):
    def run_flow(self, api, site="", select="1", confirm="y", extras=None):
        answers = ([] if site else ["it02.example.com"]) + ["Test-01", "n", "RU" if site else "IT", "1", select,
                   *(extras or ["n"]), confirm]
        with patch("builtins.input", side_effect=answers), patch.object(
                p, "local_addresses", return_value={"192.0.2.1"}), patch.object(
                p.socket, "gethostbyname_ex", return_value=(site, [], ["192.0.2.1"])),                 contextlib.redirect_stdout(io.StringIO()) as out:
            p.enroll(api, site, 2222, [443, 8443] if site else [443])
        self.assertIn("Online", out.getvalue())
        body, = api.writes
        self.assertEqual(body["configProfile"]["activeInbounds"], [r["uuid"] for r in api.rows])
        self.assertEqual(body["port"], 2222)
        self.assertEqual(body["address"], site or "it02.example.com")

    def test_ru(self):
        self.run_flow(Api(True), "ru02.example.com", "1,2")

    def test_range(self):
        self.run_flow(Api(True), "ru02.example.com", "1-2")
        with patch("builtins.input", side_effect=["2-1", "1-999999", "01-02,2"]):
            self.assertEqual(p.select(["a", "b"], "inbounds", str, True), ["a", "b"])

    def test_default_name(self):
        api = Api(True)
        with patch("builtins.input", side_effect=["", "n", "", "1", "1-2", "n", "y"]), patch.object(
                p, "local_addresses", return_value={"192.0.2.1"}), patch.object(
                p, "resolve", return_value="192.0.2.1"):
            p.enroll(api, "ru02.example.com", 2222, [443, 8443])
        self.assertEqual(api.writes[0]["name"], "RU-02")

    def test_eu(self):
        api = Api(False)
        self.run_flow(api, extras=["y", "eu,exit", "test", "", "", "y", "25", "1", "90"])
        self.assertEqual(api.writes[0]["trafficLimitBytes"], 25 * 2**30)
        self.assertEqual(api.writes[0]["countryCode"], "IT")
        with self.assertRaises(p.Problem):
            self.run_flow(api)
        self.assertEqual(len(api.writes), 1)

    def test_wrong_site(self):
        api = Api(True)
        with self.assertRaisesRegex(p.Problem, "RU profile"):
            self.run_flow(api, "other.example.com")
        self.assertFalse(api.writes)

    def test_wrong_port(self):
        api = Api(False)
        api.rows[0]["port"] = 2222
        with self.assertRaisesRegex(p.Problem, "port conflict"):
            self.run_flow(api)
        self.assertFalse(api.writes)

    def test_cancel(self):
        api = Api(False)
        with self.assertRaisesRegex(p.Problem, "Cancelled"):
            self.run_flow(api, confirm="n")
        self.assertFalse(api.writes)

    def test_https(self):
        for url in ["http://panel.example.com", "https://x@y", "https://x/?token=a"]:
            with self.assertRaises(p.Problem):
                p.Panel(url, "test")
        with patch.object(p.http.client, "HTTPSConnection") as connector:
            api = p.Panel("https://panel.example.com", "test")
            conn = connector.return_value
            reply = conn.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"response":{"secretKey":"dummy"}}'
            self.assertEqual(api.request("keygen")["secretKey"], "dummy")
            self.assertEqual(conn.request.call_args.args[:2], ("GET", "/api/keygen"))
            api.request("nodes", {"uuid": str(uuid4())}, patch=True)
            self.assertEqual(conn.request.call_args.args[:2], ("PATCH", "/api/nodes"))
            reply.status = 302
            with self.assertRaises(p.Problem):
                api.request("nodes", {"name": "test"})
            self.assertEqual(conn.request.call_count, 3)


if __name__ == "__main__":
    unittest.main()
