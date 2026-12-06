import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from urllib.parse import quote

import azure.functions as func

from configuration import CONFIG

# VIP titles are read during application import, before setUp can run.
# Keep this deterministic fixture scoped to test imports.
with patch.dict("os.environ", {
    "IDENTITY_VIP_TITLES": json.dumps([
        "Chancellor", "Provost", "President", "CIO", "Chief Information Officer",
    ]),
}):
    from function_app import app
    from functions import account_manager as manager
    from functions import vip_logic as vip
    from services import identity, entra, servicenow, mail
    from shared import telemetry


def request(body):
    return func.HttpRequest(method="POST", url="http://localhost/", body=json.dumps(body).encode())


class AccountManagerTests(unittest.TestCase):
    def setUp(self):
        # All integration paths, including PATCH, are isolated even if a test fails.
        self.vault = self.enterContext(patch.object(manager, "secrets_client")).return_value
        self.vault.get_secret.return_value.value = "unit-test-only"
        self.http = self.enterContext(patch.object(identity, "call_http"))
        self.enterContext(patch.object(servicenow, "call_http", self.http))
        self.enterContext(patch.object(servicenow, "secrets_client", manager.secrets_client))
        self.graph = self.enterContext(patch.object(entra, "_graph_call"))
        self.user = {"onPremisesSamAccountName": "FIXTURE", "jobTitle": "Engineer"}
        self.graph.return_value = (200, {"value": [self.user]}, "application/json")
        self.enterContext(patch.object(manager, "outbound_ip_diagnostic",
                                      return_value={"outboundIp": "192.0.2.1"}))
        self.send_email = self.enterContext(patch.object(vip, "_send_email"))
        self.failure_email = self.enterContext(patch.object(vip, "_send_failure_email"))
        self.enterContext(patch.object(vip, "_workday_hours", return_value=False))
        self.ticket = self.enterContext(patch.object(vip, "_create_simulation_ticket", return_value={}))
        self.enterContext(patch.dict("os.environ", {
            "VIP_MAIL_SENDER": "fixture@example.invalid",
            "VIP_MAIL_CLIENT_ID": "11111111-1111-1111-1111-111111111111",
            "VIP_DEFAULT_RECIPIENT": "fixture@example.invalid",
        }))

    def test_registered_post_routes_require_function_auth(self):
        expected = {"user_account_manager": CONFIG["routes"]["accountManager"],
                    "vip_logic": CONFIG["routes"]["vipLogic"]}
        triggers = {f.get_function_name(): f.get_trigger().get_dict_repr()
                    for f in app.get_functions()}
        self.assertEqual(triggers.keys(), expected.keys())
        for name, trigger in triggers.items():
            self.assertEqual(trigger["route"], expected[name])
            self.assertEqual(trigger["authLevel"], func.AuthLevel.FUNCTION)
            self.assertEqual([m.value for m in trigger["methods"]], ["POST"])

    def test_diagnostic_before_all_integrations(self):
        start = datetime.now(timezone.utc)
        result = manager.user_account_manager(request({"test": True}))
        self.assertEqual(result.status_code, 200)
        body = json.loads(result.get_body())
        stamp = datetime.fromisoformat(body.pop("timestamp"))
        self.assertEqual(stamp.utcoffset(), timedelta(0))
        self.assertLessEqual(start, stamp)
        self.assertLessEqual(stamp, datetime.now(timezone.utc))
        self.assertEqual(body, {"success": True, "message": "IDENTITY-FA-AccountManager is reachable",
                                "codeVersion": telemetry.code_version(), "outboundIp": "192.0.2.1"})
        manager.secrets_client.assert_not_called()
        self.http.assert_not_called()

    def test_malformed_diagnostics_and_actions(self):
        for body in ([], {}, {"test": 1}, {"test": False}, {"test": True, "method": "PATCH"},
                     {"username": "test", "method": "PATCH", "action": []}):
            self.assertEqual(manager.user_account_manager(request(body)).status_code, 400)
        manager.secrets_client.assert_not_called()
        self.http.assert_not_called()

    def test_get_preserves_upstream_body_status_and_source(self):
        for status, raw in [(200, b'{"username":"fixture","arbitraryField":27}'),
                            (404, b'{"error":"upstream lookup failed"}')]:
            self.http.return_value = status, raw, "application/json"
            result = manager.user_account_manager(request({"username": "fixture", "method": "GET"}))
            self.assertEqual(result.status_code, status)
            if status == 200:
                self.assertEqual(result.get_body(), raw)
                self.assertEqual(result.headers["X-IDENTITY-Response-Source"], "Identity")
            else:
                self.assertEqual(json.loads(result.get_body())["stage"], "identity_get")
            self.vault.get_secret.assert_called_once_with("Identity")
            self.http.assert_called_once()
            method, url, headers = self.http.call_args.args
            self.assertEqual((method, url), ("GET", identity.IDENTITY_BASE + "/fixture/Account"))
            self.assertEqual(headers["X-TOKEN"], "unit-test-only")
            self.http.reset_mock()
            self.vault.reset_mock()

    def test_patch_actions_and_catalog_order(self):
        for action in ("Disable", "DisableReset", "Enable"):
            self.http.side_effect = [(200, b'{"username":"fixture"}', "application/json")] * 3
            result = manager.user_account_manager(request({
                "username": "Fixture User", "method": "PATCH", "action": action,
                "serviceNowTarget": "test", "description": "reason", "reference": "ref",
            }))
            self.assertEqual(result.status_code, 200)
            calls = self.http.call_args_list
            methods = [call.args[0] for call in calls]
            self.assertEqual(methods, ["GET", "PATCH"] if action == "Enable" else ["GET", "PATCH", "POST"])
            self.assertEqual(calls[1].kwargs["body"], {"action": action})
            self.assertEqual(calls[1].args[1], identity.IDENTITY_BASE + "/fixture/Account")
            if action != "Enable":
                self.assertEqual(calls[2].args[1], servicenow.SERVICENOW_URLS["test"])
                self.assertEqual(calls[2].kwargs["body"]["variables"],
                                 {"user_name": "fixture", "description": "reason", "reference": "ref"})
            self.http.reset_mock()

    def test_failed_preflight_stops_patch_and_ticket(self):
        self.http.return_value = (404, b"missing", "text/plain")
        result = manager.user_account_manager(request({
            "username": "fixture", "method": "PATCH", "action": "Disable",
        }))
        self.assertEqual(result.status_code, 404)
        self.assertEqual([c.args[0] for c in self.http.call_args_list], ["GET"])

    def test_zscaler_probe_and_target_guard(self):
        # The current VIP endpoint validates its full workflow payload.
        self.assertEqual(vip.vip_logic(request({"probe": True})).status_code, 400)
        for target in ("vip", "identity", None):
            self.assertEqual(vip.vip_logic(request({"username": "fixture", "method": "GET",
                                                   "target": target})).status_code, 400)
        manager.secrets_client.assert_not_called()
        self.http.assert_not_called()

    def test_zscaler_get_uses_shared_lookup(self):
        body = {"username": "Fixture User", "method": "GET", "force": False,
                "emailTeams": False, "serviceNowTarget": "test", "source": "fixture",
                "reason": "fixture", "description": "fixture", "reference": "fixture"}
        for original in ("Fixture User", "alias", "fixture@example.invalid"):
            body["username"] = original
            self.http.return_value = (200, b'{"username":"fixture"}', "application/json")
            result = vip.vip_logic(request(body))
            self.assertEqual(result.status_code, 200)
            self.assertEqual(json.loads(result.get_body())["username"], "fixture")
            self.assertEqual(self.http.call_args.args[:2],
                             ("GET", identity.IDENTITY_BASE + "/" + quote(original, safe="") + "/Account"))
            self.assertEqual(self.graph.call_args.kwargs["params"]["$filter"],
                             "onPremisesSamAccountName eq 'fixture'")
            self.assertEqual(self.ticket.call_args.args[0], "fixture")
        for users in ([], [{}, {}], [{}], [{"onPremisesSamAccountName": "someone_else"}]):
            self.graph.return_value = (200, {"value": users}, "application/json")
            self.ticket.reset_mock()
            self.assertEqual(vip.vip_logic(request(body)).status_code, 400)
            self.ticket.assert_not_called()
        self.graph.return_value = (200, {"value": [self.user]}, "application/json")
        for resolved in ({}, {"username": ""}, [{"username": "fixture"}]):
            self.http.return_value = (200, json.dumps(resolved).encode(), "application/json")
            self.graph.reset_mock()
            self.assertEqual(vip.vip_logic(request(body)).status_code, 502)
            self.graph.assert_not_called()

    def test_simulation_and_production_email_bodies_match(self):
        for title, during_hours, force in (
            ("Engineer", False, False), ("President", False, False),
            ("President", True, False), ("President", True, True),
        ):
            for action in ("Disable", "DisableReset"):
                with self.subTest(title=title, during_hours=during_hours, force=force, action=action):
                    self.user["jobTitle"] = title
                    vip._workday_hours.return_value = during_hours
                    self.http.return_value = (200, b'{"username":"fixture"}', "application/json")
                    body = {"username": "fixture", "force": force, "emailTeams": False,
                            "action": action, "source": "Other <Security> Platform",
                            "reason": "Suspicious <activity>", "description": "fixture", "reference": "fixture",
                            "incidentUrl": "https://security.example.invalid/incident", "runId": "secret-run-marker"}
                    self.send_email.reset_mock()
                    self.http.reset_mock()
                    self.ticket.reset_mock()
                    simulation = vip.vip_logic(request({**body, "method": "GET", "serviceNowTarget": "test"}))
                    self.assertEqual(simulation.status_code, 200)
                    self.assertFalse(json.loads(simulation.get_body())["accountChanges"])
                    self.assertEqual([call.args[0] for call in self.http.call_args_list], ["GET"])
                    simulation_mail = self.send_email.call_args.args
                    self.send_email.assert_called_once()
                    allowed = force or title != "President" or not during_hours
                    self.assertEqual(self.ticket.call_count, int(allowed))
                    self.send_email.reset_mock()
                    self.http.reset_mock()
                    self.ticket.reset_mock()
                    production = vip.vip_logic(request({**body, "method": "PATCH", "serviceNowTarget": "production"}))
                    self.assertEqual(production.status_code, 200)
                    self.send_email.assert_called_once()
                    production_mail = self.send_email.call_args.args
                    self.assertEqual(simulation_mail[0], production_mail[0])
                    self.assertEqual(simulation_mail[1], "[SIMULATION] " + production_mail[1])
                    self.assertEqual(simulation_mail[2], production_mail[2])
                    self.assertEqual([call.args[0] for call in self.http.call_args_list],
                                     ["GET", "GET", "PATCH", "POST"] if allowed else ["GET"])
                    self.ticket.assert_not_called()
                    html = simulation_mail[2]
                    self.assertIn("<b>Reason:</b><br>Suspicious &lt;activity&gt;", html)
                    self.assertIn("Other &lt;Security&gt; Platform", html)
                    for forbidden in ("(simulated)", "account unchanged", "password unchanged",
                                      "test ticket", "For a real incident", "in Defender", "RunID", "secret-run-marker"):
                        self.assertNotIn(forbidden, html)
                    if allowed:
                        self.assertIn("Actions Taken:", html)
                        self.assertIn("Update/Close Threat and Incident", html)
                        self.assertEqual("Identity Password Pre-Expired" in html, action == "DisableReset")

    def test_enable_suppresses_success_denial_and_failure_emails(self):
        for title, during_hours, upstream in (
            ("Engineer", False, 200), ("President", True, 200), ("Engineer", False, 502),
        ):
            with self.subTest(title=title, upstream=upstream):
                self.user["jobTitle"] = title
                vip._workday_hours.return_value = during_hours
                self.http.return_value = (upstream, b'{"username":"fixture"}', "application/json")
                self.send_email.reset_mock()
                self.failure_email.reset_mock()
                self.ticket.reset_mock()
                result = vip.vip_logic(request({
                    "username": "fixture", "method": "PATCH", "action": "Enable", "force": False,
                    "emailTeams": False, "serviceNowTarget": "test", "source": "fixture",
                    "reason": "fixture", "description": "fixture", "reference": "fixture",
                }))
                self.assertEqual(result.status_code, upstream)
                self.send_email.assert_not_called()
                self.failure_email.assert_not_called()
                self.ticket.assert_not_called()

    def test_failure_email_method_and_default_simulation_actions(self):
        body = {"source": "Security Platform", "username": "fixture", "reason": "reason"}
        with patch.object(mail, "datetime") as clock, patch.object(mail, "ZoneInfo"), patch.object(mail, "_send_email") as send:
            clock.now.return_value = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
            mail._send_failure_email({**body, "method": "GET"})
            simulation = send.call_args.args
            mail._send_failure_email({**body, "method": "PATCH"})
            production = send.call_args.args
            self.assertEqual(simulation[0], production[0])
            self.assertEqual(simulation[1], "[SIMULATION] " + production[1])
            self.assertIn("<p>Method: GET</p>", simulation[2])
            self.assertIn("<p>Method: PATCH</p>", production[2])
            self.assertEqual(simulation[2].replace("Method: GET", "Method: PATCH"), production[2])
            self.assertNotIn("RunID", simulation[2])
        self.assertEqual(
            mail._mail_html(body, self.user, template="disabled"),
            mail._mail_html({**body, "action": "DisableReset"}, self.user, template="disabled"),
        )

    def test_failure_sender_uses_only_default_recipient(self):
        settings = {
            "VIP_DEFAULT_RECIPIENT": "default@example.invalid",
            "VIP_SOC_RECIPIENT": "soc@example.invalid",
            "VIP_EXEC_RECIPIENTS": "exec@example.invalid",
        }
        with patch.dict("os.environ", settings), patch.object(mail, "_send_email") as send, \
                patch.object(mail, "_recipients", side_effect=AssertionError("Normal routing used")), \
                patch.object(mail, "datetime") as clock, patch.object(mail, "ZoneInfo"):
            clock.now.return_value = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
            for method in ("GET", "PATCH"):
                for teams in (False, True):
                    for source in ("Defender", "Other Security Platform"):
                        with self.subTest(method=method, emailTeams=teams, source=source):
                            send.reset_mock()
                            mail._send_failure_email({
                                "method": method, "action": "DisableReset", "emailTeams": teams,
                                "source": source, "username": "fixture", "isVIP": True,
                                "RunID": "private-run-marker",
                            })
                            send.assert_called_once()
                            recipient, _, html = send.call_args.args
                            self.assertEqual(recipient, settings["VIP_DEFAULT_RECIPIENT"])
                            self.assertIn(f"<p>Method: {method}</p>", html)
                            self.assertNotIn("RunID", html)
                            self.assertNotIn("private-run-marker", html)
            for method in ("GET", "PATCH"):
                send.reset_mock()
                mail._send_failure_email({"method": method, "action": "Enable"})
                send.assert_not_called()
            with patch.dict("os.environ", {"VIP_DEFAULT_RECIPIENT": ""}):
                mail._send_failure_email({"method": "PATCH", "action": "Disable"})
                send.assert_not_called()

    def test_vip_workflow_failures_use_default_even_with_team_routing(self):
        settings = {
            "VIP_DEFAULT_RECIPIENT": "default@example.invalid",
            "VIP_SOC_RECIPIENT": "soc@example.invalid",
            "VIP_EXEC_RECIPIENTS": "exec@example.invalid",
        }
        self.failure_email.side_effect = mail._send_failure_email
        with patch.dict("os.environ", settings), patch.object(mail, "_send_email") as send, \
                patch.object(mail, "datetime") as clock, patch.object(mail, "ZoneInfo"):
            clock.now.return_value = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
            for title in ("President", "Engineer"):
                for teams in (True, False):
                    for method in ("GET", "PATCH"):
                        with self.subTest(title=title, emailTeams=teams, method=method):
                            self.user["jobTitle"] = title
                            send.reset_mock()
                            self.send_email.reset_mock()
                            self.http.reset_mock()
                            account = (200, b'{"username":"fixture"}', "application/json")
                            self.http.side_effect = [account, account, (502, b"{}", "application/json")]
                            self.ticket.side_effect = servicenow.DiagnosticFailure(502, "Test order failed")
                            response = vip.vip_logic(request({
                                "username": "fixture", "method": method, "action": "DisableReset",
                                "force": True, "emailTeams": teams, "serviceNowTarget": "test",
                                "source": "External Platform", "reason": "fixture",
                                "description": "fixture", "reference": "fixture", "RunID": "private-run-marker",
                            }))
                            self.assertEqual(response.status_code, 502)
                            send.assert_called_once()
                            self.assertEqual(send.call_args.args[0], settings["VIP_DEFAULT_RECIPIENT"])
                            self.assertIn(f"<p>Method: {method}</p>", send.call_args.args[2])
                            self.assertNotIn("private-run-marker", send.call_args.args[2])
                            self.send_email.assert_not_called()
