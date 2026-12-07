import json
import os
import unittest
from unittest.mock import patch

from starlette.requests import Request

from app import main


class AccountControlsTests(unittest.TestCase):
    def setUp(self):
        main.VIP_SELECTIONS.clear()
        self.env = patch.dict(os.environ, {
            "IDENTITY_VIP_TITLES": '["President"]',
            "IDENTITY_APIM_DISABLE_URL": "https://example.invalid/disable",
            "IDENTITY_APIM_ENABLE_URL": "https://example.invalid/enable",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.status = patch.object(main, "get_user_status", return_value=(
            {"username": "alice", "status": "DISABLED"}, None)).start()
        self.entra = patch.object(main, "get_entra_user", return_value={
            "job_title": "President"}).start()
        self.api = patch.object(main, "call_identity_api", return_value=({"ok": True}, None)).start()
        self.addCleanup(patch.stopall)
        self.request = self.make_request()
        main.VIP_SELECTIONS["operator-a"] = ("alice", "csrf-a")

    def make_request(self, operator="operator-a", csrf="csrf-a", header="csrf-a"):
        headers = [(b"cookie", f"{main.CSRF_COOKIE}={csrf}".encode()),
                   (b"x-csrf-token", header.encode())]
        if operator:
            headers.append((b"x-ms-client-principal-id", operator.encode()))
        return Request({"type": "http", "method": "POST", "path": "/account-action",
                        "headers": headers})

    def action(self, action="disable_reset", request=None, **extra):
        return main.account_action(request or self.request, {
            "username": "alice", "action": action,
            "description": "Operator explanation", **extra})

    def override(self):
        response = self.action("override_vip")
        self.assertEqual(response.status_code, 200)
        self.api.assert_not_called()
        return json.loads(response.body)["vip_override_token"]

    def test_confirmed_vip_requires_server_override_for_both_actions(self):
        for action in ("disable_reset", "disable_no_reset"):
            for token in (None, True, "forged"):
                self.assertEqual(self.action(action, vipOverrideToken=token).status_code, 403)
        self.api.assert_not_called()
        token = self.override()
        for action, mapping in (("disable_reset", "DisableReset"), ("disable_no_reset", "Disable")):
            for target in ("production", "test"):
                self.assertEqual(self.action(action, vipOverrideToken=token,
                                            serviceNowTarget=target).status_code, 200)
                self.assertEqual(self.api.call_args.args[1], {
                    "username": "alice", "method": "PATCH", "action": mapping,
                    "description": "Operator explanation", "reference": "IDENTITY",
                    "serviceNowTarget": target})

    def test_missing_title_and_non_vip_treated_as_not_vip(self):
        for title in (None, "", "   ", "Engineer"):
            self.assertEqual(main.check_vip(title), {"is_vip": False, "matched_titles": []})
            self.entra.return_value = {"job_title": title}
            for action in ("disable_reset", "disable_no_reset"):
                self.assertEqual(self.action(action).status_code, 200)

    def test_enable_is_not_vip_restricted(self):
        self.assertEqual(self.action("enable").status_code, 200)
        self.assertEqual(self.api.call_args.args[1]["action"], "Enable")

    def test_override_cannot_cross_operator_account_or_page(self):
        token = self.override()
        for request in (self.make_request(operator="operator-b"),
                        self.make_request(operator=None),
                        self.make_request(csrf="new", header="new")):
            self.assertEqual(self.action(request=request, vipOverrideToken=token).status_code, 403)
        self.status.return_value = ({"username": "bob", "status": "ACTIVE"}, None)
        self.assertEqual(self.action(vipOverrideToken=token).status_code, 403)
        self.status.return_value = ({"username": "alice", "status": "ACTIVE"}, None)
        with patch.object(main, "footer_metadata", return_value={}):
            main.render_page(self.request, user={"username": "bob", "is_vip": True,
                "vip_matches": [], "status": "ACTIVE"})
        # Even replaying the old cookie and header cannot reuse the old override.
        self.assertEqual(self.action(vipOverrideToken=token).status_code, 403)
        self.api.assert_not_called()

    def test_override_requires_selected_account_and_csrf(self):
        self.assertEqual(self.action("override_vip", request=self.make_request(header="bad")).status_code, 403)
        main.VIP_SELECTIONS.clear()
        self.assertEqual(self.action("override_vip").status_code, 403)
        self.api.assert_not_called()

    def test_render_all_vip_and_account_states(self):
        for vip in (True, None, False):
            for status in ("ACTIVE", "DISABLED", "NOTACTIVE", "UNKNOWN"):
                with patch.object(main, "footer_metadata", return_value={}):
                    response = main.render_page(self.request, user={
                        "username": "alice", "is_vip": vip, "vip_matches": [], "status": status})
                html = response.body.decode()
                self.assertIn('aria-label="Create ServiceNow Ticket"\n                            checked', html)
                self.assertNotIn("window.prompt", html)
                self.assertNotIn("Disable performs DisableReset", html)
                self.assertEqual('id="vip-override-button"' in html, vip is True)
                self.assertNotIn("VIP STATUS UNVERIFIED", html)
                self.assertNotIn("alert-unverified", html)
                menu_start = html.index('id="menu-panel"')
                self.assertGreater(html.index('id="enable-button"'), menu_start)
                self.assertGreater(html.index('id="disable-no-reset-button"'), menu_start)


if __name__ == "__main__":
    unittest.main()
