"""Scan ownership, mode permissions and client IP handling."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from extensions import db
from models import Role, Scan, User
from security import get_client_ip
from services.auth_service import hash_password
from services.rbac_service import seed_rbac_data
from utils.jwt_utils import issue_tokens

BASE_CONFIG = {
    "TESTING": True,
    "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    "APP_ENV": "development",
    "SECRET_KEY": "test-secret-key-for-unit-testing",
    "JWT_SECRET": "test-jwt-secret-for-unit-testing",
    "WAIT_FOR_DB": False,
    "ENABLE_DB_CREATE_ALL": False,
}


class TestScanAccess(unittest.TestCase):
    def setUp(self):
        self.app = create_app(dict(BASE_CONFIG))
        context = self.app.app_context()
        context.push()
        self.addCleanup(context.pop)
        db.create_all()
        self.addCleanup(db.drop_all)
        self.addCleanup(db.session.remove)
        seed_rbac_data()
        runner = patch("routes.api_routes._run_scan_in_background")
        self.background = runner.start()
        self.addCleanup(runner.stop)
        self.owner = self._user("owner", "privileged")
        self.other = self._user("other", "privileged")
        self.basic = self._user("basic", "basic")
        self.scan = Scan(user_id=self.owner.id, target="example.com", scan_mode="full", status="queued", results_json={})
        db.session.add(self.scan)
        db.session.commit()

    def _user(self, name, role):
        user = User(username=name, email=f"{name}@example.com", password_hash=hash_password("Password123!@#"), is_active=True)
        user.roles = [Role.query.filter_by(name=role).first()]
        db.session.add(user)
        db.session.commit()
        return user

    def _post(self, user, path, body=None):
        permissions = sorted({p.name for r in user.roles for p in r.permissions})
        token = issue_tokens(user_id=user.id, permissions=permissions).access_token
        return self.app.test_client().post(path, json=body or {}, headers={"Authorization": f"Bearer {token}"})

    def test_other_users_cannot_control_a_scan(self):
        for action in ("run", "start", "cancel", "retry"):
            response = self._post(self.other, f"/api/scans/{self.scan.id}/{action}")
            self.assertEqual(response.status_code, 403, action)
        self.background.assert_not_called()

    def test_owner_can_run_own_scan(self):
        self.assertEqual(self._post(self.owner, f"/api/scans/{self.scan.id}/run").status_code, 200)
        self.background.assert_called_once()

    def test_basic_user_cannot_start_full_asset_scan(self):
        with patch("routes.api_routes._resolve_target_by_asset_id", return_value="example.com"):
            response = self._post(self.basic, "/api/assets/1/scan", {"scanType": "full_scan"})
        self.assertEqual(response.status_code, 403)
        self.background.assert_not_called()


class TestClientIp(unittest.TestCase):
    def _ip_seen(self, proxies):
        app = create_app({**BASE_CONFIG, "TRUSTED_PROXY_COUNT": proxies})
        app.add_url_rule("/ip-probe", "ip_probe", get_client_ip)
        headers = {"X-Forwarded-For": "6.6.6.6, 203.0.113.9"}
        return app.test_client().get("/ip-probe", headers=headers, environ_base={"REMOTE_ADDR": "10.0.0.2"}).get_data(as_text=True)

    def test_forwarded_header_ignored_without_proxy(self):
        self.assertEqual(self._ip_seen(0), "10.0.0.2")

    def test_only_the_proxy_appended_address_is_trusted(self):
        self.assertEqual(self._ip_seen(1), "203.0.113.9")


if __name__ == "__main__":
    unittest.main()
