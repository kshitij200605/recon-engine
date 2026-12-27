"""SQLAlchemy models mapped to existing scanner_db schema."""

from __future__ import annotations

from sqlalchemy import JSON

from extensions import db
from utils.api_response import to_iso_utc


class UserRole(db.Model):
    __tablename__ = "user_roles"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)


class RolePermission(db.Model):
    __tablename__ = "role_permissions"

    role_id = db.Column(db.Integer, db.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id = db.Column(db.Integer, db.ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False, unique=True, index=True)
    email = db.Column(db.String(150), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, nullable=True, default=True, server_default=db.text("1"))
    created_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp())

    roles = db.relationship("Role", secondary="user_roles", back_populates="users", lazy="selectin")
    scans = db.relationship("Scan", back_populates="user", lazy="selectin")

    @property
    def role_names(self) -> set[str]:
        return {role.name for role in self.roles}

    @property
    def permission_names(self) -> set[str]:
        names: set[str] = set()
        for role in self.roles:
            names.update(permission.name for permission in role.permissions)
        return names

    def has_role(self, role_name: str) -> bool:
        return role_name in self.role_names

    def has_permission(self, permission_name: str) -> bool:
        return permission_name in self.permission_names

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "is_active": bool(self.is_active),
            "roles": sorted(self.role_names),
            "permissions": sorted(self.permission_names),
            "created_at": to_iso_utc(self.created_at),
        }


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column("role_name", db.String(50), nullable=False, unique=True, index=True)
    description = db.Column(db.Text, nullable=True)

    users = db.relationship("User", secondary="user_roles", back_populates="roles", lazy="selectin")
    permissions = db.relationship(
        "Permission",
        secondary="role_permissions",
        back_populates="roles",
        lazy="selectin",
    )


class Permission(db.Model):
    __tablename__ = "permissions"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column("permission_name", db.String(100), nullable=False, unique=True, index=True)
    description = db.Column(db.Text, nullable=True)

    roles = db.relationship(
        "Role",
        secondary="role_permissions",
        back_populates="permissions",
        lazy="selectin",
    )


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    target = db.Column(db.String(255), nullable=False, index=True)
    scan_mode = db.Column(db.String(16), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=True, default="queued", server_default="queued")
    risk_score = db.Column(db.Numeric(5, 2), nullable=True)
    overall_risk = db.Column(db.String(16), nullable=True, index=True)
    confidence_score = db.Column(db.Numeric(5, 2), nullable=True)
    results_json = db.Column("result_json", JSON, nullable=False)
    created_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp())
    completed_at = db.Column(db.DateTime, nullable=True)

    user = db.relationship("User", back_populates="scans", lazy="selectin")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "target": self.target,
            "scan_mode": self.scan_mode,
            "status": self.status,
            "risk_score": float(self.risk_score) if self.risk_score is not None else None,
            "overall_risk": self.overall_risk,
            "confidence_score": float(self.confidence_score) if self.confidence_score is not None else None,
            "results": self.results_json,
            "created_at": to_iso_utc(self.created_at),
            "completed_at": to_iso_utc(self.completed_at),
        }


class Finding(db.Model):
    __tablename__ = "findings"

    id = db.Column(db.String(24), primary_key=True)
    # Recon findings belong to a scan. Pentest findings belong to a job and have no scan_id,
    # so recon rescans and dashboard counts never touch them.
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    job_id = db.Column(db.Integer, db.ForeignKey("pentest_jobs.id", ondelete="CASCADE"), nullable=True, index=True)

    tool = db.Column(db.String(32), nullable=True)
    cve_id = db.Column(db.String(32), nullable=True, index=True)
    cvss = db.Column(db.Numeric(3, 1), nullable=True)
    evidence = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    verification_status = db.Column(db.String(16), nullable=True, index=True)
    dedup_key = db.Column(db.String(64), nullable=True, index=True)

    severity = db.Column(db.String(16), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    category = db.Column(db.String(64), nullable=True, index=True)
    status = db.Column(db.String(32), nullable=False, default="open", server_default="open", index=True)

    asset_name = db.Column(db.String(255), nullable=True, index=True)
    asset_type = db.Column(db.String(32), nullable=True)

    discovered_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp(), index=True)
    updated_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp(), onupdate=db.func.current_timestamp())

    scan = db.relationship("Scan", lazy="joined")

    def to_api_dict(self) -> dict:
        asset_name = self.asset_name or ""
        asset_type = self.asset_type or "domain"
        return {
            "id": str(self.id),
            "severity": (self.severity or "").lower(),
            "title": self.title,
            "description": self.description or "",
            "category": self.category or "reconnaissance",
            "cvss": float(self.cvss) if self.cvss is not None else None,
            "cve": self.cve_id,
            "tool": self.tool,
            "verificationStatus": self.verification_status,
            "asset": {"id": None, "name": asset_name, "type": asset_type},
            "scan": {"id": str(self.scan_id), "timestamp": to_iso_utc(self.discovered_at)},
            "status": self.status or "open",
            "discoveredAt": to_iso_utc(self.discovered_at),
            "updatedAt": to_iso_utc(self.updated_at) or to_iso_utc(self.discovered_at),
            "assignedTo": None,
            "proof": {"evidence": self.evidence} if self.evidence else {},
            "remediation": {"description": self.remediation} if self.remediation else {},
        }


VERIFICATION_STATUSES = ("potential", "confirmed", "false_positive")


class DomainVerification(db.Model):
    """Proof that a user controls a domain. Required before any active pentest."""

    __tablename__ = "domain_verifications"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    domain = db.Column(db.String(255), nullable=False, index=True)
    token = db.Column(db.String(128), nullable=False)
    method = db.Column(db.String(8), nullable=True)
    proof = db.Column(db.Text, nullable=True)
    verified_at = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp())


class PentestJob(db.Model):
    __tablename__ = "pentest_jobs"

    id = db.Column(db.Integer, primary_key=True)
    mode = db.Column(db.String(16), nullable=False)
    source_scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    target = db.Column(db.String(255), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, default="queued", server_default="queued", index=True)
    progress = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text("0"))
    started_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    scope = db.Column(JSON, nullable=True)
    authorization_ref = db.Column(db.String(255), nullable=True)
    domain_verification_id = db.Column(
        db.Integer, db.ForeignKey("domain_verifications.id", ondelete="SET NULL"), nullable=True
    )
    timeout_seconds = db.Column(db.Integer, nullable=False, default=3600, server_default="3600")
    error = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp())
    started_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = db.Column(db.String(255), nullable=False)
    target = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime, nullable=True, server_default=db.func.current_timestamp(), index=True)

    user = db.relationship("User", lazy="joined")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "target": self.target,
            "ip_address": self.ip_address,
            "created_at": to_iso_utc(self.created_at),
        }
