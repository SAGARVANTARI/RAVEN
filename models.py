
from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from extensions import db


class User(UserMixin, db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    username = db.Column(
        db.String(50),
        unique=True,
        nullable=False
    )

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    is_admin = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )

    def set_password(self, password):

        self.password_hash = generate_password_hash(password)

    def check_password(self, password):

        return check_password_hash(
            self.password_hash,
            password
        )

class Scan(db.Model):

    __tablename__ = "scan"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    target = db.Column(
        db.String(100),
        nullable=False
    )

    status = db.Column(
        db.String(30),
        default="Completed"
    )

    open_ports_count = db.Column(
        db.Integer,
        default=0
    )

    results_json = db.Column(
        db.Text,
        nullable=False
    )

    observations_json = db.Column(
        db.Text,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )
class VulnerabilityFinding(db.Model):

    __tablename__ = "vulnerability_finding"

    id = db.Column(db.Integer, primary_key=True)

    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scan.id"),
        nullable=False
    )

    cve_id = db.Column(db.String(30), nullable=False)

    product = db.Column(db.String(150))

    version = db.Column(db.String(100))

    port = db.Column(db.String(20))

    description = db.Column(db.Text)

    cvss_score = db.Column(db.Float, nullable=True)

    severity = db.Column(db.String(20))

    source_url = db.Column(db.String(300))

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )