"""Logged-in scanning: one new table, `scan_login_cookies` (the owner's session cookie for ONE scan, encrypted, deleted when the scan ends).

Nothing else changes. The feature stays off (LOGGED_IN_SCAN_ENABLED=false) until the lawyer approves the Terms.
Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0039_scan_login_cookies"
down_revision = "0038_deep_scan_consent"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "scan_login_cookies",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(36), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("website_id", sa.Integer, sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="CASCADE"), nullable=False),
        sa.Column("sealed", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_login_cookies_website_id", "scan_login_cookies", ["website_id"])
    op.create_index("ix_scan_login_cookies_account_id", "scan_login_cookies", ["account_id"])
    op.create_index("ix_scan_login_cookies_created_at", "scan_login_cookies", ["created_at"])


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
