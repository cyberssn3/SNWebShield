"""Deep web app scan: one new table, `deep_scan_consents` (who agreed, to which exact text, for which scan).

Nothing else changes: `scans.scan_type` is free text, so the new type "deep" needs no change to existing rows or tables.
Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0038_deep_scan_consent"
down_revision = "0037_account_deletion"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "deep_scan_consents",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(36), sa.ForeignKey("scans.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("website_id", sa.Integer, sa.ForeignKey("websites.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("consent_version", sa.String(20), nullable=False),
        sa.Column("consent_text_sha256", sa.String(64), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_deep_scan_consents_website_id", "deep_scan_consents", ["website_id"])
    op.create_index("ix_deep_scan_consents_account_id", "deep_scan_consents", ["account_id"])


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
