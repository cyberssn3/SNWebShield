"""Badge: one new table, `website_badges` (website, random id, on/off, times). Off by default; nothing else changes.

Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0040_website_badges"
down_revision = "0039_scan_login_cookies"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "website_badges",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("website_id", sa.Integer, sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("slug", sa.String(32), nullable=False, unique=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
