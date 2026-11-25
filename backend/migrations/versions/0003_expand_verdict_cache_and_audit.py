"""Expand the verdict cache and audit while keeping historical audit rows."""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

AUDIT_COLUMNS = (
    sa.Column("project_id", sa.Uuid(), sa.ForeignKey("project.id", ondelete="SET NULL")),
    sa.Column("api_key_id", sa.Uuid(), sa.ForeignKey("api_key.id", ondelete="SET NULL")),
    sa.Column("request_id", sa.String(64)),
    sa.Column("inspection_mode", sa.String(32)),
    sa.Column("file_format", sa.String(32)),
    sa.Column("output_sha256", sa.String(64)),
    sa.Column("parser_version", sa.String(32)),
    sa.Column("clamav_version", sa.String(128)),
    sa.Column("duration_ms", sa.Integer()),
)


def upgrade() -> None:
    op.add_column("file_verdict", sa.Column("inspection_mode", sa.String(32)))
    op.add_column("file_verdict", sa.Column("output_sha256", sa.String(64)))
    op.add_column("file_verdict", sa.Column("expires_at", sa.DateTime(timezone=True)))
    # Existing cache entries cannot prove an output digest; expire them at upgrade.
    op.execute("UPDATE file_verdict SET inspection_mode = 'full', expires_at = now()")
    op.alter_column("file_verdict", "inspection_mode", nullable=False)
    op.alter_column("file_verdict", "expires_at", nullable=False)
    op.drop_constraint("file_verdict_pkey", "file_verdict", type_="primary")
    op.create_primary_key(
        "file_verdict_pkey", "file_verdict", ["sha256", "policy_version", "inspection_mode"]
    )
    for column in AUDIT_COLUMNS:
        op.add_column("file_audit", column)


def downgrade() -> None:
    # Cache rows are disposable and have a different key in the earlier schema.
    op.execute("DELETE FROM file_verdict")
    op.drop_constraint("file_verdict_pkey", "file_verdict", type_="primary")
    op.create_primary_key("file_verdict_pkey", "file_verdict", ["sha256", "policy_version"])
    for name in ("expires_at", "output_sha256", "inspection_mode"):
        op.drop_column("file_verdict", name)
    for column in reversed(AUDIT_COLUMNS):
        op.drop_column("file_audit", column.name)
