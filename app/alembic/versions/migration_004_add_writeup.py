"""
Alembic migration: add writeup_md column to generated_machines.
Safe to re-run — checks if column exists before adding.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = '004_add_writeup'
down_revision = '003_v3_schema'
branch_labels = None
depends_on = None


def _column_exists(table_name: str, column_name: str) -> bool:
    bind = op.get_bind()
    inspector = inspect(bind)
    return column_name in [col['name'] for col in inspector.get_columns(table_name)]


def upgrade() -> None:
    if not _column_exists('generated_machines', 'writeup_md'):
        op.add_column(
            'generated_machines',
            sa.Column('writeup_md', sa.Text(), nullable=True),
        )


def downgrade() -> None:
    if _column_exists('generated_machines', 'writeup_md'):
        op.drop_column('generated_machines', 'writeup_md')
