"""add_refresh_token_replaced_by

Revision ID: a7f3c2e1b9d4
Revises: 9f0940493a9b

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a7f3c2e1b9d4"
down_revision: Union[str, None] = "9f0940493a9b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "refresh_token",
        sa.Column("replaced_by", sa.String(length=64), nullable=True),
    )
    op.create_foreign_key(
        "fk_refresh_token_replaced_by",
        "refresh_token",
        "refresh_token",
        ["replaced_by"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_refresh_token_replaced_by", "refresh_token", type_="foreignkey")
    op.drop_column("refresh_token", "replaced_by")
