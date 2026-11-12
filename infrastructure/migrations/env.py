"""Alembic environment. The database URL comes from KYBERLIFT_DATABASE_URL or the config passed in."""

import os

from alembic import context
from kyberlift.api.models import Base
from sqlalchemy import create_engine

config = context.config
target_metadata = Base.metadata
url = config.get_main_option("sqlalchemy.url") or os.environ.get("KYBERLIFT_DATABASE_URL", "sqlite:///./kyberlift.db")

if context.is_offline_mode():
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata, render_as_batch=url.startswith("sqlite")
        )
        with context.begin_transaction():
            context.run_migrations()
