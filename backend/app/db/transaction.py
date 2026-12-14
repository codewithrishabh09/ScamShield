from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession


async def commit_with_rollback(
    db: AsyncSession,
) -> None:
    """
    Commit the current transaction.

    If the database rejects the commit, rollback the session so that
    the same AsyncSession can safely be used for subsequent operations.
    The original SQLAlchemy exception is re-raised for the caller.
    """
    try:
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise