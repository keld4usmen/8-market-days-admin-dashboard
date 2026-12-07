import argparse
import json
from dataclasses import asdict, dataclass
from typing import Any, cast

from sqlalchemy import func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from database import SessionLocal
from models import AdminUser
from rbac import (
    CANONICAL_ROLES,
    LEGACY_MODERATOR_ROLE,
    MODERATOR,
    SUPER_ADMIN,
)

LEGACY_ROLE = LEGACY_MODERATOR_ROLE
MIGRATED_ROLE = MODERATOR
APPROVED_ROLES = CANONICAL_ROLES


class MigrationError(RuntimeError):
    pass


@dataclass(frozen=True)
class MigrationReport:
    mode: str
    role_changes: int
    role_counts_before: dict[str, int]
    role_counts_after: dict[str, int]
    total_admins: int
    active_super_admins: int


def _role_counts(db: Session) -> dict[str, int]:
    rows = db.execute(
        select(AdminUser.role, func.count(AdminUser.id)).group_by(
            AdminUser.role
        )
    ).all()
    counts = {role: count for role, count in rows}
    counts.setdefault(LEGACY_ROLE, 0)
    for role in APPROVED_ROLES:
        counts.setdefault(role, 0)
    return dict(sorted(counts.items()))


def _active_super_admin_count(db: Session) -> int:
    return (
        db.scalar(
            select(func.count(AdminUser.id)).where(
                AdminUser.role == SUPER_ADMIN,
                AdminUser.is_active.is_(True),
            )
        )
        or 0
    )


def _project_role_counts(
    role_counts: dict[str, int],
    role_changes: int,
) -> dict[str, int]:
    projected = dict(role_counts)
    projected[LEGACY_ROLE] = projected.get(LEGACY_ROLE, 0) - role_changes
    projected[MIGRATED_ROLE] = projected.get(MIGRATED_ROLE, 0) + role_changes
    return dict(sorted(projected.items()))


def migrate_roles(db: Session, dry_run: bool = True) -> MigrationReport:
    try:
        role_counts_before = _role_counts(db)
        role_changes = role_counts_before.get(LEGACY_ROLE, 0)

        if dry_run:
            active_super_admins = _active_super_admin_count(db)
            total_admins = sum(role_counts_before.values())
            report = MigrationReport(
                mode="dry-run",
                role_changes=role_changes,
                role_counts_before=role_counts_before,
                role_counts_after=_project_role_counts(
                    role_counts_before, role_changes
                ),
                total_admins=total_admins,
                active_super_admins=active_super_admins,
            )
            db.rollback()
            return report

        if _active_super_admin_count(db) < 1:
            raise MigrationError(
                "Migration refused: at least one active Super Admin is required."
            )

        result = cast(
            CursorResult[Any],
            db.execute(
                update(AdminUser)
                .where(AdminUser.role == LEGACY_ROLE)
                .values(
                    role=MIGRATED_ROLE,
                    updated_at=AdminUser.updated_at,
                )
            ),
        )
        role_changes = result.rowcount or 0
        db.commit()
    except Exception:
        db.rollback()
        raise

    role_counts_after = _role_counts(db)
    total_admins = sum(role_counts_after.values())
    return MigrationReport(
        mode="applied",
        role_changes=role_changes,
        role_counts_before=role_counts_before,
        role_counts_after=role_counts_after,
        total_admins=total_admins,
        active_super_admins=_active_super_admin_count(db),
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Report or migrate legacy Product Reviewer roles."
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--dry-run",
        action="store_true",
        help="Report projected role counts without changing the database (default).",
    )
    action.add_argument(
        "--apply",
        action="store_true",
        help="Migrate legacy roles; requires an active Super Admin.",
    )
    args = parser.parse_args()

    db = SessionLocal()
    try:
        report = migrate_roles(db, dry_run=not args.apply)
        print(json.dumps(asdict(report), indent=2))
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
