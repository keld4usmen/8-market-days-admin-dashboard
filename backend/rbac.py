from types import MappingProxyType
from typing import Mapping

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from database import get_db
from models import AdminUser

SUPER_ADMIN = "Super Admin"
ADMIN = "Admin"
MODERATOR = "Moderator"
VIEWER = "Viewer"
LEGACY_MODERATOR_ROLE = "Product Reviewer"

CANONICAL_ROLES = (SUPER_ADMIN, ADMIN, MODERATOR, VIEWER)

VIEW_AUDIT_RECORDS = "view_audit_records"
APPROVE_REJECT_PRODUCTS = "approve_reject_products"
UPLOAD_REPLACE_PRODUCT_IMAGES = "upload_replace_product_images"
MANAGE_ADMINISTRATORS = "manage_administrators"

ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    SUPER_ADMIN: frozenset({
        VIEW_AUDIT_RECORDS,
        APPROVE_REJECT_PRODUCTS,
        UPLOAD_REPLACE_PRODUCT_IMAGES,
        MANAGE_ADMINISTRATORS,
    }),
    ADMIN: frozenset({
        VIEW_AUDIT_RECORDS,
        APPROVE_REJECT_PRODUCTS,
        UPLOAD_REPLACE_PRODUCT_IMAGES,
    }),
    MODERATOR: frozenset({
        APPROVE_REJECT_PRODUCTS,
        UPLOAD_REPLACE_PRODUCT_IMAGES,
    }),
    VIEWER: frozenset(),
})

_ROLE_LOOKUP = MappingProxyType({
    role.casefold(): role for role in CANONICAL_ROLES
})
_ALL_PERMISSIONS = frozenset(
    permission
    for permissions in ROLE_PERMISSIONS.values()
    for permission in permissions
)


def normalize_role(role: object) -> str | None:
    if not isinstance(role, str):
        return None

    normalized = role.strip().casefold()
    if normalized == LEGACY_MODERATOR_ROLE.casefold():
        return MODERATOR
    return _ROLE_LOOKUP.get(normalized)


def has_permission(role: object, permission: str) -> bool:
    normalized_role = normalize_role(role)
    return (
        normalized_role is not None
        and permission in ROLE_PERMISSIONS[normalized_role]
    )


def _get_authenticated_admin(
    request: Request,
    db: Session = Depends(get_db),
) -> AdminUser:
    admin = getattr(request.state, "admin", None)
    if admin is not None:
        return admin

    from auth import get_current_admin

    return get_current_admin(request, db)


def require_permission(permission: str):
    if permission not in _ALL_PERMISSIONS:
        raise ValueError(f"Unknown administrator permission: {permission}")

    def check_permission(
        admin: AdminUser = Depends(_get_authenticated_admin),
    ) -> AdminUser:
        if not has_permission(admin.role, permission):
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to perform this action.",
            )
        return admin

    return check_permission


require_audit_view = require_permission(VIEW_AUDIT_RECORDS)
require_product_decisions = require_permission(APPROVE_REJECT_PRODUCTS)
require_product_image_management = require_permission(
    UPLOAD_REPLACE_PRODUCT_IMAGES
)
require_admin_management = require_permission(MANAGE_ADMINISTRATORS)
