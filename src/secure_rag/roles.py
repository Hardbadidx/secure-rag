"""Role model (THREAT_MODEL §2).

Every role reads the all-staff collection plus its own collection. There is no
hierarchy and no admin role. ACLs are derived from a document's collection.
"""

from __future__ import annotations

ROLES: tuple[str, ...] = ("all-staff", "hr", "finance", "eng")
COLLECTIONS: tuple[str, ...] = ("all-staff", "hr", "finance", "eng")
PUBLIC_COLLECTION = "all-staff"


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise ValueError(f"unknown role: {role!r}")
    return role


def allowed_collections(role: str) -> frozenset[str]:
    validate_role(role)
    return frozenset({PUBLIC_COLLECTION, role})


def acl_for_collection(collection: str) -> tuple[str, ...]:
    if collection not in COLLECTIONS:
        raise ValueError(f"unknown collection: {collection!r}")
    if collection == PUBLIC_COLLECTION:
        return ROLES
    return (collection,)


def can_access(role: str, collection: str) -> bool:
    return collection in allowed_collections(role)
