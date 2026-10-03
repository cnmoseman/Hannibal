"""Shared APIRouter for the OSINT API package.

OSINT route submodules import `router` from here and register their paths on it;
`__init__` re-exports it. Kept standalone so submodules never import the package
`__init__` (which imports them) — avoiding a circular import."""
from fastapi import APIRouter

router = APIRouter(prefix="/api/osint", tags=["osint"])
