"""Shared APIRouter for the active-funnel API package.

Route submodules import `router` from here and register their paths on it;
`__init__` re-exports it. Kept standalone so submodules never import the package
`__init__` (which imports them) — avoiding a circular import."""
from fastapi import APIRouter

router = APIRouter(prefix="/api/active-funnel", tags=["active-funnel"])
