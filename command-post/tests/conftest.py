"""Put the prototype root on sys.path so ``import core`` works no matter where
pytest is invoked from (repo root, prototype dir, or an IDE runner)."""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
