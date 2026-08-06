"""Enable `python -m src.doctor` as an alias for the hannibal-doctor CLI."""
import sys

from src.doctor.cli import main

if __name__ == "__main__":
    sys.exit(main())
