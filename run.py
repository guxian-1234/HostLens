"""Launch in the source directory, preserving the 1.x workspace convention."""
from pathlib import Path
from hostlens.cli import main

if __name__ == "__main__":
    raise SystemExit(main(source=Path(__file__).resolve().parent))
