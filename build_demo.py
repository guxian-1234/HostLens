"""Rebuild the public, completely offline demo from the synthetic fixture."""
from pathlib import Path
from hostlens.demo import page, sample

if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "HostLens-Demo.html"
    if target.is_symlink():
        raise SystemExit("Output is a link. Refusing to replace it.")
    target.write_bytes(page())
    print(f"Built {target.name} ({target.stat().st_size:,} bytes)")
