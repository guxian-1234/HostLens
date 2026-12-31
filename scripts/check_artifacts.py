"""Verify a release against this checkout without extracting or executing the archives."""
from configparser import ConfigParser
from email.parser import BytesParser
from hashlib import sha256
from pathlib import Path
import re
import sys
import zipfile

if __package__:
    from .verify_repo import ROOT, __version__, contents, public_paths, require
else:
    from verify_repo import ROOT, __version__, contents, public_paths, require


def expected_names(version):
    return (f"HostLens-{version}.zip", f"HostLens-Demo-{version}.html",
            f"hostlens_monitor-{version}-py3-none-any.whl")


def verify_files(folder, version):
    names = expected_names(version)
    manifest = folder / "SHA256SUMS.txt"
    require(not folder.is_symlink() and {p.name for p in folder.iterdir()} == {*names, manifest.name},
            "Unexpected files or release version")
    for p in folder.iterdir():
        require(p.is_file() and not p.is_symlink(), "Only regular release files are allowed")
    lines = manifest.read_text(encoding="ascii").splitlines()
    require(len(lines) == 3, "Expected three checksums")
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        require(name in names and name not in seen, "Unexpected or duplicate file name")
        require(re.fullmatch("[0-9a-f]{64}", digest) and sha256((folder / name).read_bytes()).hexdigest() == digest,
                f"Checksum failed for {name}")
        seen.add(name)
    return tuple(folder / name for name in names)


def check_members(archive, files):
    # Compare logical contents, independent of ZIP timestamps or compression settings.
    entries = archive.infolist()
    require(len(entries) == len(files) and set(archive.namelist()) == set(files),
            "Archive does not match its public file list")
    for entry in entries:
        kind = (entry.external_attr >> 16) & 0o170000
        require(kind in (0, 0o100000) and not entry.is_dir(), "Unexpected archive member type")
        wanted = files[entry.filename]
        if wanted is None:
            require(entry.file_size <= 512 * 1024, "Oversized wheel metadata")
            continue
        require(entry.file_size == len(wanted) and archive.read(entry) == wanted,
                f"Release bytes differ from checkout for {entry.filename}")


def check(folder, base=ROOT, version=__version__):
    source, demo, wheel = verify_files(folder, version)
    canonical = {name: contents(base / name) for name in public_paths(base)}
    require(demo.read_bytes() == canonical["HostLens-Demo.html"], "Offline demo differs from checkout")
    with zipfile.ZipFile(source) as archive:
        check_members(archive, {"HostLens/" + name: data for name, data in canonical.items()})
    info = f"hostlens_monitor-{version}.dist-info/"
    payload = {name: data for name, data in canonical.items() if name.startswith("hostlens/")}
    payload[info + "licenses/LICENSE"] = canonical["LICENSE"]
    for name in ("METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"):
        payload[info + name] = None
    with zipfile.ZipFile(wheel) as archive:
        check_members(archive, payload)
        meta = BytesParser().parsebytes(archive.read(info + "METADATA"))
        require(meta.get_all("Name") == ["hostlens-monitor"] and meta.get_all("Version") == [version],
                "Wheel metadata mismatch")
        cfg = ConfigParser(interpolation=None)
        cfg.read_string(archive.read(info + "entry_points.txt").decode("utf-8"))
        require(cfg.sections() == ["console_scripts"] and dict(cfg["console_scripts"]) ==
                {"hostlens": "hostlens.cli:main"}, "Unexpected console entry point")
        require(archive.testzip() is None, "Corrupt wheel member")
    for p in source, demo, wheel:
        print(f"OK  {p.name}")


if __name__ == "__main__":
    check(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("dist"))
