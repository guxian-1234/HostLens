"""Build release assets from a fresh copy of approved files. No upload or signing."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import zipfile

from verify_repo import ROOT, __version__, contents, require, verify
from check_artifacts import check


def source_zip(folder, names, archive):
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name in names:
            info = zipfile.ZipInfo("HostLens/" + name, date_time=(2026, 12, 31, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            out.writestr(info, (folder / name).read_bytes(), compresslevel=9)


def build():
    names = verify()
    output = ROOT / "dist"
    require(not output.is_symlink() and output.resolve() == output, "Invalid distribution directory")
    require(not output.exists() or not list(output.iterdir()), "Move previous dist files before rebuilding")
    with TemporaryDirectory(prefix="hostlens-build-") as tmp:
        project, artifacts = Path(tmp) / "project", Path(tmp) / "artifacts"
        artifacts.mkdir()
        for name in names:
            p = project / name
            p.parent.mkdir(exist_ok=True, parents=True)
            p.write_bytes(contents(ROOT / name))
        source_zip(project, names, artifacts / f"HostLens-{__version__}.zip")
        shutil.copyfile(project / "HostLens-Demo.html", artifacts / f"HostLens-Demo-{__version__}.html")
        env = dict(os.environ, SOURCE_DATE_EPOCH="1798675200", PYTHONHASHSEED="0", PIP_NO_INDEX="1")
        subprocess.run([sys.executable, "-m", "pip", "--disable-pip-version-check", "wheel",
                        "--no-deps", "--no-index", "--no-build-isolation", "--wheel-dir", str(artifacts), "."],
                       check=True, cwd=project, env=env)
        wheels = list(artifacts.glob("*.whl"))
        require(len(wheels) == 1, "Expected one wheel")
        with zipfile.ZipFile(wheels[0]) as wheel:
            payload = {p for p in wheel.namelist() if ".dist-info/" not in p}
            require(payload == {p for p in names if p.startswith("hostlens/")}, "Unexpected wheel payload")
        checks = "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                         for p in sorted(artifacts.iterdir()))
        (artifacts / "SHA256SUMS.txt").write_bytes(checks.encode("ascii"))
        check(artifacts)
        output.mkdir(exist_ok=True)
        for p in artifacts.iterdir():
            with (output / p.name).open("xb") as stream:
                stream.write(p.read_bytes())
        print(checks)


if __name__ == "__main__":
    build()
