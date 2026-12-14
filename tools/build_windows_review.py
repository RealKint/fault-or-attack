"""Package the loopback-only review app from a fresh, allowlisted Windows build."""
from __future__ import annotations

import argparse
from hashlib import sha256
from importlib.metadata import distribution
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ("p-101.csv","p-202.csv","p-303.csv","simulated-trip.csv","site.json")
ASSETS = ("console.html","console.js","console.css","equipment.js","lab.js","handoff.js","finder.js",
          "traces.js","intake.html","intake.js","intake.css")


def inputs():
    for name in SAMPLES:
        yield Path("data","demo-site",name)
    for name in ASSETS:
        yield Path("fault_or_attack","admin",name)
    yield Path("reports","hai-review.html")


def build(target: Path) -> None:
    if sys.platform != "win32" or platform.machine().upper() not in ("AMD64","X86_64"):
        raise RuntimeError("Run this build on 64-bit Windows")
    if target.exists() or target.suffix.lower() != ".zip":
        raise ValueError("Choose a new ZIP filename")
    installer = distribution("PyInstaller")
    notice = next(p.locate() for p in installer.files if p.name == "COPYING.txt")
    with tempfile.TemporaryDirectory(prefix="foa-review-") as work:
        tmp = Path(work).resolve()
        out = tmp / "dist"
        cmd = [sys.executable, "-m", "PyInstaller", "--onedir", "--console", "--noupx",
               "--name", "Start review", "--distpath", str(out), "--workpath", str(tmp / "build"),
               "--specpath", str(tmp), "--log-level", "WARN"]
        for path in inputs():
            cmd.extend(["--add-data", f"{ROOT/path}:{path.parent}"])
        subprocess.run([*cmd,str(ROOT/"review_app.py")],cwd=ROOT,check=True)
        program = out / "Start review"
        if not (program / "Start review.exe").is_file():
            raise RuntimeError("Missing launcher")
        contents = {p.relative_to(program).as_posix():p for p in program.rglob("*") if p.is_file()}
        for path in inputs():
            packed = contents["_internal/" + path.as_posix()]
            if packed.read_bytes() != (ROOT/path).read_bytes():
                raise RuntimeError(f"Packaging changed {path}")
        contents.update({
            "Start here.txt":ROOT/"docs"/"Start here.txt",
            "Licences/Project.txt":ROOT/"LICENSE",
            "Licences/HAI.md":ROOT/"data"/"hai"/"README.md",
            "Licences/Python.txt":Path(sys.base_prefix)/"LICENSE.txt",
            "Licences/PyInstaller.txt":notice,
        })
        for name in SAMPLES:
            contents[f"Recordings/{name}"] = ROOT/"data"/"demo-site"/name
        if any(key.lower().endswith((".jsonl",".env",".log",".pem",".key")) for key in contents):
            raise ValueError("Unexpected file in the kit")
        archive = tmp / "review.zip"
        folder = "Fault or Attack/"
        with ZipFile(archive,"w",compression=ZIP_DEFLATED,compresslevel=8) as z:
            checksums=[]
            for name, path in sorted(contents.items()):
                raw=path.read_bytes()
                checksums.append(f"{sha256(raw).hexdigest()}  {name}\n")
                z.writestr(folder+name,raw)
            z.writestr(folder+"SHA256SUMS.txt","".join(checksums))
        with ZipFile(archive) as z:
            if z.testzip() is not None:
                raise RuntimeError("ZIP check failed")
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as final:
            final.write(archive.read_bytes())
        print(f"{target} ({len(contents)+1} files)")
        print(f"SHA-256 {sha256(target.read_bytes()).hexdigest()}")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path,help="New ZIP to write")
    build(parser.parse_args().output.resolve())
