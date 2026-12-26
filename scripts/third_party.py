"""Generate THIRD_PARTY.txt from the locked registry and pinned Rust docs.
Run from the project root after cargo fetch --locked, with rust-docs installed.
"""
import hashlib
import json
import subprocess
import tarfile
import tomllib
from html.parser import HTMLParser
from pathlib import Path


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def handle_endtag(self, tag):
        if tag in {"li", "p", "h1", "h2", "h3", "pre", "br"}:
            self.parts.append("\n")


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    rust = Path("RELEASE_RUSTC").read_text().strip()
    if command("rustc", "--version").split()[1] != rust:
        raise SystemExit("Use the pinned release toolchain")
    packages = json.loads(command("cargo", "metadata", "--locked", "--offline", "--format-version", "1"))
    print("HERCULES third-party notices")
    print("Includes development and target-specific packages from Cargo.lock.")
    print("For alternative licenses, the selected license text is included below.")
    print("The Unicode notice also covers the generated character tables (Unicode 16.0).")
    print("Copyright © 1991-2024 Unicode, Inc.")
    locked = tomllib.loads(Path("Cargo.lock").read_text())
    sums = {(p["name"], p["version"]): p["checksum"] for p in locked["package"] if "source" in p}
    print("Rust toolchain", rust)
    print("Dependency checksums SHA256", hashlib.sha256("".join(sorted(sums.values())).encode()).hexdigest())
    groups = {}
    for package in sorted(packages["packages"], key=lambda p: (p["name"], p["version"])):
        if not package["source"]:
            continue
        folder = Path(package["manifest_path"]).parent
        name = folder.name
        cache = folder.parents[2] / "cache" / folder.parent.name / (name + ".crate")
        if hashlib.sha256(cache.read_bytes()).hexdigest() != sums.pop((package["name"], package["version"])):
            raise ValueError("Archive checksum mismatch: " + name)
        with tarfile.open(cache) as archive:
            files = {m.name: m for m in archive if m.isfile()}
            paths = ["LICENSE-MIT"] if name + "/LICENSE-MIT" in files else ["LICENSE"]
            if "Unicode-3.0" in package["license"]:
                paths.append("LICENSE-UNICODE")
            for path in paths:
                data = archive.extractfile(files[name + "/" + path]).read().decode()
                groups.setdefault(data.strip(), []).append(name + " / " + path)
        print(name, package["license"])
    if sums:
        raise ValueError("Incomplete dependency inventory")
    for body, names in groups.items():
        print("\n---\n" + "\n".join(names) + "\n\n" + body)
    docs = Path(command("rustc", "--print", "sysroot")) / "share/doc/rust"
    parser = Text()
    parser.feed((docs / "COPYRIGHT-library.html").read_text())
    print("\n---\nRust standard library", rust)
    print("".join(parser.parts))
    for license_name in ["MIT", "Apache-2.0"]:
        print((docs / "licenses" / (license_name + ".txt")).read_text())


if __name__ == "__main__":
    import contextlib
    import io
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        main()
    print("\n".join(line.rstrip() for line in output.getvalue().splitlines()).strip())
