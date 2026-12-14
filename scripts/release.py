# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Jeremiah Ticket and the Hermod contributors
"""Prepares a stable release of the Hermod server on dev, as one commit, ready to bring main up to:

    python scripts/release.py 0.1.0
    python scripts/release.py 0.1.0 --date 2026-12-20

On dev, CHANGELOG.md's newest notes are under "## [<next version>] Unreleased". The release turns
that heading into "## [<version>] <date>", so main, which holds only releases, never says
Unreleased, and sets the version in [workspace.package] in Cargo.toml, which every crate inherits,
and in Cargo.lock, in the same commit. Then bring main up to dev, and once CI has published the
release, start the next version's notes on dev:

    python scripts/release.py --next

The version is set with `cargo set-version` (cargo-edit) when it's installed, or else with tomlkit
(pip install tomlkit), which keeps Cargo.toml's comments and layout; Cargo.lock follows with
`cargo update --workspace`. As Hermod for Android's tools/release.py.
"""
import argparse
import datetime
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
CARGO = ROOT / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
CHANGELOG = ROOT / "CHANGELOG.md"
# Whether this script tags the release itself. Here CI's release job makes the tag when it publishes.
TAG = None
# The heading of the notes not released yet, on dev: "## [0.1.1] Unreleased", or "## [Unreleased]".
UNRELEASED = r"^## \[(?:\d+\.\d+\.\d+\] Unreleased|Unreleased\])[ \t]*\n"


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


def run(*args):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def git(*args):
    return run("git", *args)


def read(path):
    """A file's text with \\n line endings, and the line ending to write it back with."""
    text = path.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in text else "\n"
    return text.replace("\r\n", "\n"), newline


def write(path, text, newline):
    path.write_bytes(text.replace("\n", newline).encode("utf-8"))


def version_tuple(version):
    return tuple(int(part) for part in version.split("."))


def next_patch(version):
    parts = version.split(".")
    return ".".join(parts[:-1] + [str(int(parts[-1]) + 1)])


def current_version():
    try:
        return tomllib.loads(read(CARGO)[0])["workspace"]["package"]["version"]
    except KeyError:
        fail("Cargo.toml has no version in [workspace.package].")


def has_set_version():
    if not shutil.which("cargo"):
        return False
    return subprocess.run(["cargo", "set-version", "--help"], cwd=ROOT, capture_output=True).returncode == 0


def set_version(version):
    """Sets [workspace.package]'s version in Cargo.toml, and the workspace's crates in Cargo.lock."""
    if not shutil.which("cargo"):
        fail("cargo isn't on the PATH; it's needed to update Cargo.lock.")
    if has_set_version():
        run("cargo", "set-version", "--workspace", version)
    else:
        try:
            import tomlkit
        except ImportError:
            fail("Setting the version needs cargo-edit (cargo install cargo-edit) or tomlkit (pip install tomlkit).")
        text, newline = read(CARGO)
        doc = tomlkit.parse(text)
        doc["workspace"]["package"]["version"] = version
        write(CARGO, tomlkit.dumps(doc), newline)
    # Only the workspace's own crates; every dependency stays as it's locked.
    try:
        run("cargo", "update", "--workspace", "--offline")
    except subprocess.CalledProcessError:
        run("cargo", "update", "--workspace")
    if current_version() != version:
        fail(f"Cargo.toml's version didn't change to {version}.")


def require_clean():
    # Changes to tracked files only: build output and scratch files don't count.
    if git("status", "--porcelain", "--untracked-files=no"):
        fail("There are uncommitted changes; commit them first.")


def released(version):
    """Whether v<version> is tagged here or on origin."""
    tag = f"v{version}"
    if git("tag", "--list", tag):
        return True
    try:
        return bool(git("ls-remote", "--tags", "origin", f"refs/tags/{tag}"))
    except subprocess.CalledProcessError:
        fail(f"Couldn't ask origin whether {tag} is released; check the connection and try again.")


def start_next():
    """After a release, starts the next version's notes on dev, under "## [<next patch>] Unreleased"."""
    require_clean()
    upcoming = next_patch(current_version())
    changelog, changelog_nl = read(CHANGELOG)
    if re.search(UNRELEASED, changelog, re.M):
        fail("CHANGELOG.md already has a section for unreleased notes.")
    first = re.search(r"^## \[", changelog, re.M)
    if not first:
        fail("CHANGELOG.md has no version sections.")
    changelog = changelog[:first.start()] + f"## [{upcoming}] Unreleased\n\n" + changelog[first.start():]
    write(CHANGELOG, changelog, changelog_nl)
    git("add", str(CHANGELOG))
    git("commit", "-q", "-m", f"docs: start the changelog for {upcoming}")
    print(f'Committed "## [{upcoming}] Unreleased" at the top of CHANGELOG.md. Push it to dev when ready.')


def release(version, date):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        fail(f"{version} isn't a version like 0.1.0.")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        fail(f"{date} isn't a date like 2026-12-20.")
    require_clean()
    if released(version):
        fail(f"v{version} is already released.")
    current = current_version()
    if version_tuple(version) < version_tuple(current):
        fail(f"{version} is older than the current version, {current}.")

    changelog, changelog_nl = read(CHANGELOG)
    if re.search(rf"^## \[{re.escape(version)}\] (?!Unreleased)", changelog, re.M):
        fail(f"CHANGELOG.md already has a section for {version}.")
    m = re.search(UNRELEASED + r"(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if not m:
        fail('CHANGELOG.md has no section for unreleased notes, "## [<version>] Unreleased".')
    notes = m.group(1).strip()
    if not notes:
        fail("CHANGELOG.md's unreleased section is empty, so there's nothing to release.")
    rest = changelog[m.end():]
    changelog = changelog[:m.start()] + f"## [{version}] {date}\n\n" + notes + "\n" + ("\n" + rest if rest else "")

    if version != current:
        set_version(version)
    write(CHANGELOG, changelog, changelog_nl)
    git("add", str(CARGO), str(LOCK), str(CHANGELOG))
    git("commit", "-q", "-m", f"chore(release): v{version}")
    if TAG:
        git("tag", "-a", f"v{version}", "-m", f"{TAG} v{version}")
        print(f"Committed and tagged the release of {version}. Bring main up to dev, then push the tag:")
        print(f"    git push origin v{version}")
        print("and start the next version's notes on dev:")
    else:
        print(f"Committed the release of {version}. Bring main up to dev; once CI has published it,")
        print("start the next version's notes on dev:")
    print("    python scripts/release.py --next")


def main():
    parser = argparse.ArgumentParser(description="Prepare a stable release of the Hermod server.")
    parser.add_argument("version", nargs="?", help="the new version, such as 0.1.0")
    parser.add_argument("--next", action="store_true",
                        help="after a release, start the next version's notes on dev")
    parser.add_argument("--date", default=datetime.date.today().isoformat(),
                        help="the release date for the changelog, YYYY-MM-DD (default: today)")
    args = parser.parse_args()
    if args.next:
        if args.version:
            parser.error("--next takes no version; it starts the next patch's notes")
        start_next()
    elif args.version:
        release(args.version, args.date)
    else:
        parser.error("give the version to release, such as 0.1.0, or --next")


if __name__ == "__main__":
    main()
