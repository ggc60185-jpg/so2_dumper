#!/usr/bin/env python3
"""ADB workflow for so2_dumper: pull, overrides, redump, status and AI context."""

from __future__ import annotations

import argparse
import csv
import re
import subprocess
import sys
import time
from pathlib import Path


PACKAGE = "com.axlebolt.standoff2"
REMOTE_DIRECTORY = "/sdcard/Download/so2dumper"
REMOTE_IMPORT = "/data/local/tmp/so2-overrides-import.csv"
INTERNAL_FILES = f"/data/user/0/{PACKAGE}/files"
INTERNAL_IMPORT = f"{INTERNAL_FILES}/ai-overrides-import.csv"
KINDS = {"type", "field", "property", "event", "method"}
FINGERPRINT = re.compile(r"^so2:[0-9a-f]{24}$")
ALIAS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
HEADER = ["kind", "structural_fingerprint", "alias", "reason"]


class Adb:
    def __init__(self, serial: str | None) -> None:
        self.prefix = ["adb"] + (["-s", serial] if serial else [])

    def run(
        self, *arguments: str, capture: bool = False, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        command = self.prefix + list(arguments)
        try:
            return subprocess.run(
                command,
                check=check,
                text=True,
                stdout=subprocess.PIPE if capture else None,
                stderr=subprocess.PIPE if capture else None,
            )
        except FileNotFoundError as error:
            raise SystemExit("adb was not found in PATH") from error
        except subprocess.CalledProcessError as error:
            detail = (error.stderr or error.stdout or "").strip()
            suffix = f": {detail}" if detail else ""
            raise SystemExit(f"adb command failed ({error.returncode}){suffix}") from error

    def shell(self, *arguments: str, capture: bool = False) -> str:
        result = self.run("shell", *arguments, capture=capture)
        return result.stdout if capture else ""

    def read(self, path: str) -> str:
        result = self.run("shell", "cat", path, capture=True, check=False)
        return result.stdout if result.returncode == 0 else ""

    def root(self, command: str, capture: bool = False) -> str:
        result = self.run("shell", "su", "-c", command, capture=capture)
        return result.stdout if capture else ""


def parse_properties(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def validate_overrides(path: Path) -> int:
    if not path.is_file():
        raise SystemExit(f"missing {path}")
    if path.stat().st_size > 4 * 1024 * 1024:
        raise SystemExit("override CSV exceeds 4 MiB")
    seen: set[tuple[str, str]] = set()
    rows = 0
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != HEADER:
            raise SystemExit("expected CSV header: " + ",".join(HEADER))
        for line, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise SystemExit(f"line {line}: expected exactly four CSV columns")
            kind = row["kind"].strip()
            fingerprint = row["structural_fingerprint"].strip()
            alias = row["alias"].strip()
            reason = row["reason"].strip()
            if kind not in KINDS:
                raise SystemExit(f"line {line}: invalid kind")
            if not FINGERPRINT.fullmatch(fingerprint):
                raise SystemExit(f"line {line}: invalid structural fingerprint")
            if not ALIAS.fullmatch(alias):
                raise SystemExit(f"line {line}: alias must be an ASCII identifier")
            if not reason or len(reason) > 512:
                raise SystemExit(f"line {line}: reason must contain 1..512 characters")
            key = (kind, fingerprint)
            if key in seen:
                raise SystemExit(f"line {line}: duplicate fingerprint")
            seen.add(key)
            rows += 1
    return rows


def package_ids(adb: Adb) -> tuple[int, int]:
    output = adb.root(f"stat -c '%u %g' {INTERNAL_FILES}", capture=True).strip().split()
    if len(output) != 2 or not all(value.isdigit() for value in output):
        raise SystemExit("cannot determine Standoff 2 app uid/gid through root")
    return int(output[0]), int(output[1])


def stage_overrides(adb: Adb, path: Path) -> int:
    rows = validate_overrides(path)
    adb.run("push", str(path), REMOTE_IMPORT)
    uid, gid = package_ids(adb)
    temporary = INTERNAL_IMPORT + ".tmp"
    command = (
        f"cp {REMOTE_IMPORT} {temporary} && chown {uid}:{gid} {temporary} && "
        f"chmod 600 {temporary} && mv {temporary} {INTERNAL_IMPORT}"
    )
    try:
        adb.root(command)
    finally:
        adb.run("shell", "rm", "-f", REMOTE_IMPORT, check=False)
    print(f"staged {rows} override rows for the next game launch")
    return rows


def force_marker(adb: Adb) -> None:
    uid, gid = package_ids(adb)
    marker = f"{INTERNAL_FILES}/so2-force-redump"
    adb.root(f"touch {marker} && chown {uid}:{gid} {marker} && chmod 600 {marker}")


def launch_and_wait(adb: Adb, timeout: int, force: bool = False) -> dict[str, str]:
    if force:
        force_marker(adb)
    before = parse_properties(adb.read(f"{REMOTE_DIRECTORY}/export-status.txt"))
    adb.run("logcat", "-c", check=False)
    adb.run("shell", "am", "force-stop", PACKAGE)
    adb.run("shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = parse_properties(adb.read(f"{REMOTE_DIRECTORY}/export-status.txt"))
        generation = (current.get("pid"), current.get("exported_at_epoch"))
        previous_generation = (before.get("pid"), before.get("exported_at_epoch"))
        if current.get("pid") and generation != previous_generation:
            print("\n".join(f"{key}={value}" for key, value in current.items()))
            if current.get("dump_complete") != "true" or current.get("export_complete") != "true":
                error = adb.read(f"{REMOTE_DIRECTORY}/so2-dump-error.txt")
                if error:
                    print(error.rstrip(), file=sys.stderr)
                raise SystemExit(2)
            return current
        time.sleep(1)
    log = adb.run("logcat", "-d", "-v", "brief", "-s", "so2_dumper:*", capture=True, check=False)
    if log.stdout:
        print(log.stdout.rstrip(), file=sys.stderr)
    raise SystemExit(f"timed out after {timeout}s; unlock the device and launch Standoff 2")


def show_status(adb: Adb) -> None:
    for name in (
        "export-status.txt",
        "so2-dump-info.txt",
        "ai-overrides-status.csv",
        "so2-dump-error.txt",
        "unsupported-build.json",
    ):
        text = adb.read(f"{REMOTE_DIRECTORY}/{name}")
        print(f"== {name} ==")
        print(text.rstrip() if text else "missing")


def pull(adb: Adb, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    adb.run("pull", f"{REMOTE_DIRECTORY}/.", str(destination))
    print(destination.resolve())


def run_query(directory: Path, arguments: list[str]) -> int:
    script = directory / "so2-query.py"
    if not script.is_file():
        raise SystemExit(f"missing {script}; run pull first")
    return subprocess.run(
        [sys.executable, str(script), "--directory", str(directory)] + arguments,
        check=False,
    ).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="ADB serial when more than one device is connected")
    commands = parser.add_subparsers(dest="command", required=True)

    pull_parser = commands.add_parser("pull", help="pull Download/so2dumper from the phone")
    pull_parser.add_argument(
        "--destination", type=Path, default=Path.home() / "Downloads" / "so2dumper"
    )

    apply_parser = commands.add_parser("apply-overrides", help="atomically stage and apply CSV")
    apply_parser.add_argument("csv", type=Path)
    apply_parser.add_argument("--timeout", type=int, default=180)
    apply_parser.add_argument("--no-launch", action="store_true")

    redump_parser = commands.add_parser("redump", help="launch the game and wait for export")
    redump_parser.add_argument("--timeout", type=int, default=180)
    redump_parser.add_argument("--force", action="store_true")

    commands.add_parser("status", help="show device dump and override status")

    find_parser = commands.add_parser("find", help="run local indexed symbol search")
    find_parser.add_argument("query")
    find_parser.add_argument("--directory", type=Path, default=Path.home() / "Downloads" / "so2dumper")
    find_parser.add_argument("--limit", type=int, default=20)

    context_parser = commands.add_parser("context", help="build a compact local AI pack")
    context_parser.add_argument("query")
    context_parser.add_argument("--directory", type=Path, default=Path.home() / "Downloads" / "so2dumper")
    context_parser.add_argument("--depth", type=int, default=2)
    context_parser.add_argument("--budget", type=int, default=1_000_000)
    context_parser.add_argument("--output", default="ai-prompt.json")

    args = parser.parse_args()
    if args.command == "find":
        return run_query(args.directory, ["find", args.query, "--limit", str(args.limit)])
    if args.command == "context":
        return run_query(
            args.directory,
            [
                "context", args.query, "--depth", str(args.depth), "--budget",
                str(args.budget), "--output", args.output,
            ],
        )

    if args.command == "apply-overrides":
        validate_overrides(args.csv)
    adb = Adb(args.serial)
    adb.run("get-state")
    if args.command == "pull":
        pull(adb, args.destination)
    elif args.command == "status":
        show_status(adb)
    elif args.command == "redump":
        launch_and_wait(adb, args.timeout, args.force)
    elif args.command == "apply-overrides":
        stage_overrides(adb, args.csv)
        if not args.no_launch:
            launch_and_wait(adb, args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
