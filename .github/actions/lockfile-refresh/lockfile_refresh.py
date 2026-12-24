#!/usr/bin/env python3
"""Close security alerts by refreshing lock files inside the ranges already declared.

WHY IT EXISTS
-------------
A lock file keeps the version of a nested package it first wrote down. Updating the parent
replaces the child only when the new parent refuses the old one. Dependabot updates what a
manifest names; a nested package only gets its security job, and that job gives up when the
parent in the lock file still asks for the old major, or when the package is there several
times. So a fix every parent already accepts can wait forever: on 2026-12-23 that was 215 of
the fleet's 254 high and critical alerts, 191 of them one package (tar, under a node-gyp the
lock files had frozen).

WHAT IT DOES, for each lock file
--------------------------------
  1. Ask the advisory database about every version in it. Nothing found: done.
  2. Refresh the packages that have one. Every nested copy moves to the newest version its
     own parent accepts (`yarn up -R`, `uv lock -P`).
  3. What is still open is held by its parent. Refresh the parents too, up to three levels
     up, for as long as each level closes something. This is what moves node-gyp: Yarn itself
     asks for `node-gyp@latest`, and the lock file freezes the answer.
  4. Drop every package whose move was not needed, so the change carries nothing else.

WHAT IT NEVER DOES
------------------
  * Change package.json or pyproject.toml, or write `resolutions`. If a manifest changes,
    the run fails.
  * Work on top of a manifest that overrides a parent (`resolutions`, npm's `overrides`, uv's
    `override-dependencies`). The run fails and names the file. wemove.eu had two such blocks
    in December 2026, while the text this script writes said there were none.
  * Leave a declared range. A new major arrives only when the parent's own range asks for it.
    On the Python side a package stays on its own line as well: 1.x stays 1.x.
  * Take a version published in the last 3 days.
  * Move a package our own manifest names, whether it has the alert or sits above one that
    does. Dependabot updates those, and a repo may have told it not to. A copy of the same
    package inside another one can still move, as long as ours stays where it is.

Every error fails the run. A database that cannot be reached must not read as clean.

This replaces the `pin-override` action (v14.5 to v14.9), which did steps 1 and 2 and then
wrote `resolutions` for the rest. The fleet stopped writing those on 2026-10-05.

Usage: lockfile_refresh.py --paths "frontend backend"

Needs Python 3.12. A Yarn directory needs the repo's own Yarn on PATH (corepack), because the
lock file embeds a hash of the Yarn version. A Python one needs `uv`.
"""
from __future__ import annotations

import argparse
import functools
import json
import os
import re
import subprocess
import time
import tomllib
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import chain
from pathlib import Path

AGE_GATE_DAYS = 3
MAX_LEVELS = 3
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
# The endpoint behind `npm audit` and `yarn npm audit`. It serves GitHub's own advisories.
NPM_ADVISORIES = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"
# https://google.github.io/osv.dev/post-v1-querybatch/ has the same advisories for PyPI.
OSV = "https://api.osv.dev/v1"

Package = tuple[str, str]        # name, version
OURS: Package = ("", "")         # stands for our own manifest among the parents of a package


@dataclass(frozen=True)
class Advisory:
    """What GitHub opens one alert for: an advisory, a package, a range of versions."""

    pkg: str
    ghsa: str
    range: str
    severity: str


Open = dict[Advisory, set[str]]  # what is open, and in which versions of the package


def fail(message: str) -> None:
    """Stop the whole run. The workflow turns red and no pull request is opened."""
    raise SystemExit(f"::error::{message}")


def fetch(url: str, body: dict | None = None) -> dict:
    """GET, or POST when there is a body. Three tries, then the run fails."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    for wait in (2, 10, None):
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                return json.load(reply)
        except (OSError, ValueError) as error:
            if wait is None:
                fail(f"no answer from {url}, which is not the same as clean: {error}")
            time.sleep(wait)


# ------------------------------------------------------------------ versions and severities

def parse(version: str) -> tuple[int, ...]:
    """"1.2.3" -> (1, 2, 3). Empty for a prerelease or anything else that is not plain numbers."""
    parts = version.split(".")
    return tuple(map(int, parts)) if all(p.isdigit() for p in parts) else ()


def line_of(version: str) -> tuple[int, ...]:
    """The line a version belongs to: its major, or its minor below 1.0, where a minor may break."""
    p = parse(version)
    return p[:2] if p[:1] == (0,) else p[:1]


def severity(word: str) -> str:
    word = word.lower().replace("moderate", "medium")
    return word if word in SEVERITIES else "unknown"


def score(open_: Open) -> list[int]:
    """How many are open, worst severity first. The smaller list is better, so closing two low
    ones never pays for opening a critical one."""
    count = Counter(a.severity for a in open_)
    return [count[s] for s in SEVERITIES]


# ------------------------------------------------------------------ the two kinds of lock file

class LockFile:
    """A lock file, its manifest, and the tool that owns them."""

    lock_name = manifest_name = ""
    refusal = ""          # what the tool prints when no version it may take exists; the rest is an error
    refusal_reason = ""   # the same for a person

    def __init__(self, root: Path):
        self.root = root
        self.lock, self.manifest = root / self.lock_name, root / self.manifest_name
        self._lock, self._manifest = self.lock.read_bytes(), self.manifest.read_bytes()
        self.original = self.tree()
        self.why = ""     # why the last attempt was refused
        self._tried: dict[frozenset[str], tuple[bytes, Open | None, str]] = {}

    @classmethod
    def is_in(cls, root: Path) -> bool:
        return (root / cls.lock_name).is_file() and (root / cls.manifest_name).is_file()

    def overrides(self) -> list[str]:
        """The settings in the manifest that force a version past what a parent asks for."""
        raise NotImplementedError

    def tree(self) -> dict[Package, set[Package]]:
        """Every registry package in the lock file, with the packages that require it."""
        raise NotImplementedError

    def audit(self) -> Open:
        """Every known advisory against every version in the lock file, the way GitHub reads it."""
        raise NotImplementedError

    def command(self, names: set[str]) -> list[str]:
        """The command that refreshes `names`; empty when none of them has anywhere to go."""
        raise NotImplementedError

    def attempt(self, names: set[str]) -> Open | None:
        """Refresh `names`, always starting from the original lock file, and leave the result
        on disk. No names means the original. Returns what is still open, or None when the
        tool finds no version it may take or a package our manifest names would move; `why`
        says which. The same names only ever run once."""
        key = frozenset(names)
        if key not in self._tried:
            self.lock.write_bytes(self._lock)
            command = self.command(names) if names else []
            why = "" if not command or self._run(command) else self.refusal_reason
            if not why and ours(self.tree()) != ours(self.original):
                why = f"a refresh would also move the copy {self.manifest_name} names"
            self._tried[key] = (self._lock, None, why) if why else (self.lock.read_bytes(), self.audit(), "")
        lock, open_, self.why = self._tried[key]
        self.lock.write_bytes(lock)
        return open_

    def _run(self, command: list[str]) -> bool:
        env = {
            **os.environ,
            # The fleet's 3-day cooldown. The variable wins over a repo's own .yarnrc.yml,
            # where some set the gate to 0 for their installs.
            "YARN_NPM_MINIMAL_AGE_GATE": f"{AGE_GATE_DAYS}d",
            "YARN_ENABLE_SCRIPTS": "false",
            "YARN_ENABLE_TELEMETRY": "0",
            "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0",
        }
        proc = subprocess.run(command, cwd=self.root, env=env, text=True, capture_output=True)
        said = f"{proc.stdout}\n{proc.stderr}".strip()
        if self.manifest.read_bytes() != self._manifest:
            self.manifest.write_bytes(self._manifest)
            fail(f"{self.manifest}: the refresh changed the manifest, which it must never do")
        if proc.returncode and self.refusal not in said:
            fail(f"{self.lock}: `{' '.join(command)}` failed\n" + "\n".join(said.splitlines()[-15:]))
        return not proc.returncode


class Yarn(LockFile):
    lock_name, manifest_name = "yarn.lock", "package.json"
    refusal = "are quarantined"
    refusal_reason = f"the versions that fit are younger than {AGE_GATE_DAYS} days"

    def overrides(self) -> list[str]:
        manifest = json.loads(self._manifest)
        return [key for key in ("resolutions", "overrides") if manifest.get(key)]

    def tree(self) -> dict[Package, set[Package]]:
        by_key: dict[str, Package] = {}
        needs: list[tuple[Package, str]] = []
        for block in self.lock.read_text().split("\n\n"):
            # A key over 1024 characters is written as `? "key"`, with the colon on its own line.
            head = re.match(r'(?:\? )?"(.+)"\n?:\n', block)
            found = re.search(r'^  resolution: "(@?[^@"]+)@(\w+):', block, re.M)
            if not head or not found:
                continue
            me = (found[1], re.search(r"^  version: (\S+)$", block, re.M)[1])
            if found[2] in ("npm", "patch"):
                by_key.update((key, me) for key in head[1].split(", "))
            deps = re.search(r"^  dependencies:\n((?:    .+\n?)+)", block, re.M)
            for name, wanted in re.findall(r'^    "?([^":]+)"?: "?([^"\n]+)', deps[1] if deps else "", re.M):
                needs.append((OURS if found[2] == "workspace" else me, f"{name}@{wanted}"))
        tree: dict[Package, set[Package]] = {package: set() for package in by_key.values()}
        for parent, key in needs:
            if key in by_key:
                tree[by_key[key]].add(parent)
        return tree

    def audit(self) -> Open:
        """`yarn npm audit` only asks about the copies an install would use. A lock file can hold
        others, and GitHub alerts on those too."""
        open_: Open = {}
        copies = sorted(self.tree())
        while copies:
            # One version per package in each request: the answer does not say which one it means.
            batch = dict(copies)
            copies = [(name, version) for name, version in copies if batch[name] != version]
            for name, rows in fetch(NPM_ADVISORIES, {n: [v] for n, v in batch.items()}).items():
                for row in rows:
                    advisory = Advisory(name, row["url"].rsplit("/", 1)[-1], row["vulnerable_versions"],
                                        severity(row["severity"]))
                    open_.setdefault(advisory, set()).add(batch[name])
        return open_

    def command(self, names: set[str]) -> list[str]:
        # https://yarnpkg.com/cli/up: -R keeps the ranges as they are declared and only moves the
        # lock file; --mode=update-lockfile links nothing and runs no package script.
        return ["yarn", "up", "-R", *sorted(names), "--mode=update-lockfile"]


class Uv(LockFile):
    lock_name, manifest_name = "uv.lock", "pyproject.toml"
    refusal = "No solution found"
    refusal_reason = "the packages around it do not accept a newer version"

    def overrides(self) -> list[str]:
        # `constraint-dependencies` is not one: it narrows what a parent asks for, never widens it.
        settings = tomllib.loads(self._manifest.decode()).get("tool", {}).get("uv", {})
        return ["override-dependencies"] if settings.get("override-dependencies") else []

    def tree(self) -> dict[Package, set[Package]]:
        packages = tomllib.loads(self.lock.read_text())["package"]
        tree: dict[Package, set[Package]] = {
            (p["name"], p["version"]): set() for p in packages if "registry" in p["source"]}
        for p in packages:
            ours = p["source"].keys() & {"virtual", "editable", "directory"}
            me = OURS if ours else (p["name"], p["version"])
            for dep in chain(p.get("dependencies", []), *p.get("optional-dependencies", {}).values(),
                             *p.get("dev-dependencies", {}).values()):
                for name, version in tree:
                    if name == dep["name"] and dep.get("version", version) == version:
                        tree[name, version].add(me)
        return tree

    def audit(self) -> Open:
        open_: Open = {}
        copies = sorted(self.tree())
        queries = [{"package": {"ecosystem": "PyPI", "name": n}, "version": v} for n, v in copies]
        replies = fetch(f"{OSV}/querybatch", {"queries": queries})["results"]
        for (name, version), reply in zip(copies, replies, strict=True):
            if reply.get("next_page_token"):
                fail(f"{name} {version}: more advisories than OSV fits in one answer")
            for row in reply.get("vulns", []):
                if row["id"].startswith("GHSA-"):       # the others repeat these under another name
                    advisory = Advisory(name, row["id"], "", osv_severity(row["id"]))
                    open_.setdefault(advisory, set()).add(version)
        return open_

    def command(self, names: set[str]) -> list[str]:
        # The bound steers this one resolution and is not written to the lock file. uv's own age
        # gate, `exclude-newer`, would be.
        newer = {n: newest(n, versions(self.original, n)[-1]) for n in sorted(names)}
        return ["uv", "lock", *chain(*(("-P", f"{n}<={v}") for n, v in newer.items() if v))] if any(
            newer.values()) else []


@functools.cache
def newest(name: str, installed: str) -> str | None:
    """The newest PyPI release on the installed version's line that is old enough, if it is newer."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=AGE_GATE_DAYS)
    fits = [version for version, files in fetch(f"https://pypi.org/pypi/{name}/json")["releases"].items()
            if parse(version) > parse(installed) and line_of(version) == line_of(installed)
            and files and not any(f["yanked"] for f in files)
            and all(datetime.fromisoformat(f["upload_time_iso_8601"]) <= cutoff for f in files)]
    return max(fits, key=parse, default=None)


@functools.cache
def osv_severity(ghsa: str) -> str:
    return severity(fetch(f"{OSV}/vulns/{ghsa}").get("database_specific", {}).get("severity") or "")


# ------------------------------------------------------------------ the refresh

@dataclass
class Result:
    moved: list[str] = field(default_factory=list)   # lines for the pull request
    left: list[str] = field(default_factory=list)


def refresh(lock: LockFile) -> Result:
    before = lock.attempt(set())
    refused: dict[str, str] = {}
    mine = ours(lock.original)
    names = {a.pkg for a, copies in before.items() if any((a.pkg, v) not in mine for v in copies)}
    if not names:
        return Result(left=left_lines(lock, before, refused))
    names, after = widest(lock, set(), names, refused)
    for _ in range(MAX_LEVELS):
        above = parents(lock, after) - names - refused.keys()
        if not above:
            break
        wider, trial = widest(lock, names, above, refused)
        if score(trial) >= score(after):
            break
        names, after = wider, trial
    if score(after) >= score(before):
        lock.attempt(set())
        return Result(left=left_lines(lock, before, refused))

    # Keep only what was needed. First everything that did not move at all, then one by one.
    lock.attempt(names)
    now = lock.tree()
    idle = {n for n in names if versions(lock.original, n) == versions(now, n)}
    for drop in [idle, *({n} for n in sorted(names - idle))]:
        trial = lock.attempt(names - drop)
        if trial is not None and score(trial) <= score(after):
            names, after = names - drop, trial
    lock.attempt(names)
    return Result(moved_lines(lock, names, before, after), left_lines(lock, after, refused))


def widest(lock: LockFile, names: set[str], more: set[str], refused: dict[str, str]) -> tuple[set[str], Open]:
    """Refresh `names`, which may move together, and as many of `more` as may move with them. One
    that may not stays put and is added to `refused`, with the reason."""
    if lock.attempt(names | more) is not None:
        names = names | more
    else:
        for name in sorted(more):
            if lock.attempt(names | {name}) is None:
                refused[name] = lock.why
            else:
                names = names | {name}
    return names, lock.attempt(names)


def ours(tree: dict[Package, set[Package]]) -> set[Package]:
    """The copies our own manifest names. Dependabot updates those, this job never does."""
    return {package for package, who in tree.items() if OURS in who}


def parents(lock: LockFile, open_: Open) -> set[str]:
    """The packages that hold what is still open, without the ones our own manifest names."""
    tree = lock.tree()
    holders = {name for a, copies in open_.items() for v in copies for name, _ in tree[a.pkg, v]}
    return holders - {name for name, _ in ours(tree)} - {OURS[0]}


def versions(tree: dict[Package, set[Package]], name: str) -> list[str]:
    return sorted((v for n, v in tree if n == name), key=lambda v: (parse(v), v))


# ------------------------------------------------------------------ the pull request text
#
# The daily brief (dependency-policy, scripts/dependabot_brief.py) reads two things here: the
# "- `package` old → new" bullets above "### Left for a human", and that heading, below which
# nothing counts as fixed. Change them together.

def moved_lines(lock: LockFile, names: set[str], before: Open, after: Open) -> list[str]:
    """The packages whose alerts closed, then the parents that had to move for it."""
    now, closed = lock.tree(), {}
    for a in before.keys() - after.keys():
        closed.setdefault(a.pkg, Counter())[a.severity] += 1
    held_by = {p: {parent for (n, _), who in lock.original.items() if n == p for parent, _ in who}
               for p in names | closed.keys()}
    out = []
    for name in [*sorted(closed), *sorted(names - closed.keys())]:
        if name in closed:
            note = "closes " + ", ".join(f"{closed[name][s]} {s}" for s in SEVERITIES if closed[name][s])
        else:
            children = sorted(p for p in held_by if name in held_by[p])
            note = "parent of " + (", ".join(f"`{p}`" for p in children) or "a package above")
        old, new = versions(lock.original, name), versions(now, name)
        out.append(f"- `{name}` {', '.join(old)} → {', '.join(new) or 'gone'} ({note})")
    return out


def left_lines(lock: LockFile, open_: Open, refused: dict[str, str]) -> list[str]:
    """One line per package, severity and reason, worst first."""
    tree, rows = lock.tree(), Counter()
    for a, all_copies in open_.items():
        # The copy our manifest names and one inside another package have different ways out.
        named = {v for v in all_copies if OURS in tree[a.pkg, v]}
        for copies in filter(None, (named, all_copies - named)):
            holders = sorted({h for v in copies for h in tree[a.pkg, v]})
            if copies is named:
                why = f"named in {lock.manifest_name}, so Dependabot updates it"
            elif a.pkg in refused:
                why = refused[a.pkg]
            else:
                why = "required by " + (", ".join(" ".join(h) for h in holders[:3]) or "nothing")
                why += f" and {len(holders) - 3} more" if len(holders) > 3 else ""
            rows[SEVERITIES.index(a.severity), a.pkg, ", ".join(sorted(copies, key=parse)), why] += 1
    return [f"- `{pkg}` {copies} [{SEVERITIES[rank]}] — {why}" + (f" ({count} alerts)" if count > 1 else "")
            for (rank, pkg, copies, why), count in sorted(rows.items())]


def render(results: dict[str, Result]) -> str:
    out = ["Nothing to refresh this time.", ""]
    if any(r.moved for r in results.values()):
        out = ["Only lock files change. Every package below moved to the newest version its own parent already "
               f"accepts, at least {AGE_GATE_DAYS} days old, and a second look at the advisories confirms the "
               "alerts are closed. The manifests are untouched and there are no `resolutions`.", "",
               "**Rollback:** revert the squash commit.", ""]
    for where, result in results.items():
        if result.moved:
            out += [f"### {where}", "", *result.moved, ""]
    out += ["### Left for a human", ""]
    if any(r.left for r in results.values()):
        out += ["This job cannot close these: the parent still asks for the vulnerable version, the fix is a "
                "new major, or the manifest names the package, and then it is Dependabot's to update.", ""]
    else:
        out += ["Nothing.", ""]
    for where, result in results.items():
        if result.left:
            out += [f"**{where}**", "", *result.left, ""]
    return "\n".join(out)


def write(variable: str, text: str) -> None:
    if path := os.environ.get(variable):
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def main() -> None:
    ap = argparse.ArgumentParser(description="Refresh lock files to close security alerts.")
    ap.add_argument("--paths", default=".", help="directories holding a lock file, separated by spaces")
    locks: dict[str, LockFile] = {}
    for path in ap.parse_args().paths.split():
        kinds = [kind for kind in (Yarn, Uv) if kind.is_in(Path(path))]
        if not kinds:
            fail(f"{path}: no yarn.lock with a package.json, no uv.lock with a pyproject.toml")
        for kind in kinds:
            locks[os.path.normpath(os.path.join(path, kind.lock_name))] = kind(Path(path))
    forced = [f"{lock.manifest} has `{key}`" for lock in locks.values() for key in lock.overrides()]
    if forced:
        fail(f"{', '.join(forced)}. That forces a version past what a parent asks for, which dependency-policy "
             "does not allow. Remove it and resolve the lock file again. Nothing was refreshed.")
    body = render({where: refresh(lock) for where, lock in locks.items()})
    print(body)
    write("GITHUB_STEP_SUMMARY", body + "\n")
    write("GITHUB_OUTPUT", f"body<<__BODY__\n{body}\n__BODY__\n")


if __name__ == "__main__":
    main()
