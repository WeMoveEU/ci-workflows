"""Unit tests for lockfile_refresh.py. No network and no package manager:

    uv run --no-project --with pytest pytest test_lockfile_refresh.py -v
"""
import json
from datetime import datetime, timedelta, timezone

import pytest

import lockfile_refresh as lr
from lockfile_refresh import OURS, Advisory


class Fake(lr.LockFile):
    """A lock file in JSON, {name: version}. `moves` says where a refreshed package goes and
    which version of its parent that takes, `vulnerable` which versions have an advisory, and
    `refuses` which packages, alone or together, the tool will not refresh."""

    lock_name, manifest_name, refusal_reason = "fake.lock", "fake.json", "too young"

    def __init__(self, root, lock, requires, moves, vulnerable, refuses=()):
        self.requires, self.moves, self.vulnerable, self.refuses = requires, moves, vulnerable, refuses
        (root / "fake.lock").write_text(json.dumps(lock))
        (root / "fake.json").write_text("{}")
        super().__init__(root)

    def now(self):
        return json.loads(self.lock.read_text())

    def tree(self):
        lock = self.now()
        return {(n, v): {OURS if p == "ours" else (p, lock[p]) for p in self.requires.get(n, ())}
                for n, v in lock.items()}

    def audit(self):
        return {Advisory(n, f"GHSA-{n}-{v}", "", severity): {v}
                for (n, v), severity in self.vulnerable.items() if self.now().get(n) == v}

    def command(self, names):
        return sorted(names)

    def _run(self, names):
        if any(refused <= set(names) for refused in self.refuses):
            return False
        lock = self.now()
        for _ in names:                    # a parent may have to move before its child can
            for name in names:
                version, parent = self.moves.get(name, (lock[name], {}))
                if all(lock[p] == v for p, v in parent.items()):
                    lock[name] = version
        self.lock.write_text(json.dumps(lock))
        return True


# ------------------------------------------------------------------ the refresh

def test_a_clean_lock_file_is_left_alone(tmp_path):
    lock = Fake(tmp_path, {"a": "1"}, {}, {"a": ("2", {})}, {})
    assert lr.refresh(lock) == lr.Result() and lock.now() == {"a": "1"}


def test_only_what_closes_an_alert_moves(tmp_path):
    # b holds nothing back, and c would trade one alert for another.
    lock = Fake(tmp_path, {"a": "1", "b": "1", "c": "1"}, {"a": ["b"], "c": ["b"]},
                {n: ("2", {}) for n in "abc"}, {("a", "1"): "high", ("c", "1"): "high", ("c", "2"): "high"})
    assert lr.refresh(lock) == lr.Result(["- `a` 1 → 2 (closes 1 high)"], ["- `c` 1 [high] — required by b 1"])
    assert lock.now() == {"a": "2", "b": "1", "c": "1"}


def test_the_parent_moves_when_it_holds_the_child_back(tmp_path):
    # tar under node-gyp: 191 alerts across the fleet on 2026-12-23.
    lock = Fake(tmp_path, {"tar": "7", "node-gyp": "12"}, {"tar": ["node-gyp"]},
                {"tar": ("8", {"node-gyp": "13"}), "node-gyp": ("13", {})}, {("tar", "7"): "high"})
    assert lr.refresh(lock) == lr.Result(moved=["- `tar` 7 → 8 (closes 1 high)",
                                                "- `node-gyp` 12 → 13 (parent of `tar`)"])


def test_a_direct_dependency_is_not_moved_for_its_child(tmp_path):
    lock = Fake(tmp_path, {"tar": "7", "app": "1"}, {"tar": ["app"], "app": ["ours"]},
                {"tar": ("8", {"app": "2"}), "app": ("2", {})}, {("tar", "7"): "high"})
    assert lr.refresh(lock).left == ["- `tar` 7 [high] — required by app 1"]
    assert lock.now() == {"tar": "7", "app": "1"}


def test_a_package_the_manifest_names_is_left_to_dependabot(tmp_path):
    # A repo may have told Dependabot to leave it alone, as sentiment-analysis does with next-auth.
    lock = Fake(tmp_path, {"a": "1", "b": "1"}, {"a": ["ours"]}, {"a": ("2", {}), "b": ("2", {})},
                {("a", "1"): "high", ("b", "1"): "high"})
    assert lr.refresh(lock) == lr.Result(["- `b` 1 → 2 (closes 1 high)"],
                                         ["- `a` 1 [high] — named in fake.json, so Dependabot updates it"])
    assert lock.now() == {"a": "1", "b": "2"}


def test_nothing_runs_when_every_alert_is_dependabots(tmp_path):
    lock = Fake(tmp_path, {"a": "1"}, {"a": ["ours"]}, {}, {("a", "1"): "high"})
    lock._run = None                       # calling it would raise
    assert lr.refresh(lock).moved == []


def test_nothing_moves_when_nothing_closes(tmp_path):
    lock = Fake(tmp_path, {"a": "1", "b": "1"}, {"a": ["b"]}, {"a": ("2", {}), "b": ("2", {})},
                {("a", "1"): "high", ("a", "2"): "high"})
    assert lr.refresh(lock).moved == [] and lock.now() == {"a": "1", "b": "1"}


def test_a_worse_alert_is_not_the_price_of_two_small_ones(tmp_path):
    lock = Fake(tmp_path, {"a": "1", "b": "1"}, {}, {"a": ("2", {}), "b": ("2", {})},
                {("a", "1"): "low", ("b", "1"): "low", ("a", "2"): "critical"})
    assert lr.refresh(lock).moved == [] and lock.now() == {"a": "1", "b": "1"}


def test_one_refused_package_does_not_hold_the_others(tmp_path):
    lock = Fake(tmp_path, {"a": "1", "b": "1"}, {}, {"a": ("2", {}), "b": ("2", {})},
                {("a", "1"): "high", ("b", "1"): "medium"}, refuses=[{"b"}])
    assert lr.refresh(lock) == lr.Result(["- `a` 1 → 2 (closes 1 high)"], ["- `b` 1 [medium] — too young"])


def test_two_that_only_move_apart_cost_one_of_them_not_the_run(tmp_path):
    lock = Fake(tmp_path, {"a": "1", "b": "1"}, {}, {"a": ("2", {}), "b": ("2", {})},
                {("a", "1"): "high", ("b", "1"): "high"}, refuses=[{"a", "b"}])
    assert lr.refresh(lock) == lr.Result(["- `a` 1 → 2 (closes 1 high)"], ["- `b` 1 [high] — too young"])


def test_a_parent_that_may_not_move_does_not_undo_what_already_did(tmp_path):
    lock = Fake(tmp_path, {"a": "1", "tar": "7", "node-gyp": "12"}, {"tar": ["node-gyp"]},
                {"a": ("2", {}), "tar": ("8", {"node-gyp": "13"}), "node-gyp": ("13", {})},
                {("a", "1"): "high", ("tar", "7"): "high"}, refuses=[{"tar", "node-gyp"}])
    assert lr.refresh(lock) == lr.Result(["- `a` 1 → 2 (closes 1 high)"],
                                         ["- `tar` 7 [high] — required by node-gyp 12"])


# ------------------------------------------------------------------ running the tool

class Shell(Fake):
    """Runs a real command, so that what follows a failure is tested too."""

    refusal, _run = "are quarantined", lr.LockFile._run

    def __init__(self, root, script):
        self.script = script
        super().__init__(root, {"a": "1"}, {}, {}, {("a", "1"): "high"})

    def command(self, names):
        return ["sh", "-c", self.script]


def test_no_version_old_enough_is_a_refusal(tmp_path):
    lock = Shell(tmp_path, "echo half > fake.lock; echo 'All versions satisfying x are quarantined'; exit 1")
    assert lock.attempt({"a"}) is None and lock.now() == {"a": "1"}


@pytest.mark.parametrize("script", ["echo 'RequestError: no network' >&2; exit 1", "echo '{ }' > fake.json"])
def test_any_other_failure_or_a_changed_manifest_stops_the_run(tmp_path, script):
    with pytest.raises(SystemExit, match="::error::"):
        Shell(tmp_path, script).attempt({"a"})
    assert (tmp_path / "fake.json").read_text() == "{}"


def test_a_database_that_does_not_answer_is_not_clean(monkeypatch):
    def refuse(*_, **__):
        raise OSError("connection refused")

    monkeypatch.setattr(lr.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(lr.time, "sleep", lambda _: None)
    with pytest.raises(SystemExit, match="not the same as clean"):
        lr.fetch("https://example.org")


# ------------------------------------------------------------------ yarn.lock

YARN_LOCK = """\
# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 10

"@scope/parent@npm:^1.0.0":
  version: 1.2.0
  resolution: "@scope/parent@npm:1.2.0"
  dependencies:
    tar: "npm:^7.0.0"
  checksum: 10c0/x
  languageName: node

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    "@scope/parent": "npm:^1.0.0"
    tar: "npm:^8.0.0"
    typescript: "npm:^5"
  languageName: unknown

"tar@npm:^7.0.0":
  version: 7.5.22
  resolution: "tar@npm:7.5.22"

? "tar@npm:^8.0.0, tar@npm:^8.1.0"
:
  version: 8.1.10
  resolution: "tar@npm:8.1.10"

"typescript@npm:^5":
  version: 5.9.3
  resolution: "typescript@npm:5.9.3"

"typescript@patch:typescript@npm%3A^5#optional!builtin<compat/typescript>":
  version: 5.9.3
  resolution: "typescript@patch:typescript@npm%3A5.9.3#optional!builtin<compat/typescript>::version=5.9.3&hash=5786d5"
"""


@pytest.fixture
def yarn(tmp_path):
    (tmp_path / "yarn.lock").write_text(YARN_LOCK)
    (tmp_path / "package.json").write_text("{}")
    return lr.Yarn(tmp_path)


def test_yarn_lock_says_who_requires_what(yarn):
    assert yarn.tree() == {("@scope/parent", "1.2.0"): {OURS}, ("tar", "7.5.22"): {("@scope/parent", "1.2.0")},
                           ("tar", "8.1.10"): {OURS}, ("typescript", "5.9.3"): {OURS}}


def test_npm_is_asked_about_one_copy_at_a_time(yarn, monkeypatch):
    asked = []

    def registry(url, body):
        asked.append(body)
        row = {"url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "severity": "moderate",
               "vulnerable_versions": "<8"}
        return {"tar": [row]} if body.get("tar") == ["7.5.22"] else {}

    monkeypatch.setattr(lr, "fetch", registry)
    assert yarn.audit() == {Advisory("tar", "GHSA-aaaa-bbbb-cccc", "<8", "medium"): {"7.5.22"}}
    assert sorted(body["tar"] for body in asked) == [["7.5.22"], ["8.1.10"]]


@pytest.mark.parametrize("ours_moves", [False, True])
def test_a_nested_copy_moves_only_while_ours_stays(yarn, monkeypatch, ours_moves):
    # `yarn up -R tar` resolves every copy again, the one package.json names included.
    def up(lock, command):
        text = YARN_LOCK.replace("7.5.22", "7.5.24")
        lock.lock.write_text(text.replace("8.1.10", "8.1.12") if ours_moves else text)
        return True

    def audit(lock):
        return {Advisory("tar", "GHSA-x", "", "high"): {"7.5.22"}} if ("tar", "7.5.22") in lock.tree() else {}

    monkeypatch.setattr(lr.Yarn, "_run", up)
    monkeypatch.setattr(lr.Yarn, "audit", audit)
    assert lr.refresh(yarn) == (
        lr.Result(left=["- `tar` 7.5.22 [high] — a refresh would also move the copy package.json names"])
        if ours_moves else lr.Result(["- `tar` 7.5.22, 8.1.10 → 7.5.24, 8.1.10 (closes 1 high)"]))
    assert ("tar", "8.1.10") in yarn.tree()


# ------------------------------------------------------------------ uv.lock

UV_LOCK = """\
version = 1
revision = 5

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "hub" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "hub"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "filelock" }, { name = "ours-too" }]

[[package]]
name = "filelock"
version = "4.2.8"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ours-too"
version = "1.0"
source = { git = "https://github.com/example/ours-too" }

[[package]]
name = "pytest"
version = "9.0.0"
source = { registry = "https://pypi.org/simple" }
"""


@pytest.fixture
def uv(tmp_path):
    (tmp_path / "uv.lock").write_text(UV_LOCK)
    (tmp_path / "pyproject.toml").write_text("")
    lr.newest.cache_clear()
    lr.osv_severity.cache_clear()
    return lr.Uv(tmp_path)


def test_uv_lock_says_who_requires_what(uv):
    assert uv.tree() == {("hub", "1.0.0"): {OURS}, ("pytest", "9.0.0"): {OURS},
                         ("filelock", "4.2.8"): {("hub", "1.0.0")}}


def test_osv_answers_in_order_and_only_github_advisories_count(uv, monkeypatch):
    def osv(url, body=None):
        if body is None:
            return {"database_specific": {"severity": "HIGH"}}
        assert [q["package"]["name"] for q in body["queries"]] == ["filelock", "hub", "pytest"]
        return {"results": [{"vulns": [{"id": "PYSEC-2026-1"}, {"id": "GHSA-x"}]}, {}, {}]}

    monkeypatch.setattr(lr, "fetch", osv)
    assert uv.audit() == {Advisory("filelock", "GHSA-x", "", "high"): {"4.2.8"}}


def test_uv_goes_to_the_newest_release_it_may_take(uv, monkeypatch):
    def release(days, yanked=False):
        return [{"yanked": yanked, "upload_time_iso_8601":
                 (datetime.now(timezone.utc) - timedelta(days=days)).isoformat().replace("+00:00", "Z")}]

    monkeypatch.setattr(lr, "fetch", lambda url: {"releases": {
        "4.2.8": release(90), "4.3.0": release(30), "4.7.0": release(9), "4.7.1": release(8, yanked=True),
        "4.8.0rc1": release(7), "4.9.0": release(1), "5.0.0": release(20), "4.6.0": []}
        if "filelock" in url else {"9.0.0": release(50)}})
    assert uv.command({"filelock", "pytest"}) == ["uv", "lock", "-P", "filelock<=4.7.0"]
    assert uv.command({"pytest"}) == []


def test_below_one_a_minor_is_its_own_line():
    assert lr.line_of("0.4.9") == (0, 4) and lr.line_of("1.4.9") == (1,) and lr.line_of("2.0rc1") == ()


# ------------------------------------------------------------------ a manifest that overrides a parent

@pytest.mark.parametrize("lock, text, manifest, setting", [
    ("yarn.lock", YARN_LOCK, "package.json", '{"resolutions": {"tar": "^8.0.2"}}'),
    ("yarn.lock", YARN_LOCK, "package.json", '{"overrides": {"tar": "^8.0.2"}}'),
    ("uv.lock", UV_LOCK, "pyproject.toml", '[tool.uv]\noverride-dependencies = ["filelock>=5"]\n'),
])
def test_an_override_stops_the_run_before_anything_moves(tmp_path, monkeypatch, lock, text, manifest, setting):
    clean, forced = tmp_path / "clean", tmp_path / "forced"
    for folder, settings in ((clean, "{}"), (forced, setting)):
        folder.mkdir()
        (folder / lock).write_text(text)
        (folder / manifest).write_text(settings if folder == forced or manifest == "package.json" else "")
    monkeypatch.setattr("sys.argv", ["lockfile_refresh.py", "--paths", f"{clean} {forced}"])
    monkeypatch.setattr(lr, "refresh", None)          # calling it would raise
    with pytest.raises(SystemExit, match=f"::error::{forced / manifest} has `(resolutions|overrides|override-)"):
        lr.main()


def test_a_minimum_or_an_empty_block_overrides_nothing(yarn, uv):
    yarn._manifest = b'{"resolutions": {}}'
    uv._manifest = b'[tool.uv]\nconstraint-dependencies = ["urllib3>=2.7"]\n'
    assert yarn.overrides() == uv.overrides() == []


# ------------------------------------------------------------------ the pull request text

def test_the_text_the_daily_brief_reads():
    """dependency-policy's tests hold the same lines. Change both together."""
    body = lr.render({"frontend/yarn.lock": lr.Result(["- `tar` 7.5.22 → 8.1.10 (closes 22 high, 1 medium)"],
                                                      ["- `parse5` 7.3.0 [high] — required by cheerio 1.2.0"])})
    above, below = body.split("### Left for a human")
    assert "\n- `tar` 7.5.22 → 8.1.10 (closes 22 high, 1 medium)\n" in above
    assert "\n- `parse5` 7.3.0 [high] — required by cheerio 1.2.0\n" in below


@pytest.mark.parametrize("refused, why", [({}, "required by @scope/parent 1.2.0"), ({"tar": "too young"}, "too young")])
def test_our_copy_and_a_nested_one_each_say_what_they_wait_for(yarn, refused, why):
    open_ = {Advisory("tar", "GHSA-x", "", "high"): {"7.5.22", "8.1.10"}}
    assert lr.left_lines(yarn, open_, refused) == [
        f"- `tar` 7.5.22 [high] — {why}",
        "- `tar` 8.1.10 [high] — named in package.json, so Dependabot updates it"]


def test_a_week_with_nothing_to_do_says_so():
    assert lr.render({"yarn.lock": lr.Result()}) == (
        "Nothing to refresh this time.\n\n### Left for a human\n\nNothing.\n")


def test_a_directory_without_a_lock_file_stops_the_run(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["lockfile_refresh.py", "--paths", str(tmp_path)])
    with pytest.raises(SystemExit, match="no yarn.lock"):
        lr.main()
