# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-tests of the build and release machinery (no Docker, no network).

Covered: pinned build inputs, schedules, order of the steps, permissions/pinning of the
workflows, version bounds, release numbering, "latest only for the highest version",
end-of-life thresholds and the Trivy gate with a stand-in for trivy."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import lockutil  # noqa: E402

WF = ROOT / ".github" / "workflows"
POLICY = dict(line.split("=", 1) for line in (ROOT / "tools/lock-policy.env").read_text().splitlines()
              if line and not line.startswith("#"))


def workflow(name: str) -> dict:
    data = yaml.safe_load((WF / name).read_text(encoding="utf-8"))
    data["on"] = data.pop(True, data.get("on"))     # YAML 1.1 reads "on" as True
    return data


def step_index(job: dict, step_id: str) -> int:
    for i, s in enumerate(job["steps"]):
        if s.get("id") == step_id:
            return i
    raise AssertionError(f"step id {step_id!r} missing")


class PinnedBuild(unittest.TestCase):
    def test_base_image_has_series_codename_and_digest(self):
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        base = re.search(r"^ARG PYTHON_IMAGE=(\S+)$", df, re.M).group(1)
        series, codename = POLICY["PYTHON_SERIES"], POLICY["DEBIAN_CODENAME"]
        self.assertRegex(base, rf"^python:{re.escape(series)}\.\d+-slim-{codename}@sha256:[0-9a-f]{{64}}$")
        self.assertNotRegex(base, r"@sha256:0{64}$", "placeholder digest – run tools/update-locks.sh")
        self.assertIn(f"ARG DEBIAN_CODENAME={codename}", df)
        self.assertRegex(df, r"(?m)^ARG DEBIAN_SNAPSHOT=\d{8}T\d{6}Z$")

    def test_every_python_package_pinned_with_hashes(self):
        lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        reqs = [ln for ln in lines if re.match(r"^[A-Za-z0-9]", ln)]
        self.assertGreater(len(reqs), 5)
        for ln in reqs:
            self.assertRegex(ln, r"^[A-Za-z0-9._-]+==[^\s]+", f"not pinned exactly: {ln}")
        text = "\n".join(lines)
        blocks = re.split(r"\n(?=[A-Za-z0-9])", text[text.find(reqs[0]):])
        for b in blocks:
            self.assertIn("--hash=sha256:", b, f"no hash: {b.splitlines()[0]}")

    def test_os_package_list_present(self):
        lines = (ROOT / "locks/os-packages.txt").read_text(encoding="utf-8").splitlines()
        self.assertGreater(len(lines), 20)
        self.assertTrue(all(len(ln.split()) == 2 for ln in lines))
        self.assertFalse(any(ln.split()[0] == "apt" for ln in lines), "apt must be removed from the image")

    def test_dockerfile_order_and_cleanup(self):
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        i_apt = df.index("apt-get -o Acquire::Check-Valid-Until=false")
        i_pip = df.index("--require-hashes")
        i_rm_pip = df.index("pip uninstall -y pip")
        i_rm_apt = df.index("dpkg --purge")
        i_list = df.index("dpkg-query -W")
        self.assertLess(i_apt, i_pip)
        self.assertLess(i_pip, i_rm_pip)
        self.assertLess(i_rm_apt, i_list, "package list must be written after removing apt")
        self.assertIn("snapshot.debian.org", df)
        self.assertNotIn("--upgrade-strategy", df)


class Workflows(unittest.TestCase):
    ALL = sorted(p.name for p in WF.glob("*.yml"))

    def test_actions_pinned_to_commit_hashes(self):
        for name in self.ALL:
            for line in (WF / name).read_text(encoding="utf-8").splitlines():
                m = re.search(r"uses:\s*(\S+)", line)
                if m and not m.group(1).startswith("./"):
                    self.assertRegex(m.group(1), r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", f"{name}: {line.strip()}")

    def test_no_trivy_action(self):
        for name in self.ALL:
            text = (WF / name).read_text(encoding="utf-8")
            self.assertNotIn("trivy-action", text)
            self.assertNotIn("setup-trivy", text)

    def test_minimal_permissions_and_no_stored_credentials(self):
        for name in self.ALL:
            wf = workflow(name)
            self.assertEqual(wf.get("permissions"), {}, f"{name}: top-level permissions must be empty")
            for jname, job in wf["jobs"].items():
                self.assertIn("permissions", job, f"{name}/{jname}: no job permissions")
                for s in job.get("steps", []):
                    if "actions/checkout@" in s.get("uses", ""):
                        self.assertIs((s.get("with") or {}).get("persist-credentials"), False,
                                      f"{name}/{jname}: checkout must not persist credentials")

    def test_schedules(self):
        sec = workflow("security-update.yml")["on"]
        cron = sec["schedule"][0]["cron"].split()
        self.assertEqual(cron[2:], ["*", "*", "2"], "security update starts every Tuesday …")
        self.assertLessEqual(int(cron[1]), 6, "security update must run early in the morning")
        jobs = workflow("security-update.yml")["jobs"]
        self.assertIn("sh tools/patchday.sh", jobs["patchday"]["steps"][1]["run"], "… and only patch day goes on")
        self.assertIn("needs.patchday.outputs.due == 'true'", jobs["prepare"]["if"])
        self.assertEqual(sec["schedule"][1]["cron"].split()[4], "1", "base support check stays on Mondays")
        self.assertIn(sec["schedule"][1]["cron"], jobs["base-support"]["if"])
        self.assertIn("workflow_dispatch", sec)
        daily = workflow("scan-published.yml")["on"]
        d = daily["schedule"][0]["cron"].split()
        self.assertEqual(d[2:], ["*", "*", "*"], "published image must be scanned daily")
        self.assertNotIn("schedule", workflow("docker-image.yml")["on"], "program releases are not scheduled")

    def test_publishing_only_from_main_and_never_twice_at_once(self):
        for name, job in (("docker-image.yml", "publish"), ("security-update.yml", "publish"),
                          ("security-update.yml", "prepare")):
            j = workflow(name)["jobs"][job]
            self.assertIn("refs/heads/main", j["if"], f"{name}/{job}: only from main")
        for name in ("docker-image.yml", "security-update.yml"):
            j = workflow(name)["jobs"]["publish"]
            self.assertEqual(j["concurrency"], {"group": "release", "cancel-in-progress": False})

    def test_security_update_step_order(self):
        jobs = workflow("security-update.yml")["jobs"]
        prep = jobs["prepare"]
        order = [step_index(prep, s) for s in ("locks", "verify", "trivy", "upload")]
        self.assertEqual(order, sorted(order), "prepare: locks -> tests -> Trivy -> hand over")
        for sid in ("verify", "upload"):
            self.assertIn("changed == 'true'", prep["steps"][step_index(prep, sid)]["if"])
        # owner's decision 2026-12-10: Trivy also scans an unchanged candidate (= packages of the published image),
        # so a fixable finding lifts the cooldown for its kind of package; "changed" then comes from the relock too
        self.assertEqual(prep["steps"][step_index(prep, "trivy")]["if"], "steps.published.outputs.ok == 'true'")
        self.assertEqual(prep["outputs"]["changed"], "${{ steps.result.outputs.changed }}")
        result = prep["steps"][step_index(prep, "result")]
        self.assertLess(step_index(prep, "trivy2"), step_index(prep, "result"))
        self.assertLess(step_index(prep, "result"), step_index(prep, "upload"))
        self.assertIn('[ "$RELOCK" = success ] && [ -s "$RUNNER_TEMP/changes.md" ]', result["run"])
        self.assertIn("steps.result.outputs.changed == 'true'", prep["steps"][step_index(prep, "upload")]["if"])

        self.assertIn("update-locks.sh", prep["steps"][step_index(prep, "locks")]["run"])
        num = jobs["number"]
        self.assertEqual(num["needs"], "prepare")
        self.assertIn("changed == 'true'", num["if"])
        self.assertLess(step_index(num, "version"), step_index(num, "commit"))
        self.assertIn("next-version", num["steps"][step_index(num, "version")]["run"])
        # each platform on its own runner, the same commit (git bundle), checked before anything is tagged
        plat = jobs["platform"]
        self.assertEqual(plat["needs"], "number")
        self.assert_native_matrix(plat)
        self.assertIn("publish-image.sh build", plat["steps"][step_index(plat, "check")]["run"])
        pub = jobs["publish"]
        self.assertEqual(pub["needs"], ["number", "platform"])
        order = [step_index(pub, s) for s in ("version", "commit", "publish", "release")]
        self.assertEqual(order, sorted(order))
        self.assertIn("publish-image.sh tag", pub["steps"][step_index(pub, "publish")]["run"])

    def test_daily_check_starts_the_security_update_for_a_fixable_finding(self):
        # owner's decision 2026-12-10: the fix is published as soon as it is there, not on the next patch day
        jobs = workflow("scan-published.yml")["jobs"]
        scan = jobs["scan-latest"]
        self.assertEqual(scan["permissions"], {"contents": "read", "packages": "read"}, "the scanner cannot start workflows")
        self.assertEqual(scan["outputs"]["fixable"], "${{ steps.fixable.outputs.fixable }}")
        fix = scan["steps"][step_index(scan, "fixable")]
        self.assertIn("steps.trivy.outcome == 'failure'", fix["if"])
        self.assertIn("blocking-kinds.txt", fix["run"], "a failed scan without readable findings does not count")
        start = jobs["start-security-update"]
        self.assertEqual(start["needs"], "scan-latest")
        self.assertEqual(start["permissions"], {"actions": "write"})
        self.assertIn("github.event_name == 'schedule' && github.ref == 'refs/heads/main'", start["if"])
        text = yaml.safe_dump(start)
        self.assertIn("actions/workflows/security-update.yml/dispatches", text)
        for word in ("checkout", "trivy", "docker"):
            self.assertNotIn(word, text.lower().replace("security-update", ""), word)

    def assert_native_matrix(self, job):
        self.assertEqual(job["runs-on"], "${{ matrix.runner }}")
        include = {e["arch"]: e["runner"] for e in job["strategy"]["matrix"]["include"]}
        self.assertEqual(include, {"amd64": "ubuntu-latest", "arm64": "ubuntu-24.04-arm"})
        text = yaml.safe_dump(job)
        self.assertNotIn("qemu", text.lower(), "no emulation – arm64 builds on an ARM runner")

    def test_release_step_order(self):
        jobs = workflow("docker-image.yml")["jobs"]
        b = jobs["build"]
        order = [step_index(b, s) for s in ("build", "verify", "trivy", "e2e")]
        self.assertEqual(order, sorted(order))
        self.assertIn("e2e-update.sh", b["steps"][step_index(b, "e2e")]["run"])
        self.assertEqual(sorted(jobs["version"]["needs"]), ["build", "test"])
        plat = jobs["platform"]
        self.assertEqual(plat["needs"], "version")
        self.assert_native_matrix(plat)
        self.assertIn("publish-image.sh build", plat["steps"][step_index(plat, "check")]["run"])
        self.assertEqual(jobs["publish"]["needs"], ["version", "platform"])
        self.assertIn("publish-image.sh tag", jobs["publish"]["steps"][step_index(jobs["publish"], "publish")]["run"])

    def test_publish_script_tags_only_both_checked_platforms(self):
        s = (ROOT / ".github/scripts/publish-image.sh").read_text(encoding="utf-8")
        tag = s[s.index('[ "$mode" = tag ]'):]
        self.assertIn('No checked $arch image from this run', tag)
        self.assertIn('"$image@${digests[amd64]}" "$image@${digests[arm64]}"', tag)
        self.assertIn("instead of amd64 and arm64", tag)
        self.assertNotIn("--no-cache", tag, "nothing is built when tagging")
        t = (ROOT / ".github/scripts/trivy.sh").read_text(encoding="utf-8")
        self.assertRegex(t, r"(?m)^TRIVY_SHA256_ARM64=[0-9a-f]{64}")

    def test_static_checks_run_before_the_tests(self):
        t = workflow("docker-image.yml")["jobs"]["test"]
        lint = t["steps"][step_index(t, "lint")]["run"]
        self.assertIn("ruff check", lint)
        self.assertIn("mypy", lint)
        self.assertNotIn("--exit-zero", lint, "a finding must turn the run red")
        self.assertNotIn("|| true", lint)
        unit = next(i for i, s in enumerate(t["steps"]) if "unittest" in s.get("run", ""))
        self.assertLess(step_index(t, "lint"), unit)
        cfg = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(cfg, r'select = \[[^]]*"S"', "the bandit security rules (S) are active")
        dev = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        for pkg in ("ruff==", "mypy=="):
            self.assertIn(pkg, dev, f"{pkg} pinned with hashes in the dev lock")

    def test_automatic_commits_are_in_english(self):
        text = (WF / "security-update.yml").read_text(encoding="utf-8")
        self.assertIn('git commit -q -m "Security update $VERSION: updated packages"', text)
        self.assertNotIn("Sicherheitsupdate $VERSION", text)

    def test_daily_public_access_check(self):
        wf = workflow("scan-published.yml")
        self.assertIn("schedule", wf["on"])
        job = wf["jobs"]["public-access"]
        self.assertEqual(job["permissions"], {}, "no token: the check has to work like an anonymous user")
        run = job["steps"][step_index(job, "public")]["run"]
        self.assertIn("public-check.sh", run)
        script = (ROOT / ".github/scripts/public-check.sh").read_text(encoding="utf-8")
        self.assertNotIn("docker login", script)
        self.assertIn('DOCKER_CONFIG="$work/docker"', script, "empty Docker config, no stored credentials")
        for f in ("docker-compose.yml", "env.example", "update.sh", "SHA256SUMS"):
            self.assertIn(f, script)
        self.assertIn("releases/latest/download", script)
        self.assertIn('exit "$fail"', script)

    def test_apt_and_its_leftovers_are_removed(self):
        docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--force-depends apt;", docker)
        for pkg in ("libapt-pkg*", "sqv", "debian-archive-keyring"):
            self.assertIn(pkg, docker)
        lock = {line.split()[0] for line in (ROOT / "locks/os-packages.txt").read_text().splitlines() if line.strip()}
        for pkg in ("apt", "sqv", "debian-archive-keyring"):
            self.assertNotIn(pkg, lock)
        self.assertFalse([p for p in lock if p.startswith("libapt-pkg")])
        verify = (ROOT / ".github/scripts/verify-image.sh").read_text(encoding="utf-8")
        self.assertIn("apt leftovers in the image", verify)

    def test_owner_merges_and_publishing_needs_a_manual_start(self):
        wf = workflow("docker-image.yml")
        self.assertNotIn("automerge", wf["jobs"], "pull requests are merged by the owner, never automatically")
        text = (WF / "docker-image.yml").read_text(encoding="utf-8")
        self.assertNotIn("gh pr merge", text)
        self.assertIn("github.event_name == 'workflow_dispatch'", wf["jobs"]["publish"]["if"])

    def test_releases_carry_offline_image_files(self):
        for name in ("docker-image.yml", "security-update.yml"):
            pub = workflow(name)["jobs"]["publish"]
            self.assertIn("release-assets/*", pub["steps"][step_index(pub, "release")]["run"], name)
        s = (ROOT / ".github/scripts/publish-image.sh").read_text(encoding="utf-8")
        self.assertIn("for arch in amd64 arm64", s)
        self.assertIn("SHA256SUMS", s)
        # every file of the release folder must be visible to the "release-assets/*" glob (no leading dot)
        self.assertIn('"$assets/env.example"', s)
        self.assertNotRegex(s, r'"\$assets/\.')
        self.assertLess(s.index("trivy.sh"), s.index("docker save"), "only checked images become files")

    def test_publish_script_checks_before_tagging(self):
        s = (ROOT / ".github/scripts/publish-image.sh").read_text(encoding="utf-8")
        order = [s.index(x) for x in ("imagetools inspect", "--no-cache", "push-by-digest=true",
                                       "verify-image.sh", "trivy.sh", "is-highest", "imagetools create")]
        self.assertEqual(order, sorted(order), "exists? -> build -> check -> trivy -> latest? -> tag")


    def test_no_grep_q_in_pipes_with_pipefail(self):
        # "cmd | grep -q x" under "set -o pipefail": grep stops reading early, cmd gets SIGPIPE and the
        # pipeline counts as failed although the text was found (broke the 2.0.0 release run)
        for p in sorted((ROOT / ".github/scripts").glob("*.sh")) + sorted((ROOT / "tools").glob("*.sh")):
            text = p.read_text(encoding="utf-8")
            if "pipefail" not in text:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                self.assertIsNone(re.search(r"\|\s*grep\s+(-\w*q|--quiet)", line), f"{p.name}:{n}: {line.strip()}")

    def test_called_scripts_are_executable(self):
        # workflows call these scripts directly – without the executable bit the release fails (exit 126)
        out = subprocess.run(["git", "ls-files", "-s", ".github/scripts", "tools"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        modes = {line.split("\t")[1]: line.split()[0] for line in out.splitlines()}
        called = [f for f in modes if f.endswith((".sh", ".py"))]
        self.assertIn(".github/scripts/publish-image.sh", called)
        for f in called:
            self.assertEqual(modes[f], "100755", f"{f} is not executable in git")


class ComposeTemplate(unittest.TestCase):
    """docker-compose.yml: the same hardening as the former start by update.sh (must not get lost)."""

    def setUp(self):
        self.compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
        self.svc = self.compose["services"]["samaudit"]

    def test_hardening(self):
        s = self.svc
        self.assertIs(s["read_only"], True)
        self.assertEqual(s["tmpfs"], ["/tmp"])
        self.assertIn("no-new-privileges:true", s["security_opt"])
        self.assertEqual(s["cap_drop"], ["ALL"])
        self.assertEqual(sorted(s["cap_add"]), ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"])
        self.assertEqual(s["restart"], "unless-stopped")
        self.assertEqual(s["logging"]["options"], {"max-size": "5m", "max-file": "3"})
        self.assertNotIn("privileged", s)

    def test_mounts_and_network(self):
        s = self.svc
        self.assertIn("./data:/app/data", s["volumes"])
        self.assertIn("./certs:/app/certs:ro", s["volumes"])
        self.assertEqual(len(s["volumes"]), 2, "only data and certs – no program files from the host")
        net = self.compose["networks"]["samaudit-net"]
        self.assertEqual(net["name"], "samaudit-net")
        self.assertIs(net["enable_ipv6"], False)
        self.assertEqual(net["driver_opts"]["com.docker.network.bridge.name"], "br-samaudit")
        self.assertNotIn("build", s, "no local build")


class VersionBounds(unittest.TestCase):
    def test_upper_bounds(self):
        self.assertEqual(lockutil.upper_bound("starlette", "1.6.2"), "2")
        self.assertEqual(lockutil.upper_bound("cryptography", "50.0.1"), "51")
        self.assertEqual(lockutil.upper_bound("uvicorn", "0.53.0"), "0.54")
        self.assertIsNone(lockutil.upper_bound("tzdata", "2025.2"))
        self.assertIsNone(lockutil.upper_bound("certifi", "2026.10.19"))

    def test_constraints_from_lock(self):
        lock = "starlette==1.6.0 \\\n    --hash=sha256:aa\nuvicorn==0.53.1 ; python_version >= '3.9'\ntzdata==2025.2\n"
        c = lockutil.constraints(lock)
        self.assertIn("starlette>=1.6.0,<2", c)
        self.assertIn("uvicorn>=0.53.1,<0.54", c)
        self.assertIn("tzdata>=2025.2\n", c)

    def test_within_bounds(self):
        old = {"starlette": "1.6.0", "uvicorn": "0.53.0", "tzdata": "2025.2"}
        self.assertEqual(lockutil.within_bounds(old, {"starlette": "1.9.3", "uvicorn": "0.53.9", "tzdata": "2026.1"}), [])
        self.assertTrue(lockutil.within_bounds(old, {"starlette": "2.0.0"}))
        self.assertTrue(lockutil.within_bounds(old, {"uvicorn": "0.54.0"}))
        self.assertTrue(lockutil.within_bounds(old, {"starlette": "1.5.0"}))

    def test_pick_base_stays_in_series_and_release(self):
        lib = ("Tags: 3.14.1-slim-trixie, 3.14-slim\n"
               "Tags: 3.13.17-slim-trixie, 3.13-slim-trixie, 3.13.17-slim\n"
               "Tags: 3.13.18rc1-slim-trixie\n"
               "Tags: 3.13.19-slim-bookworm\n"
               "Tags: 3.13.9-slim-trixie\n")
        self.assertEqual(lockutil.pick_base(lib, "3.13", "trixie"), "3.13.17-slim-trixie")
        with self.assertRaises(ValueError):
            lockutil.pick_base(lib, "3.12", "trixie")


class ReleaseNumbers(unittest.TestCase):
    def test_counter(self):
        self.assertEqual(lockutil.next_version("1.9.7", ["v1.9.6", "v1.9.6-s3", "v1.9.7"]), "1.9.7-s1")
        self.assertEqual(lockutil.next_version("1.9.7", ["v1.9.7", "v1.9.7-s1", "v1.9.7-s2"]), "1.9.7-s3")
        self.assertEqual(lockutil.next_version("1.9.8", ["v1.9.7-s5"]), "1.9.8-s1")

    def test_latest_only_for_highest(self):
        tags = ["v1.9.6", "v1.9.6-s2", "v1.9.7", "v1.9.7-s1"]
        self.assertTrue(lockutil.is_highest("1.9.7-s2", tags))
        self.assertTrue(lockutil.is_highest("1.10.0", tags))
        self.assertFalse(lockutil.is_highest("1.9.6-s3", tags))
        self.assertFalse(lockutil.is_highest("1.9.7", tags))


class EndOfLife(unittest.TestCase):
    def test_thresholds(self):
        today = dt.date(2028, 1, 1)
        self.assertEqual(lockutil.eol_status("2029-10-31", today)[0], "ok")
        self.assertEqual(lockutil.eol_status("2028-11-30", today)[0], "notice")
        self.assertEqual(lockutil.eol_status("2028-05-01", today)[0], "fail")

    def test_api_formats(self):
        self.assertEqual(lockutil.eol_date({"result": {"eolFrom": "2029-10-31"}}), "2029-10-31")
        self.assertEqual(lockutil.eol_date({"eol": "2028-08-09"}), "2028-08-09")
        self.assertIsNone(lockutil.eol_date({"eol": False}))


class TrivyGate(unittest.TestCase):
    """trivy.sh with a stand-in: exit 3 = fixable HIGH/CRITICAL found, other = scan failure.
    Temporary exception: recently published findings (HIGH 14 days, CRITICAL 7 days) do not block yet."""

    TODAY = "2026-11-25"

    def run_gate(self, gate_rc: int, vulns=None, strict: bool = False) -> subprocess.CompletedProcess:
        if vulns is None:
            vulns = [{"Severity": "HIGH", "PkgName": "demo", "InstalledVersion": "1", "FixedVersion": "2",
                      "VulnerabilityID": "CVE-0000-1", "PublishedDate": "2026-01-01T10:00:00Z"}]
        tmp = Path(tempfile.mkdtemp())
        self.tmp = tmp
        (tmp / "report.json").write_text(json.dumps({"Results": [{"Target": "Python", "Vulnerabilities": vulns}]}))
        fake = tmp / "trivy"
        fake.write_text("#!/bin/sh\n"
                        "case \"$*\" in *--version*) echo 'Version: fake'; exit 0;; esac\n"
                        "case \"$*\" in *--exit-code*) out=''; prev=''\n"
                        "  for a in \"$@\"; do [ \"$prev\" = --output ] && out=\"$a\"; prev=\"$a\"; done\n"
                        f"  cp '{tmp / 'report.json'}' \"$out\"\n"
                        f"  exit {gate_rc};;\nesac\nexit 0\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        env = dict(os.environ, TRIVY_BIN=str(fake), RUNNER_TEMP=str(tmp), GITHUB_STEP_SUMMARY=str(tmp / "sum.md"),
                   TRIVY_TODAY=self.TODAY, TRIVY_STRICT="1" if strict else "")
        return subprocess.run(["bash", str(ROOT / ".github/scripts/trivy.sh"), "image:test"],
                              cwd=ROOT, env=env, capture_output=True, text=True)

    @staticmethod
    def vuln(sev: str, published: str | None, cve: str = "CVE-2026-1") -> dict:
        v = {"Severity": sev, "PkgName": "libdemo", "InstalledVersion": "1", "FixedVersion": "2",
             "VulnerabilityID": cve}
        if published is not None:
            v["PublishedDate"] = published + "T08:00:00Z"
        return v

    def test_clean_passes(self):
        self.assertEqual(self.run_gate(0).returncode, 0)

    def test_fixable_findings_block_with_readable_reason(self):
        r = self.run_gate(3)
        self.assertEqual(r.returncode, 1)
        self.assertIn("::error title=Trivy", r.stdout)
        self.assertIn("CVE-0000-1", r.stdout)

    def test_scan_failure_blocks(self):
        r = self.run_gate(1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("scan failed", r.stdout)

    def test_recent_high_gets_temporary_exception(self):
        r = self.run_gate(3, [self.vuln("HIGH", "2026-11-12")])          # 13 days ago
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("::warning title=Trivy: temporary exception", r.stdout)
        self.assertIn("exception until 2026-11-26", r.stdout)
        self.assertNotIn("::error", r.stdout)
        self.assertIn("Temporary exception", (self.tmp / "sum.md").read_text())

    def test_high_exception_ends_after_14_days(self):
        self.assertEqual(self.run_gate(3, [self.vuln("HIGH", "2026-11-11")]).returncode, 0)  # last day
        r = self.run_gate(3, [self.vuln("HIGH", "2026-11-10")])                               # 15 days
        self.assertEqual(r.returncode, 1)
        self.assertIn("::error title=Trivy", r.stdout)

    def test_critical_exception_only_7_days(self):
        self.assertEqual(self.run_gate(3, [self.vuln("CRITICAL", "2026-11-18")]).returncode, 0)
        self.assertEqual(self.run_gate(3, [self.vuln("CRITICAL", "2026-11-17")]).returncode, 1)

    def test_no_publication_date_never_excepted(self):
        self.assertEqual(self.run_gate(3, [self.vuln("HIGH", None)]).returncode, 1)
        self.assertEqual(self.run_gate(3, [self.vuln("HIGH", "garbage")]).returncode, 1)

    def test_future_publication_date_not_excepted(self):
        self.assertEqual(self.run_gate(3, [self.vuln("HIGH", "2027-01-01")]).returncode, 1)

    def test_one_old_finding_blocks_even_with_recent_ones(self):
        r = self.run_gate(3, [self.vuln("HIGH", "2026-11-20", "CVE-2026-NEW"),
                              self.vuln("HIGH", "2026-01-01", "CVE-2026-OLD")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("CVE-2026-OLD", r.stdout.split("::error", 1)[1])
        self.assertNotIn("CVE-2026-NEW", r.stdout.split("::error", 1)[1])
        self.assertIn("::warning title=Trivy: temporary exception", r.stdout)

    def test_strict_mode_has_no_exception(self):
        self.assertEqual(self.run_gate(3, [self.vuln("HIGH", "2026-11-24")], strict=True).returncode, 1)

    def test_unreadable_report_blocks(self):
        r = self.run_gate(3, [])                  # trivy says "found", but nothing in the report
        self.assertEqual(r.returncode, 1)
        self.assertIn("scan failed", r.stdout)

    def test_security_update_first_scan_is_strict(self):
        w = (ROOT / ".github/workflows/security-update.yml").read_text(encoding="utf-8")
        first = w[w.index("      - id: trivy\n"):w.index("      - id: relock")]
        self.assertIn("TRIVY_STRICT:", first)
        second = w[w.index("      - id: trivy2"):]
        self.assertNotIn("TRIVY_STRICT", second.split("      - name:", 1)[0])

    def test_trivy_pinned_by_checksum(self):
        s = (ROOT / ".github/scripts/trivy.sh").read_text(encoding="utf-8")
        self.assertRegex(s, r"(?m)^TRIVY_VERSION=\d+\.\d+\.\d+$")
        self.assertRegex(s, r"(?m)^TRIVY_SHA256=[0-9a-f]{64}")
        self.assertIn("sha256sum -c", s)

    def test_trivyignore_entries_have_reason_and_expiry(self):
        p = ROOT / ".trivyignore"
        for line in p.read_text(encoding="utf-8").splitlines() if p.exists() else []:
            entry = line.strip()
            if not entry or entry.startswith("#"):
                continue
            m = re.match(r"^(\S+)\s+exp:(\d{4}-\d{2}-\d{2})\s+#\s*\S.{9,}$", entry)
            self.assertIsNotNone(m, f".trivyignore needs 'ID exp:YYYY-MM-DD  # reason': {entry}")
            self.assertGreater(dt.date.fromisoformat(m.group(2)), dt.date.today(), f"expired: {entry}")



class PatchDayTests(unittest.TestCase):
    """tools/patchday.sh: true exactly on the second Tuesday of every month (Microsoft's Patch Tuesday)."""

    def run_sh(self, day: str) -> int:
        return subprocess.run(["sh", str(ROOT / "tools" / "patchday.sh"), day], capture_output=True).returncode

    def test_second_tuesday_only(self):
        start = dt.date(2026, 11, 1)
        days = [start + dt.timedelta(n) for n in range(800)]
        got = [d for d in days if self.run_sh(d.isoformat()) == 0]
        self.assertEqual(got, [d for d in days if d.weekday() == 1 and 8 <= d.day <= 14])
        self.assertEqual(got[0], dt.date(2026, 11, 10))

    def test_bad_input(self):
        for bad in ("2026-13-01", "morgen", "2026-1-5"):
            self.assertEqual(self.run_sh(bad), 2, bad)


class ZapScanTests(unittest.TestCase):
    """ZAP scan as part of the monthly code audit: schedule, scope, pinning, no secrets (same in all programs)."""

    def setUp(self):
        base = Path(__file__).resolve().parent.parent
        self.yml = (base / ".github" / "workflows" / "zap-scan.yml").read_text(encoding="utf-8")
        self.sh = (base / "tools/zap-scan.sh").read_text(encoding="utf-8")

    def test_only_in_the_week_before_patch_day_or_by_hand(self):
        self.assertRegex(self.yml, r"cron: '\d+ [0-5] \* \* 2'")
        self.assertIn("sh tools/patchday.sh \"$(date -u -d '+7 days' +%F)\"", self.yml)
        self.assertIn("workflow_dispatch:", self.yml)
        paths = self.yml.split("pull_request:")[1].split("\npermissions:")[0]
        for p in re.findall(r"- (\S+)", paths):
            self.assertIn("zap", p.lower(), "pull requests only when the scan itself changes")

    def test_read_only_and_pinned(self):
        self.assertIn("\npermissions: {}\n", self.yml)
        self.assertNotIn(": write", self.yml)
        for u in re.findall(r"uses: (\S+)", self.yml):
            self.assertRegex(u, r"@[0-9a-f]{40}$")
        self.assertRegex(self.yml, r"ZAP_IMAGE: ghcr\.io/zaproxy/zaproxy:stable@sha256:[0-9a-f]{64}\n")

    def test_script_throwaway_container_no_login_alerts_in_log(self):
        self.assertTrue(self.sh.startswith("#!/bin/sh"))
        self.assertIn('-t "$scheme://$APP:$APP_PORT"', self.sh)
        self.assertIn('OUT="$(cd "$OUT" && pwd)"', self.sh)
        self.assertIn("scanner.maxScanDurationInMins=$MINUTES", self.sh)
        self.assertNotRegex(self.sh, r"(?i)--auth|password=")
        self.assertIn("ZAP-ALERTS-BEGIN", self.sh)
        self.assertIn("ZAP-ALERTS-END", self.sh)

if __name__ == "__main__":
    unittest.main()
