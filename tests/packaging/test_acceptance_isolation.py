#!/usr/bin/env python3
"""Verify acceptance context ownership without invoking Docker or networking."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/test_deb_package.sh"
FAKE_DOCKER = '''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
if args[0] == "build":
    tag = args[args.index("--tag") + 1]
    context = Path(args[-1])
    payload = (context / "skan.deb").read_text()
    records = Path(os.environ["FAKE_DOCKER_RECORDS"])
    (records / (tag + ".json")).write_text(json.dumps([str(context), payload]))
    deadline = time.monotonic() + 5
    while len(list(records.glob("*.json"))) < 2:
        if time.monotonic() >= deadline:
            sys.exit("second build did not reach barrier")
        time.sleep(0.02)
    if (context / "skan.deb").read_text() != payload:
        sys.exit("package context changed during build")
'''


class AcceptanceIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.repo = self.work / "repo"
        self.script = self.repo / "scripts/test_deb_package.sh"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.script)
        fixtures = self.repo / "tests/packaging/fixtures"
        fixtures.mkdir(parents=True)
        (fixtures / "fixture.txt").write_text("fixture")
        self.dockerfile = fixtures.parent / "Dockerfile.acceptance"
        self.dockerfile.write_text("fixture")
        (fixtures.parent / "deb_acceptance.sh").write_text("fixture")
        self.records = self.work / "records"
        self.records.mkdir()
        self.contexts = self.work / "contexts"
        self.contexts.mkdir()
        fake_bin = self.work / "bin"
        fake_bin.mkdir()
        docker = fake_bin / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.env = {**os.environ, "PATH": str(fake_bin) + os.pathsep + os.environ["PATH"],
                    "TMPDIR": str(self.contexts), "FAKE_DOCKER_RECORDS": str(self.records)}

    def run_acceptance(self, payload):
        package = self.work / (payload + ".deb")
        package.write_text(payload)
        return subprocess.run(["bash", str(self.script), str(package)], env=self.env,
                              capture_output=True, text=True, timeout=15, check=False)

    def test_parallel_runs_have_distinct_contexts_and_tags(self):
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(self.run_acceptance, ("first", "second")))
        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr)
        records = [json.loads(p.read_text()) for p in self.records.glob("*.json")]
        self.assertEqual(len(records), 2)
        self.assertEqual(len({record[0] for record in records}), 2)
        self.assertEqual({record[1] for record in records}, {"first", "second"})
        self.assertEqual(list(self.contexts.iterdir()), [])

    def test_failed_setup_removes_context_before_docker(self):
        self.dockerfile.unlink()
        result = self.run_acceptance("failed")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.records.iterdir()), [])
        self.assertEqual(list(self.contexts.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
