import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


class ConfigTests(unittest.TestCase):
    def test_sources_json_valid(self):
        with open(os.path.join(ROOT, "sources.json")) as f:
            data = json.load(f)
        self.assertEqual(data["schema"], 1)
        names = {s["name"] for s in data["sources"]}
        for required in ("evoker", "kowx712", "rawbin", "lonix", "lengkey"):
            self.assertIn(required, names)
        self.assertIn("crl", data["google"])
        self.assertIn("roots", data["google"])

    def test_scripts_compile(self):
        for name in ("keybox_verify.py", "keybox_fetch.py", "keybox_select.py", "keybox_report.py"):
            path = os.path.join(SCRIPTS, name)
            self.assertTrue(os.path.isfile(path), path)
            res = subprocess.run([sys.executable, "-m", "py_compile", path], capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))

    def test_verify_and_fetch_help(self):
        for name in ("keybox_verify.py", "keybox_fetch.py", "keybox_select.py", "keybox_report.py"):
            path = os.path.join(SCRIPTS, name)
            res = subprocess.run([sys.executable, path, "--help"], capture_output=True)
            self.assertEqual(res.returncode, 0, name + ": " + res.stderr.decode("utf-8", "replace"))

    def test_skill_frontmatter(self):
        with open(os.path.join(ROOT, "SKILL.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertTrue(text.startswith("---\n"))
        front = text.split("---\n", 2)[1]
        self.assertIn("name: keybox-sentinel", front)
        self.assertIn("description:", front)


if __name__ == "__main__":
    unittest.main()
