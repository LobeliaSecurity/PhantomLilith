"""Checks that change nothing: syntax, -WhatIf, and refusal of unowned VMs."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "vm"
POWERSHELL = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"


def run(*arguments):
    return subprocess.run(
        [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *arguments],
        capture_output=True,
        timeout=60,
    )


class VmScriptTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base / "vms"
        self.config = self.base / "config.json"
        self.config.write_text(json.dumps({"vms": {"lab1": {}}}), encoding="utf-8")

    def test_scripts_parse(self):
        for path in SCRIPTS.glob("*.ps*1"):
            with self.subTest(path.name):
                command = (
                    "$e = $null; [void][Management.Automation.Language.Parser]::ParseFile("
                    f"'{path}', [ref]$null, [ref]$e); $e | Out-String; exit $e.Count"
                )
                result = run("-Command", command)
                self.assertEqual(result.returncode, 0, result.stdout)

    def test_whatif_changes_nothing(self):
        config = ("-Config", str(self.config))
        for script, options in {
            "New-AgentVM.ps1": config,
            "Set-AgentVMNetwork.ps1": config,
            "Reset-AgentVM.ps1": config,
            "Remove-AgentVM.ps1": (),
        }.items():
            with self.subTest(script):
                result = run(
                    "-File", str(SCRIPTS / script), "-Name", "lab1", "-Root", str(self.root),
                    *options, "-WhatIf",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"PL-lab1", result.stdout)
                self.assertFalse(self.root.exists())

    def test_unknown_vm_is_refused(self):
        self.root.mkdir()
        result = run(
            "-File", str(SCRIPTS / "Reset-AgentVM.ps1"), "-Name", "lab1",
            "-Config", str(self.config), "-Root", str(self.root), "-Force",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"ledger", result.stderr)
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
