import glob
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "quindecagon", "scripts")


def _load_dashboard_module():
    path = os.path.join(SCRIPTS_DIR, "generate_html_dashboard.py")
    spec = importlib.util.spec_from_file_location("generate_html_dashboard", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestScriptsAndDashboard(unittest.TestCase):
    def test_all_shell_scripts_have_valid_bash_syntax(self):
        scripts = sorted(glob.glob(os.path.join(SCRIPTS_DIR, "*.sh")))
        self.assertGreater(len(scripts), 0)
        for script in scripts:
            res = subprocess.run(
                ["bash", "-n", script], capture_output=True, text=True, check=False
            )
            self.assertEqual(
                res.returncode,
                0,
                msg=f"Syntax error in {script}: {res.stderr}",
            )

    def test_discover_containers_parses_and_filters(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "backup"))
            os.makedirs(os.path.join(tmpdir, "docs"))

            with open(
                os.path.join(tmpdir, "nextflow.config"), "w", encoding="utf-8"
            ) as f:
                f.write(
                    "process {\n"
                    "  container = 'quay.io/biocontainers/multiqc:1.33'\n"
                    '  container = "docker://docker.io/org/tool@sha256:abc"\n'
                    "  container = '--help/x'\n"
                    "  container = 'registry.io/foo/../bar:1'\n"
                    "  // container = 'ignored/img:1'\n"
                    "}\n"
                )
            with open(
                os.path.join(tmpdir, "backup", "old.config"), "w", encoding="utf-8"
            ) as f:
                f.write("container = 'backup/img:old'\n")
            with open(
                os.path.join(tmpdir, "docs", "example.config"), "w", encoding="utf-8"
            ) as f:
                f.write("container = 'docs/img:example'\n")

            script = os.path.join(SCRIPTS_DIR, "discover_containers.sh")
            res = subprocess.run(
                ["bash", script, tmpdir],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            output_lines = [
                line.strip()
                for line in res.stdout.splitlines()
                if "/" in line and not line.startswith("🔍")
            ]
            self.assertEqual(
                output_lines,
                [
                    "quay.io/biocontainers/multiqc:1.33",
                ],
            )

    def test_dashboard_generation_and_gitleaks_bypass_override(self):
        dashboard = _load_dashboard_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_dir = os.path.join(tmpdir, "raw")
            os.makedirs(raw_dir)
            out_html = os.path.join(tmpdir, "report.html")

            payloads = {
                "metadata.json": {
                    "pipeline_name": "demo-pipe",
                    "pipeline_path": "/tmp/demo-pipe",
                    "run_command": "quindecagon audit /tmp/demo-pipe",
                },
                "gitleaks.json": {"status": "skipped", "reason": "Disabled"},
                "reproducibility.json": {"status": "passed"},
                "nf_config_validation.json": {"status": "passed"},
                "nfcore_lint.json": {"status": "passed"},
                "semgrep.json": {"status": "passed"},
                "bandit.json": {"status": "passed"},
                "flake8.json": {"status": "passed"},
                "black.json": {"status": "passed"},
                "r_audit.json": {"status": "passed"},
            }
            for filename, content in payloads.items():
                with open(os.path.join(raw_dir, filename), "w", encoding="utf-8") as f:
                    json.dump(content, f)

            dashboard.generate_dashboard(raw_dir, out_html)

            self.assertTrue(os.path.exists(out_html))
            with open(out_html, "r", encoding="utf-8") as f:
                html_text = f.read()
            self.assertIn("FAILED / BLOCKED", html_text)
            self.assertIn("HIPAA compliance breach", html_text)
            self.assertNotIn("cdn.tailwindcss.com", html_text)

    def test_dashboard_escapes_xss_loads_bandit_raw_and_handles_skip_trivy(self):
        dashboard = _load_dashboard_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_dir = os.path.join(tmpdir, "raw")
            os.makedirs(raw_dir)
            out_html = os.path.join(tmpdir, "report.html")

            img = "quay.io/org/app:1.0"
            safe_img = "quay.io_org_app_1.0"
            with open(os.path.join(raw_dir, "images.txt"), "w", encoding="utf-8") as f:
                f.write(img + "\n")

            payloads = {
                "metadata.json": {
                    "pipeline_name": "<script>alert(1)</script>",
                    "pipeline_path": "/tmp/demo-pipe",
                    "run_command": "quindecagon audit /tmp/demo-pipe",
                },
                "images.txt": None,
                "gitleaks.json": {"status": "passed"},
                "gitleaks_findings.json": [
                    {
                        "File": "bin/<img src=x onerror=alert(2)>.py",
                        "StartLine": 4,
                        "RuleID": "test-rule",
                        "Description": "</script><script>alert(3)</script>",
                    }
                ],
                "trivy.json": {"status": "skipped", "reason": "User skipped"},
                "snyk.json": {"status": "passed"},
                f"snyk_{safe_img}.json": {"vulnerabilities": []},
                "docker_scout.json": {"status": "skipped"},
                "syft_grype.json": {"status": "passed"},
                f"grype_{safe_img}.json": {"matches": []},
                f"sbom_{safe_img}.spdx.json": {"spdxVersion": "SPDX-2.3"},
                "cosign.json": {"status": "skipped"},
                "reproducibility.json": {"status": "failed"},
                "nf_config_validation.json": {"status": "passed"},
                "nfcore_lint.json": {"status": "failed"},
                "semgrep.json": {"status": "passed"},
                "bandit.json": {"status": "failed", "issues": 1, "high": 1},
                "bandit_raw.json": {
                    "results": [
                        {
                            "filename": "bin/bad.py",
                            "line_number": 12,
                            "issue_severity": "HIGH",
                            "issue_text": "subprocess call with shell=True",
                        }
                    ]
                },
                "flake8.json": {"status": "passed"},
                "black.json": {"status": "passed"},
                "r_audit.json": {
                    "status": "warning",
                    "issues": 1,
                    "has_r_manifest": True,
                },
                "r_audit_raw.json": {
                    "linters": [],
                    "vulnerabilities": [
                        {
                            "package": "vulnR",
                            "version": "1.0",
                            "description": "known CVE",
                        }
                    ],
                    "risks": [],
                },
            }
            for filename, content in payloads.items():
                if content is None:
                    continue
                with open(os.path.join(raw_dir, filename), "w", encoding="utf-8") as f:
                    json.dump(content, f)

            dashboard.generate_dashboard(raw_dir, out_html)

            with open(out_html, "r", encoding="utf-8") as f:
                html_text = f.read()

            self.assertNotIn("<script>alert(1)</script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
            self.assertNotIn("<img src=x onerror=alert(2)>", html_text)
            self.assertNotIn("</script><script>alert(3)</script>", html_text)
            self.assertIn("subprocess call with shell=True", html_text)
            self.assertIn("vulnR", html_text)
            self.assertIn(img, html_text)
            self.assertNotIn("Complete verification blank", html_text)
            self.assertNotIn(
                '<span>nf-core lint</span><span class="text-emerald-600 font-extrabold">PASSED</span>',
                html_text,
            )
            self.assertNotIn(
                '<span>CAP MOM.36000</span><span class="text-emerald-600">VERIFIED</span>',
                html_text,
            )

    def test_checker_scripts_isolate_untrusted_configs(self):
        with open(os.path.join(SCRIPTS_DIR, "run_r_audit.sh"), encoding="utf-8") as f:
            r_script = f.read()
        self.assertIn("parse_settings = FALSE", r_script)

        with open(os.path.join(SCRIPTS_DIR, "run_flake8.sh"), encoding="utf-8") as f:
            flake8_script = f.read()
        self.assertIn("--isolated", flake8_script)

        with open(os.path.join(SCRIPTS_DIR, "run_gitleaks.sh"), encoding="utf-8") as f:
            gitleaks_script = f.read()
        self.assertIn("config/gitleaks.toml", gitleaks_script)
        self.assertIn("--gitleaks-ignore-path=/dev/null", gitleaks_script)
        self.assertNotIn("txt)", gitleaks_script)

    def test_docker_run_splits_static_and_container_phases(self):
        with open(os.path.join(SCRIPTS_DIR, "docker_run.sh"), encoding="utf-8") as f:
            docker_run = f.read()
        self.assertIn("--network=none", docker_run)
        self.assertIn("run_all_checks.sh --phase static /target", docker_run)
        self.assertIn("run_all_checks.sh --phase containers /tmp", docker_run)
        phase2 = docker_run.split("Phase 2/2", 1)[1]
        self.assertNotIn("/target:ro", phase2)

    def test_check_reproducibility_blocks_decoy_hash_comment(self):
        script = os.path.join(SCRIPTS_DIR, "check_reproducibility.sh")
        sha = "a" * 64
        with tempfile.TemporaryDirectory() as tmpdir:
            pipe_dir = os.path.join(tmpdir, "pipeline")
            raw_dir = os.path.join(tmpdir, "raw")
            os.makedirs(pipe_dir)
            os.makedirs(raw_dir)
            with open(
                os.path.join(pipe_dir, "nextflow.lock"), "w", encoding="utf-8"
            ) as f:
                f.write("locked\n")
            with open(
                os.path.join(pipe_dir, "nextflow.config"), "w", encoding="utf-8"
            ) as f:
                f.write(
                    f"// container = 'quay.io/org/decoy@sha256:{sha}'\n"
                    "container = 'quay.io/org/tool:1.0'\n"
                )
            env = dict(os.environ, PIPELINE_DIR=pipe_dir, RAW_DIR=raw_dir)
            res = subprocess.run(
                ["bash", script], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            with open(
                os.path.join(raw_dir, "reproducibility.json"), encoding="utf-8"
            ) as f:
                data = json.load(f)
            self.assertEqual(data["status"], "failed")
            self.assertFalse(data["container_hashes"])
            self.assertEqual(data["unpinned_count"], 1)

            with open(
                os.path.join(pipe_dir, "nextflow.config"), "w", encoding="utf-8"
            ) as f:
                f.write(f"container = 'quay.io/org/tool@sha256:{sha}'\n")
            res2 = subprocess.run(
                ["bash", script], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            with open(
                os.path.join(raw_dir, "reproducibility.json"), encoding="utf-8"
            ) as f:
                data2 = json.load(f)
            self.assertEqual(data2["status"], "passed")
            self.assertTrue(data2["container_hashes"])
            self.assertEqual(data2["unpinned_count"], 0)

    def test_dashboard_respects_failed_summary_and_cosign_unsigned(self):
        dashboard = _load_dashboard_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_dir = os.path.join(tmpdir, "raw")
            os.makedirs(raw_dir)
            out_html = os.path.join(tmpdir, "report.html")
            payloads = {
                "metadata.json": {
                    "pipeline_name": "fail-pipe",
                    "pipeline_path": "/tmp/fail-pipe",
                    "run_command": "quindecagon audit /tmp/fail-pipe",
                },
                "trivy.json": {"status": "failed"},
                "cosign.json": {"status": "warning", "signed": 0, "unsigned": 1},
                "gitleaks.json": {"status": "passed"},
                "reproducibility.json": {"status": "passed"},
                "nf_config_validation.json": {"status": "passed"},
                "nfcore_lint.json": {"status": "passed"},
                "semgrep.json": {"status": "passed"},
                "bandit.json": {"status": "passed"},
                "flake8.json": {"status": "passed"},
                "black.json": {"status": "passed"},
                "r_audit.json": {"status": "passed"},
            }
            for filename, content in payloads.items():
                with open(os.path.join(raw_dir, filename), "w", encoding="utf-8") as f:
                    json.dump(content, f)

            dashboard.generate_dashboard(raw_dir, out_html)
            with open(out_html, "r", encoding="utf-8") as f:
                html_text = f.read()
            self.assertIn("Systemic failure in Domain A: Trivy, Cosign", html_text)


if __name__ == "__main__":
    unittest.main()
