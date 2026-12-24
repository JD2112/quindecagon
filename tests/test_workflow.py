import os
import tempfile
import unittest

from quindecagon import __version__, workflow


class TestWorkflow(unittest.TestCase):
    def test_detect_github_repo_from_nextflow_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "nextflow.config")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write("manifest {\n  name = 'org/my-pipeline'\n}\n")
            self.assertEqual(workflow.detect_github_repo(tmpdir), "org/my-pipeline")

    def test_reusable_workflow_references_central_workflow(self):
        content = workflow.get_reusable_workflow_yaml()
        self.assertIn(
            "JD2112/quindecagon/.github/workflows/pipeline-audit.yml@main",
            content,
        )

    def test_standalone_workflow_redacts_gitleaks_and_omits_raw_json_artifacts(self):
        content = workflow.get_standalone_workflow_yaml()
        self.assertIn('"--redact"', content)
        self.assertIn('"--config=/app/config/gitleaks.toml"', content)
        self.assertIn('"--gitleaks-ignore-path=/dev/null"', content)
        self.assertIn('"--isolated"', content)
        self.assertIn("persist-credentials: false", content)
        self.assertIn(f"jd21/quindecagon:{__version__}", content)
        self.assertNotIn("options: --user root", content)
        self.assertIn("contents: read", content)
        self.assertIn("deploy-badges:", content)
        self.assertIn("needs: quindecagon-audit", content)
        self.assertIn("actions/download-artifact@v4", content)
        upload_section = content.split("Upload Audit Artifacts", 1)[1].split(
            "Deploy Badges", 1
        )[0]
        self.assertNotIn("*.json", upload_section)
        self.assertIn("sbom.spdx.json", upload_section)
        self.assertIn("flake8.json", upload_section)

    def test_create_workflow_rejects_readme_symlink_outside_target(self):
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            tempfile.TemporaryDirectory() as outside,
        ):
            secret_file = os.path.join(outside, "victim.md")
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write("# Outside File\n")
            os.symlink(secret_file, os.path.join(tmpdir, "README.md"))

            rc = workflow.create_workflow(
                target_dir=tmpdir, repo="org/pipe", force=True
            )
            self.assertEqual(rc, 1)
            with open(secret_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "# Outside File\n")

    def test_inject_badges_insert_and_idempotent_update(self):
        readme = "# My Pipeline\n\nSome description.\n"
        block_v1 = workflow.get_badges_block("org", "pipe", branch="badges")
        updated_once, _ = workflow.inject_badges(readme, block_v1)

        self.assertIn(workflow.BADGES_START_MARKER, updated_once)
        self.assertIn(workflow.BADGES_END_MARKER, updated_once)
        self.assertEqual(updated_once.count(workflow.BADGES_START_MARKER), 1)

        block_v2 = workflow.get_badges_block("org", "pipe", branch="audit-badges")
        updated_twice, _ = workflow.inject_badges(updated_once, block_v2)

        self.assertEqual(updated_twice.count(workflow.BADGES_START_MARKER), 1)
        self.assertEqual(updated_twice.count(workflow.BADGES_END_MARKER), 1)
        self.assertIn("audit-badges", updated_twice)
        self.assertNotIn("/badges/", updated_twice)

    def test_create_workflow_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            readme_path = os.path.join(tmpdir, "README.md")
            original = "# Demo Pipeline\n"
            with open(readme_path, "w", encoding="utf-8") as f:
                f.write(original)

            rc = workflow.create_workflow(
                target_dir=tmpdir, repo="org/demo", dry_run=True
            )
            self.assertEqual(rc, 0)
            wf_path = os.path.join(
                tmpdir, ".github", "workflows", "quindecagon-audit.yml"
            )
            self.assertFalse(os.path.exists(wf_path))
            with open(readme_path, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), original)

    def test_create_workflow_creates_files_and_injects_badges(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            readme_path = os.path.join(tmpdir, "README.md")
            with open(readme_path, "w", encoding="utf-8") as f:
                f.write("# Demo Pipeline\n")

            rc = workflow.create_workflow(
                target_dir=tmpdir, repo="org/pipe", force=True
            )
            self.assertEqual(rc, 0)

            wf_path = os.path.join(
                tmpdir, ".github", "workflows", "quindecagon-audit.yml"
            )
            self.assertTrue(os.path.exists(wf_path))
            with open(readme_path, "r", encoding="utf-8") as f:
                self.assertIn(workflow.BADGES_START_MARKER, f.read())

    def test_create_workflow_missing_dir_returns_error(self):
        rc = workflow.create_workflow(target_dir="/nonexistent/path/quindecagon-test")
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
