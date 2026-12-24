import os
import tempfile
import unittest

from quindecagon import discover


class TestDiscover(unittest.TestCase):
    def test_extract_images_handles_quotes_multiline_and_ternary(self):
        sha = "a" * 64
        text = f"""
        process {{
          // container = 'ignored/commented:1.0'
          # container = 'ignored/hash:1.0'
          /* container = 'ignored/block:1.0' */
          container = 'quay.io/biocontainers/multiqc:1.33'
          container =
            "docker://docker.io/org/tool@sha256:{sha}"
          container = \"\"\"ghcr.io/org/triple:2.0\"\"\"
          container = workflow.containerEngine == 'singularity'
            ? 'https://depot.galaxyproject.org/singularity/fastqc'
            : 'biocontainers/fastqc:0.12.1'
          container = '--help/x'
          container = 'registry.io/a/../b:1'
          container = '${{params.image}}'
        }}
        """
        found = discover.extract_images_from_text(text)
        self.assertEqual(
            sorted(found),
            [
                "biocontainers/fastqc:0.12.1",
                f"docker.io/org/tool@sha256:{sha}",
                "ghcr.io/org/triple:2.0",
                "quay.io/biocontainers/multiqc:1.33",
            ],
        )

    def test_discover_containers_prunes_backup_and_docs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "backup"))
            os.makedirs(os.path.join(tmpdir, "docs"))
            with open(
                os.path.join(tmpdir, "nextflow.config"), "w", encoding="utf-8"
            ) as f:
                f.write("process { container = 'quay.io/org/active:1.0' }\n")
            with open(
                os.path.join(tmpdir, "backup", "old.config"), "w", encoding="utf-8"
            ) as f:
                f.write("container = 'quay.io/org/backup:1.0'\n")
            with open(
                os.path.join(tmpdir, "docs", "demo.nf"), "w", encoding="utf-8"
            ) as f:
                f.write("container = 'quay.io/org/docs:1.0'\n")

            os.environ["QUIND_SKIP_NEXTFLOW_CONFIG"] = "1"
            try:
                found = discover.discover_containers(tmpdir)
            finally:
                os.environ.pop("QUIND_SKIP_NEXTFLOW_CONFIG", None)

            self.assertEqual(found, ["quay.io/org/active:1.0"])


if __name__ == "__main__":
    unittest.main()
