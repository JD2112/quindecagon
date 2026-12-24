import unittest

from quindecagon import scoring


class TestScoring(unittest.TestCase):
    def test_is_cosign_verified_rejects_failures_and_accepts_valid(self):
        self.assertFalse(scoring.is_cosign_verified(""))
        self.assertFalse(
            scoring.is_cosign_verified("Error: signature could not be verified")
        )
        self.assertFalse(
            scoring.is_cosign_verified("Verification for img:1 failed: not verified")
        )
        self.assertFalse(
            scoring.is_cosign_verified("Verification for img:1\nError: invalid cert")
        )
        self.assertTrue(
            scoring.is_cosign_verified(
                "Verification for quay.io/biocontainers/multiqc:1.33 --\n"
                "The following checks were performed on each of these signatures:"
            )
        )

    def test_filter_gitleaks_findings_filters_and_deduplicates(self):
        raw = [
            {"File": "docs/guide.md", "StartLine": 1, "RuleID": "generic-api-key"},
            {"File": "reports/out.json", "StartLine": 2, "RuleID": "generic-api-key"},
            {"File": "assets/logo.png", "StartLine": 3, "RuleID": "generic-api-key"},
            {"File": ".git/config", "StartLine": 4, "RuleID": "generic-api-key"},
            {
                "File": ".github/workflows/ci.yml",
                "StartLine": 5,
                "RuleID": "generic-api-key",
            },
            {
                "File": "src/my_docs/secrets.py",
                "StartLine": 6,
                "RuleID": "generic-api-key",
            },
            {"File": "bin/run.py", "StartLine": 10, "RuleID": "aws-access-token"},
            {"File": "bin/run.py", "StartLine": 10, "RuleID": "aws-access-token"},
            {"File": "bin/other.py", "StartLine": 5, "RuleID": "aws-access-token"},
        ]
        filtered = scoring.filter_gitleaks_findings(raw)
        self.assertEqual(
            [(f["File"], f["StartLine"]) for f in filtered],
            [
                (".github/workflows/ci.yml", 5),
                ("src/my_docs/secrets.py", 6),
                ("bin/run.py", 10),
                ("bin/other.py", 5),
            ],
        )

    def test_evaluate_clinical_compliance_levels_and_overrides(self):
        all_pass = {
            "A": [("Trivy", "Passed")],
            "B": [("Reproducibility Gate", "Passed")],
            "C": [("Bandit", "Passed")],
            "D": [("Gitleaks", "Passed")],
        }
        res_pass = scoring.evaluate_clinical_compliance(all_pass)
        self.assertEqual(res_pass["level"], "APPROVED")
        self.assertEqual(res_pass["short_level"], "VERIFIED")

        fail_d = dict(all_pass)
        fail_d["D"] = [("Gitleaks", "Failed")]
        res_fail_d = scoring.evaluate_clinical_compliance(fail_d)
        self.assertEqual(res_fail_d["level"], "FAILED / BLOCKED")
        self.assertEqual(res_fail_d["short_level"], "FAILED")

        skip_d = dict(all_pass)
        skip_d["D"] = [("Gitleaks", "Skipped")]
        res_skip_d = scoring.evaluate_clinical_compliance(skip_d)
        self.assertEqual(res_skip_d["level"], "FAILED / BLOCKED")
        self.assertEqual(res_skip_d["short_level"], "FAILED")

        many_b_skips = dict(all_pass)
        many_b_skips["B"] = [
            ("Reproducibility Gate", "Passed"),
            ("Nextflow Config Validation", "Skipped"),
            ("nf-core lint", "Skipped"),
        ]
        res_cap = scoring.evaluate_clinical_compliance(many_b_skips)
        self.assertEqual(res_cap["level"], "APPROVED WITH LIMITATIONS")
        self.assertEqual(res_cap["short_level"], "CONDITIONAL")

    def test_escape_md_cell_and_escape_latex_text(self):
        md = scoring.escape_md_cell("a|b\nc`d[e]<script>")
        self.assertEqual(md, r"a\|b c\`d\[e\]&lt;script&gt;")

        ltx = scoring.escape_latex_text(r"\input{x} $100% #1 & a_b ~ ^")
        self.assertNotIn(r"\input", ltx)
        self.assertIn(r"\textbackslash{}\{x\}", ltx.replace("input", ""))
        self.assertIn(r"\$100\%", ltx)
        self.assertIn(r"\#1 \& a\_b", ltx)
        self.assertIn(r"\textasciitilde{}", ltx)
        self.assertIn(r"\textasciicircum{}", ltx)


if __name__ == "__main__":
    unittest.main()
