"""Shared compliance scoring, parsing, and integrity helpers for quindecagon."""

import glob
import hashlib
import json
import os

BINARY_OR_REPORT_EXTS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bam",
    ".sam",
    ".bai",
    ".fastq",
    ".fq",
    ".vcf",
    ".qmd",
    ".html",
    ".css",
    ".svg",
    ".webp",
    ".lock",
)

IGNORED_SECRET_ROOTS = frozenset(
    {
        "reports",
        "report-check",
        ".git",
        "docs",
        "site",
    }
)


def filter_gitleaks_findings(raw_findings):
    """Filter out binary/report/docs paths and deduplicate by (File, StartLine, RuleID)."""
    if not isinstance(raw_findings, list):
        return []
    seen = set()
    active = []
    for finding in raw_findings:
        if not isinstance(finding, dict):
            continue
        filepath = finding.get("File", "")
        norm = filepath.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        top_segment = norm.split("/", 1)[0]
        if (
            filepath.lower().endswith(BINARY_OR_REPORT_EXTS)
            or top_segment in IGNORED_SECRET_ROOTS
            or norm.startswith("containers/docker/")
        ):
            continue
        key = (filepath, finding.get("StartLine", ""), finding.get("RuleID", ""))
        if key not in seen:
            seen.add(key)
            active.append(finding)
    return active


def is_cosign_verified(text):
    """Return True only when cosign verify output indicates a valid verification."""
    if not text:
        return False
    lower = text.lower()
    if "not verified" in lower or "could not be verified" in lower:
        return False
    return "Verification for" in text and "Error" not in text


def parse_sarif_docker_scout(path):
    """Parse a Docker Scout SARIF JSON file and return C/H/M/L counts."""
    counts = {"C": 0, "H": 0, "M": 0, "L": 0}
    try:
        with open(path, "r", encoding="utf-8") as f:
            sarif = json.load(f)

        rules_map = {}
        for run in sarif.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            for rule in driver.get("rules", []):
                rule_id = rule.get("id")
                if rule_id:
                    rules_map[rule_id] = rule

            for res in run.get("results", []):
                rule_id = res.get("ruleId")
                rule = rules_map.get(rule_id, {}) if rule_id else {}

                severity = None
                tags = rule.get("properties", {}).get("tags", [])
                for tag in tags:
                    if "severity:" in tag.lower():
                        parts = tag.split(":", 1)
                        if len(parts) > 1:
                            severity = parts[1].strip().upper()
                            break

                if not severity:
                    severity = res.get("properties", {}).get("cvssv3_severity")
                if not severity:
                    severity = rule.get("properties", {}).get("cvssv3_severity")
                if not severity:
                    cvss = res.get("properties", {}).get("cvssv3_score") or rule.get(
                        "properties", {}
                    ).get("cvssv3_score")
                    if cvss is not None:
                        try:
                            score = float(cvss)
                            if score >= 9.0:
                                severity = "CRITICAL"
                            elif score >= 7.0:
                                severity = "HIGH"
                            elif score >= 4.0:
                                severity = "MEDIUM"
                            else:
                                severity = "LOW"
                        except (ValueError, TypeError):
                            pass
                if not severity:
                    level = res.get("level", "warning").lower()
                    if level == "error":
                        severity = "HIGH"
                    elif level == "warning":
                        severity = "MEDIUM"
                    else:
                        severity = "LOW"

                if severity:
                    upper = severity.strip().upper()
                    if "CRIT" in upper:
                        counts["C"] += 1
                    elif "HIGH" in upper:
                        counts["H"] += 1
                    elif "MED" in upper:
                        counts["M"] += 1
                    elif "LOW" in upper:
                        counts["L"] += 1
    except Exception:
        pass
    return counts


def generate_report_fingerprint(raw_dir):
    """Compute a SHA-256 digest over all sorted raw telemetry files in raw_dir."""
    try:
        files = sorted(glob.glob(os.path.join(raw_dir, "*")))
        hasher = hashlib.sha256()
        for fpath in files:
            if (
                os.path.isfile(fpath)
                and not fpath.endswith("report.html")
                and not fpath.endswith("report.pdf")
            ):
                with open(fpath, "rb") as f:
                    hasher.update(f.read())
        return hasher.hexdigest()
    except Exception:
        return "N/A"


def evaluate_clinical_compliance(domain_tools):
    """Evaluate the 4-level clinical compliance verdict and bypass overrides.

    domain_tools maps each domain key ('A', 'B', 'C', 'D') to a sequence of
    (tool_name, status) pairs.
    """
    domains = ["A", "B", "C", "D"]
    failed_per_domain = {
        dom: [name for name, stat in domain_tools.get(dom, []) if stat == "Failed"]
        for dom in domains
    }
    total_failed_tools = sum(len(fails) for fails in failed_per_domain.values())
    failed_domains_count = sum(1 for fails in failed_per_domain.values() if fails)
    skipped_tools = [
        name
        for dom in domains
        for name, stat in domain_tools.get(dom, [])
        if stat == "Skipped"
    ]
    warned_tools = [
        name
        for dom in domains
        for name, stat in domain_tools.get(dom, [])
        if stat == "Warning"
    ]

    if total_failed_tools > 2 and failed_domains_count >= 2:
        level = "FAILED / BLOCKED"
        short_level = "FAILED"
        emoji = "🔴"
        css_class = "failed"
        impact = (
            "Immediate Pipeline Suspension. Disallowed for patient diagnostics "
            "under CAP/CLIA guidelines."
        )
    elif (total_failed_tools > 1 and failed_domains_count > 1) or any(
        len(fails) >= 2 for fails in failed_per_domain.values()
    ):
        level = "WARNING"
        short_level = "WARNING"
        emoji = "🟠"
        css_class = "warning"
        impact = (
            "Systemic Quality Risks. Requires urgent Laboratory Director review "
            "and remediation before re-validation."
        )
    elif total_failed_tools == 1:
        level = "APPROVED WITH LIMITATIONS"
        short_level = "CONDITIONAL"
        emoji = "🟡"
        css_class = "warning"
        impact = (
            "Conditional Clinical Use Allowed. Requires a documented 30-day "
            "Corrective and Preventive Action (CAPA) plan for the isolated failure."
        )
    else:
        level = "APPROVED"
        short_level = "VERIFIED"
        emoji = "🟢"
        css_class = "passed"
        impact = (
            "Full Clinical Certification. The pipeline satisfies core validation "
            "gates and is certified for patient diagnostics."
        )

    domain_unverified = any(
        sum(
            1
            for _name, stat in domain_tools.get(dom, [])
            if stat in ("Passed", "Failed", "Warning")
        )
        == 0
        for dom in domains
    )
    skipped_per_domain = {
        dom: sum(1 for _name, stat in domain_tools.get(dom, []) if stat == "Skipped")
        for dom in domains
    }

    bypass_override_failed = False
    bypass_override_limitations = False
    bypass_override_reasons = []

    if failed_per_domain["D"]:
        bypass_override_failed = True
        bypass_override_reasons.append(
            "HIPAA compliance breach: Active secrets or credentials detected "
            "(Gitleaks failed)."
        )
    if skipped_per_domain["D"] > 0:
        bypass_override_failed = True
        bypass_override_reasons.append(
            "HIPAA compliance breach: Secrets and Credentials scanning "
            "(Gitleaks) bypassed."
        )
    if skipped_per_domain["B"] > 1:
        bypass_override_limitations = True
        bypass_override_reasons.append(
            "Reproducibility validation severely restricted "
            f"({skipped_per_domain['B']} skipped in Domain B)."
        )
    if skipped_per_domain["A"] > 2:
        bypass_override_limitations = True
        bypass_override_reasons.append(
            "Supply Chain validation severely restricted "
            f"({skipped_per_domain['A']} skipped in Domain A)."
        )
    if skipped_per_domain["C"] > 2:
        bypass_override_limitations = True
        bypass_override_reasons.append(
            "Static code integrity checks severely restricted "
            f"({skipped_per_domain['C']} skipped in Domain C)."
        )
    if domain_unverified:
        bypass_override_failed = True
        bypass_override_reasons.append(
            "Complete verification blank: One or more clinical domains have zero "
            "active checkers (100% skipped)."
        )

    if bypass_override_failed:
        level = "FAILED / BLOCKED"
        short_level = "FAILED"
        emoji = "🔴"
        css_class = "failed"
        impact = (
            "Immediate Pipeline Suspension. Disallowed for patient diagnostics "
            "under CAP/CLIA guidelines due to complete domain bypasses."
        )
    elif bypass_override_limitations and level == "APPROVED":
        level = "APPROVED WITH LIMITATIONS"
        short_level = "CONDITIONAL"
        emoji = "🟡"
        css_class = "warning"
        impact = (
            "Conditional Clinical Use Allowed. Restricting quality gates "
            "(e.g. domain bypasses) limits clinical accreditation."
        )

    return {
        "level": level,
        "short_level": short_level,
        "emoji": emoji,
        "css_class": css_class,
        "impact": impact,
        "failed_per_domain": failed_per_domain,
        "skipped_tools": skipped_tools,
        "warned_tools": warned_tools,
        "bypass_override_reasons": bypass_override_reasons,
        "domain_unverified": domain_unverified,
    }


def escape_md_cell(value):
    """Sanitize untrusted text for safe placement inside a Markdown table cell."""
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return (
        text.replace("|", "\\|")
        .replace("`", "\\`")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def escape_latex_text(value):
    """Escape LaTeX special characters in a single pass so untrusted text cannot inject commands."""
    import re

    text = str(value if value is not None else "")
    table = {
        "\\": r"\textbackslash{}",
        "{": r"\{",
        "}": r"\}",
        "$": r"\$",
        "%": r"\%",
        "#": r"\#",
        "&": r"\&",
        "_": r"\_",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return re.sub(r"[\\{}$%#&_~^]", lambda m: table[m.group(0)], text)
