# quindecagon: Clinical Pipeline Integrity & Security Framework

[![quindecagon CI](https://github.com/JD2112/quindecagon/actions/workflows/ci.yml/badge.svg)](https://github.com/JD2112/quindecagon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-0.6.0-007EC6.svg?style=flat-square)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Clinical Compliance](https://img.shields.io/badge/Compliance-CAP%20%2F%20CLIA%20%2F%20HIPAA-7023B0.svg?style=flat-square)](docs/checkers.md)
[![Security Gates](https://img.shields.io/badge/Security%20Gates-15%20Scanners-success.svg?style=flat-square)](#-security-checks)
[![Nextflow](https://img.shields.io/badge/Nextflow-%E2%89%A523.04-4ED8E6.svg?style=flat-square&logo=nextflow&logoColor=black)](https://www.nextflow.io/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg?style=flat-square&logo=docker&logoColor=white)](Dockerfile)
[![DOI](https://zenodo.org/badge/1245704159.svg)](https://doi.org/10.5281/zenodo.20590853)
[![Publish to PyPI](https://github.com/JD2112/quindecagon/actions/workflows/publish-pypi.yml/badge.svg)](https://github.com/JD2112/quindecagon/actions/workflows/publish-pypi.yml)
[![PyPI](https://img.shields.io/pypi/v/quindecagon.svg?color=blue&style=flat-square)](https://pypi.org/project/quindecagon/)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/quindecagon.svg?style=flat-square)](https://pypi.org/project/quindecagon/)
[![Downloads](https://static.pepy.tech/badge/quindecagon)](https://pepy.tech/project/quindecagon)

#### **Supported Security & Compliance Scanners (15-in-1 Suite):**
[![nf-core lint](https://img.shields.io/badge/nf--core_lint-Passed-E04C5E?style=flat-square)](https://nf-co.re/)
[![Flake8](https://img.shields.io/badge/Flake8-Passed-4A90E2?style=flat-square)](https://flake8.pycqa.org/)
[![Black](https://img.shields.io/badge/Black-Passed-000000?style=flat-square)](https://black.readthedocs.io/)
[![lintr](https://img.shields.io/badge/lintr-Passed-276DC3?style=flat-square)](https://lintr.r-lib.org/)
[![Semgrep](https://img.shields.io/badge/Semgrep-Passed-EC1F27?style=flat-square)](https://semgrep.dev/)
[![Bandit](https://img.shields.io/badge/Bandit-Passed-ECA627?style=flat-square)](https://bandit.readthedocs.io/)
[![oysteR](https://img.shields.io/badge/oysteR-Passed-1C69A5?style=flat-square)](https://github.com/stephaniehicks/oysteR)
[![Syft](https://img.shields.io/badge/Syft-Passed-002D62?style=flat-square)](https://github.com/anchore/syft)
[![Cosign](https://img.shields.io/badge/Cosign-Passed-3075B4?style=flat-square)](https://github.com/sigstore/cosign)
[![Trivy](https://img.shields.io/badge/Trivy-Passed-00A3A6?style=flat-square)](https://trivy.dev/)
[![Snyk](https://img.shields.io/badge/Snyk-Passed-4C578F?style=flat-square)](https://snyk.io/)
[![Grype](https://img.shields.io/badge/Grype-Passed-5E738C?style=flat-square)](https://github.com/anchore/grype)
[![Docker Scout](https://img.shields.io/badge/Docker_Scout-Passed-2496ED?style=flat-square)](https://docs.docker.com/scout/)
[![Gitleaks](https://img.shields.io/badge/Gitleaks-Passed-E65A4B?style=flat-square)](https://gitleaks.io/)
[![riskmetric](https://img.shields.io/badge/riskmetric-Passed-7023B0?style=flat-square)](https://github.com/pharmaR/riskmetric)

![](images/quindecagon_logo.png)

<p align="center">
  <img src="images/quindecagon_demo.gif" width="700" alt="quindecagon Terminal Demo">
</p>

**quindecagon** is a specialized security and compliance audit framework designed specifically for clinical Nextflow pipelines. By leveraging 15 distinct security and quality-assurance instruments, quindecagon ensures that your bioinformatics workflows are deterministic, secure, and ready for clinical validation.

### Why quindecagon?

In a clinical setting (CAP/CLIA/HIPAA), pipeline stability is not optional. **quindecagon** provides an automated, "defense-in-depth" validation gate that runs before any patient data is processed. It effectively eliminates the "silent drift" of container versions and prevents the introduction of insecure code or hardcoded credentials into the diagnostic environment.

### The 15 Faces of Security

**quindecagon** synthesizes outputs from the following 15 essential tools to provide a holistic, clinical-grade view of pipeline health:

#### **Code Quality & Linting**

* **[nf-core lint](https://www.google.com/search?q=https://nf-co.re/tools/)**: Ensures the pipeline adheres to the nf-core community's best practices and standardized structure.
* **[Flake8](https://flake8.pycqa.org/)**: Checks custom Python scripts for syntax errors, PEP 8 styling, and undefined variables.
* **[Black](https://black.readthedocs.io/)**: An uncompromising, deterministic Python code formatter to ensure style consistency.
* **[lintr](https://lintr.r-lib.org/)**: Performs static analysis on R code to enforce styling and detect potential syntax errors.

#### **Static Analysis (SAST)**

* **[Semgrep](https://semgrep.dev/)**: Analyzes Groovy/Nextflow source code to find security vulnerabilities and configuration bugs.
* **[Bandit](https://bandit.readthedocs.io/)**: Scans custom Python scripts for security anti-patterns and insecure library usage.
* **[oysteR](https://www.google.com/search?q=https://github.com/stephaniehicks/oysteR)**: Audits R package dependencies against the Sonatype OSS Index for known vulnerabilities.

#### **Supply Chain Integrity**
* **[Syft](https://github.com/anchore/syft)**: Generates a comprehensive Software Bill of Materials (SBOM) for container images.
* **[Cosign](https://github.com/sigstore/cosign)**: Handles container signing, verification, and provenance storage in OCI registries.

#### **Vulnerability Consensus**
* **[Trivy](https://www.google.com/search?q=https://aquasecurity.github.io/trivy/)**: Scans container images, file systems, and repositories for vulnerabilities.
* **[Snyk](https://snyk.io/)**: Scans container images for vulnerabilities in application dependencies and base-image packages.
* **[Grype](https://github.com/anchore/grype)**: Specializes in SBOM-based vulnerability scanning for container images and filesystems.
* **[Docker Scout](https://docs.docker.com/scout/)**: Provides integrated analysis of container images to identify and remediate security vulnerabilities.

#### **Secrets & Risk Management**
* **[Gitleaks](https://gitleaks.io/)**: Scans repositories for leaked API keys, tokens, and hardcoded credentials.
* **[riskmetric](https://github.com/pharmaR/riskmetric)**: Provides a quantitative framework for evaluating the risk associated with R package dependencies.

### Clinical Compliance Mapping

quindecagon maps its automated checks directly to regulatory requirements, providing laboratory directors with the verifiable documentation required for clinical accreditation:

* **CAP NGS Checklist**: Validates software integrity, component provenance, and reproducibility.
* **HIPAA Security Rule**: Ensures risk analysis, data integrity, and transmission security.

## Installation

Install `quindecagon` directly from [PyPI](https://pypi.org/project/quindecagon/):

```bash
# Standard installation via pip
pip install quindecagon

# Or directly from GitHub
pip install git+https://github.com/JD2112/quindecagon.git

# Or run on-the-fly without installing
pipx run quindecagon init-ci
```

---

## Quick Start

### 1. Initialize Continuous Integration (CI) in any Nextflow Pipeline

Navigate to any Nextflow pipeline repository and run:

```bash
cd /path/to/your-pipeline

# Automatically generate workflow & inject Shields.io badges into README.md
quindecagon init-ci
# or
quindecagon workflow create
```

This creates an ultra-lean 15-line GitHub Actions workflow (`.github/workflows/quindecagon-audit.yml`):

```yaml
name: Security & Compliance Audit

on:
  push:
    branches: [main, dev]
  pull_request:
    branches: [main, dev]
  workflow_dispatch:

permissions:
  contents: write

jobs:
  quindecagon-audit:
    name: 'Quindecagon Audit'
    uses: JD2112/quindecagon/.github/workflows/pipeline-audit.yml@main
    permissions:
      contents: write
    with:
      deploy-badges: true
```

Whenever commits land on `main` or `dev`, Quindecagon executes inside `jd21/quindecagon:0.5.0` as an unprivileged user (`contents: read`, `persist-credentials: false`), uploads `badges_data/`, and a separate `deploy-badges` job (`contents: write`) commits the dynamic Shields.io JSON endpoints to your pipeline's `badges` branch.

> **Zero-Install Alternative:** If you prefer not to install anything locally, you can simply create `.github/workflows/quindecagon-audit.yml` in your repository with the YAML above.

---

### 2. Run Local Audits via Docker (Recommended)

Run a full security and compliance audit against a pipeline directory using the zero-configuration container runner:

```bash
# Run against a Nextflow pipeline directory (supports --skip-* flags)
quindecagon audit /path/to/your/nextflow-pipeline
# or directly via the helper script
./quindecagon/scripts/docker_run.sh /path/to/your/nextflow-pipeline
```

> **Security Note (Two-Container Isolation):** `docker_run.sh` splits execution into two isolated containers: **Phase 1** runs static pipeline analyzers (`nextflow config`, `nf-core lint`, R, Python, Semgrep, Gitleaks) with `--network=none`, **no** Docker socket, and **no** secrets; **Phase 2** mounts `/var/run/docker.sock` and allowlisted environment variables to run container scanners **without** mounting `/target`. Because Phase 2 communicates with the host Docker daemon, still run `quindecagon` only in trusted host environments.

---

### 3. Run Directly (Natively Installed Tools)

```bash
# Run audit directly on host
./run_all_checks.sh /path/to/your/nextflow-pipeline
```




## Usage

```
./quindecagon/scripts/docker_run.sh [skip-options] <TARGET_DIR>
```

| Argument          | Required | Description                                                |
|-------------------|----------|------------------------------------------------------------|
| `TARGET_DIR`      | ✅       | Path to the Nextflow pipeline directory to audit           |

> **Auto-Discovery:** Container images are automatically parsed from your pipeline's
> `nextflow.config`, `conf/*.config`, and `*.nf` files. You never need to list them manually.

### Dynamic Skip Options (Fine-Grained Auditing)

You can selectively bypass one or more of the 15 audit checkers by passing `--skip-<tool>` CLI flags. Skipped tools are cleanly logged as warnings and reported as `Skipped` directly inside final HTML/PDF dashboards without halting the validation suite:

```bash
# Example: Skip heavy container consensus scanners (Snyk/Docker Scout)
./quindecagon/scripts/docker_run.sh --skip-snyk --skip-docker-scout /path/to/your/nextflow-pipeline

# Example: Skip static checkers to only run reproducibility and signature verification
./quindecagon/scripts/docker_run.sh --skip-semgrep --skip-bandit --skip-r-audit /path/to/your/nextflow-pipeline
```

#### Available Skip Flags:
* **Container Security:** `--skip-trivy`, `--skip-snyk`, `--skip-docker-scout`, `--skip-syft` *(skips SBOM)*, `--skip-grype`, `--skip-cosign`
* **Static Analysis (SAST):** `--skip-gitleaks`, `--skip-semgrep`, `--skip-bandit`, `--skip-r-audit` *(skips R checkers)*
* **Quality & Style Linters:** `--skip-flake8`, `--skip-black`, `--skip-nfcore-lint`
* **Validation Gates:** `--skip-nf-config`, `--skip-reproducibility`

### Zero-Configuration Cosign Key Mounting

When verifying cryptographic provenance, the framework automatically searches for a Cosign public key on your Mac host in this order of precedence:
1. Environment variable `COSIGN_PUBLIC_KEY`
2. Secret `.env` file parameter `COSIGN_PUBLIC_KEY`
3. Default path `~/.cosign/cosign.pub`
4. Current directory `cosign.pub`

If found, it is securely mounted as `/app/cosign.pub:ro` inside the container sandbox. The container's Cosign engine (**v3.0.6**) will then execute matching host-level signature verifications out-of-the-box.

### What happens at startup

```
========================================
Target pipeline:  /target
Reports saved to: /app/reports/your-pipeline_2026-04-30_09-20
========================================
Auto-discovered 15 container images:
   • quay.io/biocontainers/multiqc:1.33--pyhdfd78af_0
   • ...
========================================
```

---

## Security Checks

The suite runs **13 automated checks** across code quality, bioinformatic scripts security, container security, and supply chain integrity:

| #  | Check                    | Tool                  | What it does                                            |
|----|--------------------------|-----------------------|---------------------------------------------------------|
| 1  | Pipeline Linting         | `nf-core lint`        | Validates pipeline structure against nf-core standards  |
| 2  | Config Validation        | `nextflow config`     | Checks `nextflow.config` syntax and schema              |
| 3  | Static Code Analysis     | Semgrep               | Scans pipeline code for security anti-patterns          |
| 4  | Python Script SAST       | Bandit                | AST-level vulnerability scan for custom Python scripts  |
| 5  | Python Code Quality      | Flake8                | PEP 8 styling, syntax error, and undefined name linting |
| 6  | R Script SAST & SCA      | `lintr` + `oysteR`    | Dangerous R eval/system analysis and OSS Index SCA      |
| 7  | Container CVE Scan       | Trivy                 | Scans container images for known vulnerabilities        |
| 8  | Dependency Scan          | Snyk                  | Deep dependency analysis with CVSS scoring              |
| 9  | Docker Scout             | Docker Scout          | Docker-native CVE + recommendation engine               |
| 10 | SBOM + Vulnerability     | Syft + Grype          | Generates SBOM (SPDX) and scans for vulnerabilities     |
| 11 | Signature Verification   | Cosign                | Verifies container image signatures (Sigstore)          |
| 12 | Reproducibility Audit    | Custom                | Checks for `nextflow.lock` and pinned container digests |
| 13 | Provenance Tracking      | Custom                | Validates manifest definition and execution tracking    |

### Graceful Degradation
Every check is **optional**. If a tool isn't installed, the check is skipped with a `⚠️` warning and a `skipped` status in the JSON report. The remaining checks continue to run.

## Project Structure

```
quindecagon/
├── Dockerfile                  # Hardened Ubuntu 24.04 container with all tools
├── THREAT-MODEL.md             # Repository threat model & security invariants
├── .pre-commit-config.yaml     # Gitleaks, Bandit, Black, Flake8 & pytest hooks
├── tests/                      # Unit & security regression test suite (pytest)
├── quindecagon/
│   ├── cli.py                  # Unified CLI (audit, report, init-ci, workflow)
│   ├── workflow.py             # GitHub Actions CI generator & badge injector
│   ├── scoring.py              # Shared clinical compliance grading & escaping
│   ├── discover.py             # Config-level & static OCI container discovery
│   ├── config/
│   │   ├── config.env          # Thresholds, image names, scanner settings
│   │   └── gitleaks.toml       # Bundled default Gitleaks ruleset
│   ├── scripts/
│   │   ├── docker_run.sh       # Two-container isolated Docker runner
│   │   ├── run_all_checks.sh   # Phased orchestrator (--phase static|containers)
│   │   ├── generate_html_dashboard.py  # 100% offline HTML cockpit renderer
│   │   └── ...                 # Individual scanner & report scripts
│   └── report.qmd              # Quarto PDF/HTML report template
└── reports/                    # Generated reports (never in target dir)
```

## Configuration

All settings are in [`config/config.env`](config/config.env):

```bash
# CVSS threshold — fail any check if a vulnerability exceeds this score
CVSS_THRESHOLD=7.0

# Default container image to scan
CONTAINER_IMAGE="your-registry/your-pipeline:1.1.0"

# Cosign public key for signature verification
COSIGN_PUBLIC_KEY="cosign.pub"

# Scanner severity thresholds
GRYPE_SEVERITY_THRESHOLD="high"
DOCKER_SCOUT_THRESHOLD="high"
```

> **Tip:** You can override `CONTAINER_IMAGE` from the command line without editing the config file:
> ```bash
> ./run_all_checks.sh /path/to/your/nextflow-pipeline your-registry/your-pipeline:1.1.0
> ```

### Hardening Features

- **Base Image**: Ubuntu 24.04 LTS with `apt-get upgrade` for latest OS patches
- **No Go Compiler**: Cosign and Snyk are installed as pre-built binaries (not compiled from source), eliminating thousands of transitive Go dependencies
- **Python CVE Patches**: `setuptools` and `wheel` are force-upgraded to patch *CVE-2025-47273* and *CVE-2026-24049*
- **Multi-Architecture**: Automatic detection of `amd64`/`arm64` for native performance on Apple Silicon and Linux

### Environment Variables

| Variable       | Description                              |
|----------------|------------------------------------------|
| `SNYK_TOKEN`   | Required for Snyk authentication         |
| `DOCKER_HOST`  | Set automatically when mounting Docker socket |

## Image Signing

### Sign your images (batch)

```bash
# Edit scripts/sign_images.sh to list your images, then:
./scripts/sign_images.sh
```

The script automatically resolves each image tag to its **immutable SHA256 digest** before signing — this is the production-grade approach recommended by Sigstore.

### Verify a signature

```bash
cosign verify --key cosign.pub your-registry/your-pipeline:1.1.0
```

A successful verification confirms:
- The image was signed by the holder of `cosign.key`
- The image contents have not been tampered with since signing
- The digest matches the exact bytes that were approved

## Reports

Reports are saved inside the **security suite directory** — never inside the target pipeline. Each run creates a unique, timestamped folder namespaced by the pipeline name:

```
quindecagon/reports/
├── your-pipeline_2026-04-30_08-45/     # First audit
│   ├── raw/                         # Individual JSON outputs
│   │   ├── trivy.json
│   │   ├── snyk.json
│   │   ├── grype.json
│   │   ├── semgrep.json
│   │   ├── cosign.json
│   │   ├── reproducibility.json
│   │   ├── provenance.json
│   │   └── ...
│   └── final/
│       └── report.html              # Aggregated HTML dashboard
├── your-pipeline_2026-04-30_14-20/     # Second audit (same day)
│   ├── raw/
│   └── final/
└── enrichment_2026-05-01_09-00/     # Different pipeline
    ├── raw/
    └── final/
```

> **Why?** This prevents accidental overwrites if the target pipeline already has a `reports/` directory (e.g., MultiQC, Nextflow traces). Your pipeline code is never modified by the security scanner.


## License & Attribution
Licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
Developed and maintained by **Jyotirmoy Das**.

## Citations

Das, J. (2026). quindecagon (0.4.0-release). Zenodo. https://doi.org/10.5281/zenodo.20590854

## Acknowledgments

We would like to acknowledge the Core Facility, Faculty of Medicine and Health Sciences, Linköping University, Linköping, Sweden and Clinical Genomics Linköping, Science for Life Laboratory, Sweden for their support.

---

_Developed with ❤️ for Bioinformaticians by a Bioinformatician_
