# Threat model: quindecagon
<!-- threat-model-format: 1 -->

## System
`quindecagon` is an open-source clinical security assurance and compliance audit framework (MIT License) for Nextflow bioinformatics pipelines, distributed as a Python CLI package (`quindecagon`, `quindecagon-audit`, `quindecagon-report` via `pyproject.toml`), a hardened multi-stage Ubuntu 24.04 Docker image (`Dockerfile`, `jd21/quindecagon`), and a reusable GitHub Actions workflow (`.github/workflows/pipeline-audit.yml`).
It runs locally on developer or clinical workstations (invoking Docker with `/var/run/docker.sock` mounted) or inside GitHub Actions runners (`ubuntu-latest` container jobs), orchestrating 15 static, secret, dependency, SBOM, container CVE, and signature checkers and generating HTML/PDF compliance reports.
The Python wheel ships `quindecagon/**` (`cli.py`, `workflow.py`, `scripts/*.sh`, `config/*`, `report.qmd`, configured by `pyproject.toml`), and the Docker image bundles `quindecagon/` including `scripts/*.py` via `COPY . /app/`; `docs/`, `site/`, `discussions/`, `manuscript/`, `references/`, `Code-Security/`, `images/`, and `reports/` do not ship in the Python wheel.
There is no long-running network server or multi-tenant daemon (`quindecagon` is single-invocation per audit, though rendered HTML dashboards are opened locally in a browser). (assumed)

## Principals
- P1 Untrusted audited pipeline author or PR contributor: author of a target Nextflow pipeline repository (or pull request against an audited pipeline) inspected by `quindecagon audit`, `run_all_checks.sh`, `quindecagon init-ci`, or `.github/workflows/pipeline-audit.yml`. Controls: pipeline source files (`*.nf`, `*.config`, `*.py`, `*.R`, `*.Rmd`, `renv.lock`, `DESCRIPTION`, `nextflow.lock`), filenames, git history and remote URLs, container image references in configs, and `README.md` contents. Trusted for: nothing.
- P2 External container registry, package, or tool upstream: OCI registries (`docker.io`, `quay.io`, `nvcr.io`), vulnerability/advisory feeds (Trivy, Grype, Snyk, Docker Scout, Sonatype OSS Index via `oysteR`, Sigstore/Rekor), and upstream build sources fetched in `Dockerfile` (GitHub releases, PyPI, CRAN, Nextflow/`nf-test`/Snyk/Docker Scout installers). Controls: container image manifests and layers, advisory responses, and downloaded binary/package payloads. Trusted for: serving authentic images, packages, and vulnerability metadata (unpinned tags and unverified installers are not trusted without digest or signature verification).
- P3 Local operator or clinical CI maintainer: authenticated OS user running `quindecagon` locally (with Docker daemon access) or repository maintainer configuring GitHub Actions workflows and signing images (`sign_images.sh`). Controls: CLI arguments, `--skip-*` flags, `.env` / `config.env`, `SNYK_TOKEN`, `COSIGN_PUBLIC_KEY` / `cosign.key`, and GitHub Actions workflow inputs/secrets. Trusted for: intentional audit configuration, image signing, and running the Docker-socket-mounted container only in trusted host environments.

## Assets
- A1 Host workstation and Docker daemon privileges: preventing host escape, arbitrary host file access, or unauthorized container/image manipulation via the mounted `/var/run/docker.sock` or host-side CLI/report execution.
- A2 CI runner integrity, repository write access, and release supply chain: protecting `GITHUB_TOKEN` (with `contents: write` for badge deployment), `PYPI_API_TOKEN` / OIDC PyPI publishing credentials, and the `jd21/quindecagon` image build pipeline.
- A3 Operator and audited-pipeline credentials: protecting `SNYK_TOKEN`, Cosign private signing keys (`cosign.key`), `.env` secrets, and preventing accidental leakage of discovered pipeline secrets in audit logs, raw JSONs, or rendered reports.
- A4 Clinical audit and compliance report integrity (CAP/CLIA/HIPAA): preventing silent bypass of security gates, forged `APPROVED` / `VERIFIED` verdicts, XSS or LaTeX/code injection in rendered HTML/PDF reports, or unintended modification of audited pipeline files.

## Wanted
- W1 Command, argument, or code execution on the host, inside the audit container (with Docker socket access), or in GitHub Actions runners triggered by malicious target pipeline files, filenames, Nextflow configs, or container image strings (`P1`). Where: S1, S2, S3, S5. Why: auditing an untrusted or PR-submitted Nextflow pipeline must not compromise the host Docker daemon or CI runner (A1, A2). (assumed)
- W2 Stored XSS, script injection, or LaTeX/code execution when rendering HTML dashboards (`generate_html_dashboard.py`) or Quarto PDF reports (`report.qmd`) from scanner outputs containing attacker-controlled filenames, paths, or findings (`P1`, `P2`). Where: S4. Why: clinical reviewers open generated HTML/PDF reports on local workstations (A1, A4). (assumed)
- W3 Bypass of clinical compliance gates, secret-scanning detection, or container signature/reproducibility checks allowing an unverified, unsigned, or secret-leaking pipeline to achieve an `APPROVED` / `VERIFIED` verdict or green badges. Where: S2, S3, S4, S5. Why: CAP/CLIA/HIPAA accreditation depends on tamper-resistant validation gates (A4). (assumed)
- W4 Exposure or leakage of `SNYK_TOKEN`, `GITHUB_TOKEN`, Cosign private keys, `.env` files, or unredacted pipeline secrets into reports, CI artifacts, container images, or public `badges` branches. Where: S1, S2, S4, S5, S6. Why: protects operator credentials and prevents re-exposing secrets discovered during audits (A2, A3). (assumed)
- W5 Supply-chain compromise of the `quindecagon` container image, PyPI release, or reusable GitHub Actions workflow (`pipeline-audit.yml`), including unpinned/unverified remote installers, overly broad workflow permissions, or untrusted PR execution with `contents: write`. Where: S5, S6. Why: `quindecagon` runs with elevated privileges (`--user root` in CI, Docker socket locally) across downstream clinical repositories (A2, A4). (assumed)

## Not wanted
<!-- Add entries here once the owners review this draft and decide which classes are accepted risks or out of scope (include Reason and Source for each). -->

## Validation
- V1 Every finding must name the principal (`P1`–`P3`), the concrete attacker-controlled file, config, image string, or workflow input, the exact call chain from entry point to sink, and the security impact on an asset (`A1`–`A4`).
- V2 Findings involving `P3` alone (where the local operator intentionally passes malicious flags or a compromised `.env` to their own host without crossing a trust boundary from `P1` or `P2`) are not actionable unless they silently violate an explicit isolation, redaction, or compliance-gate guarantee. (assumed)
- V3 Run `black --check . --exclude "/(\.venv|\.git|site|quindecagon\.egg-info)/"`, `flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics --exclude=.venv,.git,site,quindecagon.egg-info`, `python -c "import quindecagon"`, and `bash -n quindecagon/scripts/*.sh` for baseline verification.

## Surfaces
### S1 Host CLI, Workflow Generator & Docker Runner
- paths: `quindecagon/__init__.py`, `quindecagon/__main__.py`, `quindecagon/cli.py`, `quindecagon/workflow.py`, `quindecagon/scripts/docker_run.sh`, `quindecagon/scripts/update_version.py`, `quindecagon/config/config.env`
- reached by: P1, P3
- input: CLI arguments and flags (`pipeline_dir`, `--env`, `--repo`, `--branch`, `--mode`, `--workflow-file`, `--skip-*`), target repo `.git` remote URL and `nextflow.config` (`manifest.name`), `README.md`, host `.env`, and `COSIGN_PUBLIC_KEY`.
- invariants:
  - I1 Target pipeline directory is mounted read-only (`/target:ro`) into the audit container, and audit reports are written outside the target directory under `REPORTS_DIR`. Enforced: `quindecagon/scripts/docker_run.sh` `docker run`.
  - I2 Bundled script invocation executes `bash` with an argument list (no `shell=True`) and verifies the script exists under the package `scripts/` directory. Enforced: `quindecagon/cli.py` `get_script_path`, `run_script`.
  - I3 Host Cosign public key (if discovered via `COSIGN_PUBLIC_KEY`, `.env`, `~/.cosign/cosign.pub`, or `./cosign.pub`) is mounted read-only at `/app/cosign.pub:ro`. Enforced: `quindecagon/scripts/docker_run.sh`.
  - I4 `quindecagon init-ci` / `workflow create` prompts before overwriting an existing workflow file unless `--force` is specified, and supports `--dry-run` without writing files. Enforced: `quindecagon/workflow.py` `create_workflow`.
- sinks: `docker run` with `/var/run/docker.sock` mounted and `--group-add`, `docker pull`/`docker build`/`docker rmi`, `subprocess.run` (`bash`, `git`), writes to `.github/workflows/*.yml` and `README.md` in target repositories.

### S2 Audit Orchestrator & Static / Secret / Reproducibility Checkers
- paths: `quindecagon/scripts/run_all_checks.sh`, `quindecagon/scripts/run_nfcore_lint.sh`, `quindecagon/scripts/validate_nextflow_config.sh`, `quindecagon/scripts/run_semgrep.sh`, `quindecagon/scripts/run_gitleaks.sh`, `quindecagon/scripts/run_bandit.sh`, `quindecagon/scripts/run_flake8.sh`, `quindecagon/scripts/run_black.sh`, `quindecagon/scripts/run_r_audit.sh`, `quindecagon/scripts/check_reproducibility.sh`, `quindecagon/scripts/check_provenance.sh`
- reached by: P1, P2, P3
- input: target pipeline files (`*.nf`, `*.config`, `*.py`, `*.R`, `*.Rmd`, `renv.lock`, `DESCRIPTION`, `nextflow.lock`), `.git` history, `PIPELINE_DIR`/`PIPELINE_NAME`, and `SKIP_*` environment variables.
- invariants:
  - I5 Gitleaks scans run with `--redact` so raw secret values are not emitted into raw JSON findings. Enforced: `quindecagon/scripts/run_gitleaks.sh`.
  - I6 Reproducibility check marks pipelines lacking `@sha256:` container digest pins in `nextflow.config` or `conf/` as `failed`. Enforced: `quindecagon/scripts/check_reproducibility.sh`.
  - I7 `nf-core lint` copies the read-only target into an isolated temporary directory (`mktemp -d`) and deletes it afterward, leaving `/target` unmodified. Enforced: `quindecagon/scripts/run_nfcore_lint.sh`.
  - I8 Orchestrator isolates Nextflow caches/plugins and Docker config under `/tmp` (`NXF_HOME=/tmp/nxf`, `DOCKER_CONFIG=/tmp/docker-config`) and writes each run to a unique timestamped `REPORT_DIR`. Enforced: `quindecagon/scripts/run_all_checks.sh`.
- sinks: `nextflow config` (Groovy config evaluation), `nf-core lint`, `semgrep scan --config auto`, `Rscript` (`lintr`, `oysteR`, `riskmetric`), `gitleaks`, `bandit`, `flake8`, `black`, `docker rmi` cleanup of newly pulled images, writes to `${RAW_DIR}/*.json`.

### S3 Container Discovery, Vulnerability Scanning & Image Signing
- paths: `quindecagon/discover.py`, `quindecagon/scripts/discover_containers.sh`, `quindecagon/scripts/run_trivy.sh`, `quindecagon/scripts/run_snyk.sh`, `quindecagon/scripts/run_docker_scout.sh`, `quindecagon/scripts/run_syft_grype.sh`, `quindecagon/scripts/check_cosign.sh`, `quindecagon/scripts/sign_images.sh`
- reached by: P1, P2, P3
- input: `container = ...` lines parsed from target `*.config` and `*.nf` files, OCI registry manifests and image layers, `SNYK_TOKEN`, `COSIGN_PUBLIC_KEY`, and `cosign.key`.
- invariants:
  - I9 Container auto-discovery excludes `backup/` and `docs/` directories, strips commented lines (`//`, `#`), and requires image references to contain `/`. Enforced: `quindecagon/scripts/discover_containers.sh` `discover_containers`.
  - I10 Discovered image names have `/`, `:`, and `@` replaced with `_` before constructing per-image output filenames in `${RAW_DIR}`. Enforced: `quindecagon/scripts/run_trivy.sh`, `quindecagon/scripts/run_snyk.sh`, `quindecagon/scripts/run_docker_scout.sh`, `quindecagon/scripts/run_syft_grype.sh`, `quindecagon/scripts/check_cosign.sh` (`SAFE_NAME`).
  - I11 Batch image signing resolves each image tag to its immutable `sha256` digest via `docker manifest inspect` before running `cosign sign`. Enforced: `quindecagon/scripts/sign_images.sh`.
  - I12 Trivy, Snyk, Docker Scout, and Grype fail their check (`FAILED=1`, exit 1) when `CRITICAL` vulnerabilities are detected above configured thresholds. Enforced: `quindecagon/scripts/run_trivy.sh`, `quindecagon/scripts/run_snyk.sh`, `quindecagon/scripts/run_docker_scout.sh`, `quindecagon/scripts/run_syft_grype.sh`.
- sinks: `trivy image`, `snyk container test` (outbound with `SNYK_TOKEN`), `docker scout cves`, `syft`, `grype`, `cosign verify` / `cosign sign`, `docker manifest inspect`, outbound registry pulls and advisory queries.

### S4 Compliance Reporting & Dashboard Rendering
- paths: `quindecagon/scripts/generate_report.sh`, `quindecagon/scripts/generate_local.sh`, `quindecagon/scripts/generate_html_dashboard.py`, `quindecagon/report.qmd`
- reached by: P1, P2, P3
- input: raw scanner JSON/text/log files in `RAW_DIR` (`metadata.json`, `gitleaks_findings.json`, `trivy_*.json`, `snyk_*.json`, `grype_*.json`, `docker_scout_*_cves.json`, `semgrep_raw.json`, `bandit.json`, `r_audit_raw.json`, `cosign_*.txt`) and `SECURITY_RAW_DIR`.
- invariants:
  - I13 Bypassing Gitleaks (Domain D) or leaving all checkers skipped/inactive in any clinical domain forces the overall compliance verdict to `FAILED / BLOCKED`; exceeding skip caps in Domains A (>2), B (>1), or C (>2) caps a `VERIFIED` verdict at `CONDITIONAL`. Enforced: `quindecagon/scripts/generate_html_dashboard.py` `generate_dashboard`.
  - I14 Report integrity fingerprint computes a SHA-256 digest over all sorted raw telemetry files in `RAW_DIR` (excluding rendered HTML/PDF outputs). Enforced: `quindecagon/scripts/generate_html_dashboard.py` `generate_report_fingerprint`, `quindecagon/report.qmd` `generate_report_fingerprint`.
  - I15 LaTeX special characters (`\`, `~`, `$`, `%`, `#`, `{`, `}`, `&`, `_`) are escaped in `format_word_breaks` for PDF output, and `AUDIT_RUN_COMMAND` is HTML-escaped in the dashboard. Enforced: `quindecagon/report.qmd` `format_word_breaks`, `quindecagon/scripts/generate_html_dashboard.py` `generate_dashboard`.
- sinks: `quarto render` (executes embedded Python code chunks and compiles LaTeX via `pdflatex`), HTML/JS string interpolation into `report.html` (`RAW_DATA_FILES = json.dumps(...)`, HTML tables), writes to `${REPORT_DIR}/final/report.html` and `report.pdf`.

### S5 GitHub Actions CI, Reusable Audit Workflow & Release Automation
- paths: `.github/workflows/**`, `pyproject.toml`
- reached by: P1, P2, P3
- input: pull requests and pushes to `quindecagon` or downstream Nextflow repositories calling `pipeline-audit.yml`, workflow inputs (`container-image`, `badges-branch`, `deploy-badges`, `runs-on`), release tags (`v*.*.*`), and repository secrets (`GITHUB_TOKEN`, `PYPI_API_TOKEN`).
- invariants:
  - I16 Reusable audit workflow restricts badge branch force-pushing (`git push -f`) to `main`, `dev`, or `workflow_dispatch` events when `deploy-badges` is enabled. Enforced: `.github/workflows/pipeline-audit.yml` `Deploy Badges to badges branch`.
  - I17 PyPI publishing runs only on published GitHub releases, `v*.*.*` tags, or `workflow_dispatch`, and validates distributions with `twine check dist/*` prior to upload. Enforced: `.github/workflows/publish-pypi.yml` `pypi-publish`.
  - I18 Repository CI enforces Black formatting and fails builds on Python syntax or undefined-name errors (`flake8 --select=E9,F63,F7,F82`) on pushes and pull requests to `main`. Enforced: `.github/workflows/ci.yml` `lint-and-test`.
- sinks: GitHub Actions runner execution inside `container` with `options: --user root`, `git push -f` using `GITHUB_TOKEN` (`contents: write`), `actions/upload-artifact@v4`, `pypa/gh-action-pypi-publish@release/v1` with `id-token: write` / `PYPI_API_TOKEN`, `pip install -e .`.

### S6 Container Image Build & Runtime Hardening
- paths: `Dockerfile`, `.dockerignore`
- reached by: P2, P3
- input: upstream base images (`golang:1.26-alpine`, `ubuntu:24.04`), Go module sources (Syft, Grype, Cosign, Trivy, esbuild), OS packages, Python/R packages, and remote installer scripts (Nextflow, `nf-test`, Quarto, TinyTeX, Gitleaks, Snyk, Docker Scout).
- invariants:
  - I19 Final runtime container drops root privileges and executes as the dedicated unprivileged `pipeline` user (`USER pipeline`). Enforced: `Dockerfile`.
  - I20 `.dockerignore` excludes `.env`, `cosign.key`, `.git/`, and `reports/` from the Docker build context so local secrets and signing keys are not baked into the image via `COPY . /app/`. Enforced: `.dockerignore`.
  - I21 Vulnerable system `python3-setuptools` and `python3-wheel` packages are removed and replaced with patched minimum versions (`setuptools>=78.1.1`, `wheel>=0.46.2`, `cryptography>=43.0.1`), and Quarto's bundled `esbuild` is replaced with the freshly compiled Go binary. Enforced: `Dockerfile`.
  - I22 Build-time baseline enforcement scans executable binaries with Go build IDs and removes binaries compiled with Go `< 1.24`. Enforced: `Dockerfile` (`Total Exorcism`).
- sinks: `curl ... | bash` / `sh` remote installers, `git clone` and `go build`, `pip3 install --break-system-packages`, `Rscript -e "install.packages(...)"`, `chmod -R 777 /opt/tinytex`, `COPY . /app/`.

## Global invariants
- G1 Every checker degrades gracefully to a structured JSON `skipped` status when its underlying CLI tool or target language files are absent, while writing audit artifacts strictly outside `PIPELINE_DIR` under `${REPORT_DIR}/raw` and `${REPORT_DIR}/final`. Enforced: `quindecagon/scripts/run_all_checks.sh`, `quindecagon/config/config.env`.

