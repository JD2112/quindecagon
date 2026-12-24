"""Nextflow container image discovery (config-level + static fallback)."""

import os
import re
import shutil
import subprocess
import sys

OCI_IMAGE_RE = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*(?::[a-zA-Z0-9._-]+)?(?:@sha256:[a-f0-9]{64})?$"
)
PRUNED_DIRS = frozenset(
    {".git", ".venv", "venv", "work", "backup", "docs", "reports", "site"}
)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_QUOTED_STR_RE = re.compile(
    r'"""(.*?)"""|\'\'\'(.*?)\'\'\'|"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\'\\]*(?:\\.[^\'\\]*)*)\'',
    re.DOTALL,
)
_CONTAINER_ASSIGN_RE = re.compile(
    r"(?:^|[;{\s])(?:[a-zA-Z0-9_.\s:\-]*\.)?container\s*=\s*([^\n;}]+)",
    re.MULTILINE,
)


def is_valid_oci_image(candidate):
    """Return True iff candidate is a safe OCI image reference containing '/'."""
    if not candidate or "/" not in candidate or ".." in candidate:
        return False
    if candidate.startswith(("http://", "https://")) or "${" in candidate:
        return False
    return bool(OCI_IMAGE_RE.match(candidate))


def _strip_comments(text):
    """Remove block comments and // or # line comments outside quoted strings."""
    cleaned = _BLOCK_COMMENT_RE.sub("", text)
    out_lines = []
    for line in cleaned.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("//", "#")):
            continue
        in_quote = None
        escaped = False
        buf = []
        i = 0
        while i < len(line):
            ch = line[i]
            if escaped:
                buf.append(ch)
                escaped = False
                i += 1
                continue
            if ch == "\\" and in_quote:
                buf.append(ch)
                escaped = True
                i += 1
                continue
            if in_quote:
                if ch == in_quote:
                    in_quote = None
                buf.append(ch)
                i += 1
                continue
            if ch in ("'", '"'):
                in_quote = ch
                buf.append(ch)
                i += 1
                continue
            if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            if ch == "#":
                break
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def _normalize_candidate(raw):
    val = raw.strip()
    if val.startswith("docker://"):
        val = val[len("docker://") :]
    return val.strip()


def extract_images_from_text(text):
    """Extract validated OCI container image references from Nextflow config/DSL text."""
    if not text:
        return set()
    cleaned = _strip_comments(text)
    # Collapse line breaks right after `container =` so multi-line values match
    cleaned = re.sub(r"(container\s*=)\s*\n\s*", r"\1 ", cleaned)
    # Also collapse multi-line ternary continuations starting with `?` or `:`
    cleaned = re.sub(r"\n\s*([?:])\s*", r" \1 ", cleaned)

    images = set()
    for match in _CONTAINER_ASSIGN_RE.finditer(cleaned):
        rhs = match.group(1)
        for str_match in _QUOTED_STR_RE.finditer(rhs):
            raw_val = next((g for g in str_match.groups() if g is not None), "")
            candidate = _normalize_candidate(raw_val)
            if is_valid_oci_image(candidate):
                images.add(candidate)
    return images


def discover_from_nextflow_config(pipeline_dir):
    """Resolve dynamic container expressions via `nextflow config -flat` when available."""
    if os.environ.get("QUIND_SKIP_NEXTFLOW_CONFIG") == "1":
        return set()
    if not shutil.which("nextflow"):
        return set()
    try:
        res = subprocess.run(
            ["nextflow", "config", "-flat", pipeline_dir],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except Exception:
        return set()
    if res.returncode != 0 or not res.stdout:
        return set()
    images = set()
    for line in res.stdout.splitlines():
        if ".container =" in line or line.strip().startswith("container ="):
            images.update(extract_images_from_text(line))
    return images


def discover_containers(pipeline_dir):
    """Return sorted list of validated OCI container images referenced by pipeline_dir."""
    images = set()
    for root, dirs, files in os.walk(pipeline_dir):
        dirs[:] = [d for d in dirs if d not in PRUNED_DIRS]
        for fname in files:
            if not fname.endswith((".config", ".nf")):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    images.update(extract_images_from_text(f.read()))
            except OSError:
                continue
    images.update(discover_from_nextflow_config(pipeline_dir))
    return sorted(images)


def main(argv=None):
    args = argv if argv is not None else sys.argv[1:]
    if not args or not os.path.isdir(args[0]):
        print("Usage: discover.py <PIPELINE_DIR>", file=sys.stderr)
        return 1
    for img in discover_containers(args[0]):
        print(img)
    return 0


if __name__ == "__main__":
    sys.exit(main())

