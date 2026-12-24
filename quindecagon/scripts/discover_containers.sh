#!/usr/bin/env bash
# ============================================================================
# Auto-discover all container images referenced in a Nextflow pipeline
# Compatible with macOS and Linux grep/sed
# Usage: source this script or run it standalone to list images
# ============================================================================

discover_containers() {
  local search_dir="$1"
  local _script_dir
  local _discover_py
  _script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  _discover_py="${_script_dir}/../discover.py"

  if command -v python3 >/dev/null 2>&1 && [ -f "${_discover_py}" ]; then
    python3 "${_discover_py}" "${search_dir}"
    return $?
  fi

  # Fallback: static grep/sed discovery for .config and .nf files
  find "${search_dir}" -type d \( -name "backup" -o -name "docs" \) -prune -o -type f \( -name "*.config" -o -name "*.nf" \) -print0 2>/dev/null \
    | xargs -0 grep -h "container" 2>/dev/null \
    | grep "container *=" \
    | grep -v "^[[:space:]]*//" \
    | grep -v "^[[:space:]]*#" \
    | sed "s/.*container *=[[:space:]]*['\"/]*//" \
    | sed "s/['\"].*//; s/[[:space:]]*}//" \
    | sed "s|^docker://||" \
    | grep -v "^$" \
    | grep "/" \
    | grep -E '^[a-zA-Z0-9][a-zA-Z0-9._/-]*(:[a-zA-Z0-9._-]+)?(@sha256:[a-f0-9]{64})?$' \
    | grep -v '\.\.' \
    | sort -u
}

# If run standalone, print the discovered images
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  if [ -z "$1" ]; then
    echo "Usage: $0 <PIPELINE_DIR>"
    exit 1
  fi
  
  echo "🔍 Discovering container images in: $1"
  echo "========================================"
  
  IMAGES=$(discover_containers "$1")
  
  if [ -z "$IMAGES" ]; then
    echo "⚠️  No container images found."
    exit 0
  fi
  
  COUNT=$(echo "$IMAGES" | wc -l | tr -d ' ')
  
  echo "$IMAGES"
  echo "========================================"
  echo "📦 Found ${COUNT} unique container images"
fi
