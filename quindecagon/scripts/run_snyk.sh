#!/usr/bin/env bash
source "$(dirname "$0")/../config/config.env"
source "$(dirname "$0")/discover_containers.sh"

mkdir -p ${RAW_DIR}

# Check if snyk is installed
if ! command -v snyk &> /dev/null; then
  echo "⚠️ snyk not found. Skipping dependency scan."
  echo '{"status": "skipped", "reason": "snyk not installed"}' > ${RAW_DIR}/snyk.json
  exit 0
fi

# Read pre-discovered container images from Phase 1 if present, else discover
if [ -s "${RAW_DIR}/images.txt" ]; then
  IMAGES=$(grep -E '^[a-zA-Z0-9][a-zA-Z0-9._/-]*(:[a-zA-Z0-9._-]+)?(@sha256:[a-f0-9]{64})?$' "${RAW_DIR}/images.txt" | grep -v '\.\.' | sort -u)
else
  IMAGES=$(discover_containers "${PIPELINE_DIR}")
fi

if [ -z "$IMAGES" ]; then
  echo "⚠️ No container images found in pipeline config."
  echo '{"status": "skipped", "reason": "no containers found"}' > ${RAW_DIR}/snyk.json
  exit 0
fi

echo "📦 Snyk will scan $(echo "$IMAGES" | wc -l | tr -d ' ') container images"

FAILED=0

while IFS= read -r IMG; do
  echo "  🔍 Scanning: $IMG"
  
  SAFE_NAME=$(echo "$IMG" | sed 's/[^a-zA-Z0-9._-]/_/g')
  
  snyk container test "$IMG" --platform=linux/amd64 \
    --json-file-output="${RAW_DIR}/snyk_${SAFE_NAME}.json" 2>/dev/null
  
  if [ $? -ne 0 ]; then
    # Snyk exits non-zero on vulnerabilities OR scan/auth errors
    OUT_JSON="${RAW_DIR}/snyk_${SAFE_NAME}.json"
    if [ ! -s "$OUT_JSON" ] || jq -e '.error != null' "$OUT_JSON" >/dev/null 2>&1; then
      echo "    ❌ Snyk scan failed for $IMG (missing output or error)"
      FAILED=1
    else
      HIGH_COUNT=$(jq '[.vulnerabilities[]? | select(.severity == "critical")] | length' "$OUT_JSON" 2>/dev/null || echo 0)
      if [ "$HIGH_COUNT" -gt 0 ]; then
        echo "    ❌ Found ${HIGH_COUNT} vulnerabilities above threshold"
        FAILED=1
      else
        echo "    ⚠️ Issues found but below threshold"
      fi
    fi
  else
    echo "    ✅ Clean"
  fi
done <<< "$IMAGES"

# Create summary
echo "{\"status\": \"$([ $FAILED -eq 0 ] && echo 'passed' || echo 'failed')\", \"images_scanned\": $(echo "$IMAGES" | wc -l | tr -d ' ')}" > ${RAW_DIR}/snyk.json

if [ $FAILED -eq 1 ]; then
  echo "❌ Snyk found vulnerabilities above threshold"
  exit 1
fi

echo "✅ Snyk passed — all images clean"