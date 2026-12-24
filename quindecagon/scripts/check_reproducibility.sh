#!/usr/bin/env bash
source "$(dirname "$0")/../config/config.env"
source "$(dirname "$0")/discover_containers.sh"

mkdir -p "${RAW_DIR}"

echo "🔍 Checking for reproducibility assets in ${PIPELINE_DIR}..."

# 1. Check for non-empty nextflow.lock
if [ -s "${PIPELINE_DIR}/nextflow.lock" ]; then
  LOCK_FOUND=true
  echo "✅ nextflow.lock found and non-empty"
else
  LOCK_FOUND=false
  echo "⚠️ nextflow.lock NOT found or empty (recommended for production)"
fi

# 2. Check that every discovered container image is pinned with a 64-hex @sha256: digest
IMAGES=$(discover_containers "${PIPELINE_DIR}")
HASHES_COUNT=0
UNPINNED_COUNT=0
TOTAL_IMAGES=0

while IFS= read -r IMG; do
  [ -z "$IMG" ] && continue
  TOTAL_IMAGES=$((TOTAL_IMAGES + 1))
  if echo "$IMG" | grep -qE '@sha256:[0-9a-f]{64}$'; then
    HASHES_COUNT=$((HASHES_COUNT + 1))
  else
    UNPINNED_COUNT=$((UNPINNED_COUNT + 1))
  fi
done <<< "$IMAGES"

if [ "$TOTAL_IMAGES" -gt 0 ] && [ "$UNPINNED_COUNT" -eq 0 ]; then
  HASHES_PRESENT=true
  echo "✅ All ${HASHES_COUNT}/${TOTAL_IMAGES} discovered container images are pinned by SHA256 digest"
elif [ "$TOTAL_IMAGES" -eq 0 ]; then
  HASHES_PRESENT=false
  echo "⚠️ No container images discovered for SHA256 pinning check"
else
  HASHES_PRESENT=false
  echo "❌ CRITICAL: ${UNPINNED_COUNT}/${TOTAL_IMAGES} container image(s) are not pinned with @sha256: digests"
fi

# Determine status
if [ "$LOCK_FOUND" = "true" ] && [ "$HASHES_PRESENT" = "true" ]; then
  STATUS="passed"
elif [ "$HASHES_PRESENT" = "false" ]; then
  # In clinical settings, lack of immutable container hashes is a critical failure.
  STATUS="failed"
  echo "❌ CRITICAL: Container tags are used instead of immutable SHA256 hashes."
else
  STATUS="warning"
fi

# Save results
cat <<EOF > "${RAW_DIR}/reproducibility.json"
{
  "status": "${STATUS}",
  "nextflow_lock": ${LOCK_FOUND},
  "container_hashes": ${HASHES_PRESENT},
  "hash_count": ${HASHES_COUNT},
  "unpinned_count": ${UNPINNED_COUNT},
  "total_images": ${TOTAL_IMAGES}
}
EOF

echo "✅ Reproducibility check completed"
