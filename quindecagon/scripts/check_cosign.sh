#!/usr/bin/env bash
source "$(dirname "$0")/../config/config.env"
source "$(dirname "$0")/discover_containers.sh"

mkdir -p ${RAW_DIR}

# Check if cosign is installed
if ! command -v cosign &> /dev/null; then
  echo "⚠️ cosign not found. Skipping signature verification."
  echo '{"status": "skipped", "reason": "cosign not installed"}' > ${RAW_DIR}/cosign.json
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
  echo '{"status": "skipped", "reason": "no containers found"}' > ${RAW_DIR}/cosign.json
  exit 0
fi

echo "📦 Cosign will verify $(echo "$IMAGES" | wc -l | tr -d ' ') container images"

SIGNED=0
UNSIGNED=0
RESULTS="[]"

# Determine verification mode once before looping
VERIFY_MODE="key"
if [ -z "${COSIGN_PUBLIC_KEY}" ] || [ ! -f "${COSIGN_PUBLIC_KEY}" ]; then
  if [ -n "${COSIGN_CERT_IDENTITY_REGEXP}" ] && [ -n "${COSIGN_CERT_OIDC_ISSUER}" ]; then
    VERIFY_MODE="keyless"
  else
    echo "⚠️ No COSIGN_PUBLIC_KEY or keyless OIDC identity configured. Skipping Cosign verification."
    echo '{"status": "skipped", "reason": "No COSIGN_PUBLIC_KEY or keyless OIDC identity configured"}' > "${RAW_DIR}/cosign.json"
    exit 0
  fi
fi

while IFS= read -r IMG; do
  echo "  🔍 Verifying: $IMG"
  
  SAFE_NAME=$(echo "$IMG" | sed 's/[^a-zA-Z0-9._-]/_/g')
  
  if [ "$VERIFY_MODE" = "key" ]; then
    cosign verify --key "${COSIGN_PUBLIC_KEY}" "$IMG" > "${RAW_DIR}/cosign_${SAFE_NAME}.txt" 2>&1
  else
    cosign verify \
      --certificate-identity-regexp "${COSIGN_CERT_IDENTITY_REGEXP}" \
      --certificate-oidc-issuer "${COSIGN_CERT_OIDC_ISSUER}" \
      "$IMG" > "${RAW_DIR}/cosign_${SAFE_NAME}.txt" 2>&1
  fi
  
  if [ $? -eq 0 ]; then
    echo "    ✅ Signed"
    SIGNED=$((SIGNED + 1))
  else
    echo "    ⚠️ Not signed or verification failed"
    UNSIGNED=$((UNSIGNED + 1))
  fi
done <<< "$IMAGES"

# Create summary
cat <<EOF > ${RAW_DIR}/cosign.json
{
  "status": "$([ $UNSIGNED -eq 0 ] && echo 'passed' || echo 'warning')",
  "signed": ${SIGNED},
  "unsigned": ${UNSIGNED},
  "total": $((SIGNED + UNSIGNED))
}
EOF

echo "========================================"
echo "✅ Signed: ${SIGNED}  |  ⚠️ Unsigned: ${UNSIGNED}"

# Don't fail the pipeline for unsigned images (common in dev)
# In production, uncomment the next line:
# [ $UNSIGNED -gt 0 ] && exit 1
