#!/usr/bin/env bash
# Decern by PriviNet - 1-Command ProVerif 2.05 Formal Proof Reproduction
# Reproduces all 6 Dolev-Yao symbolic queries in decern_boundary.pv via Docker
# (pinning INRIA ProVerif 2.05) or local proverif 2.05 if installed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_TAG="decern-by-privinet-proverif:2.05"

if command -v docker >/dev/null 2>&1; then
  echo "Building pinned INRIA ProVerif 2.05 container (${IMAGE_TAG})..."
  docker build -f "${REPO_ROOT}/Dockerfile.proverif" -t "${IMAGE_TAG}" "${REPO_ROOT}"
  echo "Running 6-query symbolic proof (decern_boundary.pv)..."
  docker run --rm "${IMAGE_TAG}"
  exit 0
fi

if command -v proverif >/dev/null 2>&1; then
  echo "Docker not found; running local proverif on ${REPO_ROOT}/decern_boundary.pv..."
  OUT="$(proverif "${REPO_ROOT}/decern_boundary.pv")"
  echo "${OUT}"
  TRUE_COUNT="$(printf '%s\n' "${OUT}" | grep -c 'is true\.' || true)"
  if [ "${TRUE_COUNT}" -ne 6 ]; then
    echo "ERROR: Expected 6 proven queries, got ${TRUE_COUNT}" >&2
    exit 1
  fi
  echo "DECERN BY PRIVINET PROVERIF 2.05: 6/6 QUERIES PROVEN TRUE (EXIT 0)"
  exit 0
fi

echo "ERROR: Neither docker nor proverif is installed on PATH." >&2
echo "Install Docker and re-run ./scripts/reproduce_proverif.sh" >&2
exit 1
