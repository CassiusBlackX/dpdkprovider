#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
LOG_DIR="${BUILD_DIR}/speed-logs"

if [[ ! -f "${BUILD_DIR}/frontend/dpdkprov.so" ]]; then
  echo "dpdkprov.so not found, build first: cmake -S ${ROOT_DIR} -B ${BUILD_DIR} && cmake --build ${BUILD_DIR} -j"
  exit 1
fi

mkdir -p "${LOG_DIR}"
export OPENSSL_MODULES="${BUILD_DIR}/frontend"

pids=()
for i in $(seq 1 8); do
  (openssl speed -elapsed -provider dpdkprov rsa2048 > "${LOG_DIR}/speed_${i}.log" 2>&1) &
  pids+=("$!")
done

rc=0
for pid in "${pids[@]}"; do
  if ! wait "$pid"; then
    rc=1
  fi
done

echo "===== Per process summary ====="
for i in $(seq 1 8); do
  echo "--- process ${i} ---"
  grep -E "^rsa 2048 bits|^Doing|^version:|^built on:" "${LOG_DIR}/speed_${i}.log" || true
done

if [[ "$rc" -ne 0 ]]; then
  echo "one or more processes failed; check ${LOG_DIR}" >&2
  exit "$rc"
fi

echo "all 8 processes completed"
