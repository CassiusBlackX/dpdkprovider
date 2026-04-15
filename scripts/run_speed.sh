#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"

if [[ ! -f "${BUILD_DIR}/frontend/vcprov.so" ]]; then
  echo "vcprov.so not found, build first: cmake -S ${ROOT_DIR} -B ${BUILD_DIR} && cmake --build ${BUILD_DIR} -j"
  exit 1
fi

export OPENSSL_MODULES="${BUILD_DIR}/frontend"

openssl speed -elapsed -provider vcprov rsa2048
