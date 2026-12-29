#!/usr/bin/env bash
set -euo pipefail

echo "[1/3] Running Trivy filesystem & IaC scan..."
trivy fs --config trivy.yaml --scanners vuln,secret,misconfig .

echo "[2/3] Checking Rust advisories..."
cargo audit --deny warnings
cargo deny check

echo "[3/3] Rebuilding & scanning runtime container image..."
docker build --pull -t oplot-wiki:local-scan .
trivy image --config trivy.yaml oplot-wiki:local-scan

echo "All security gates passed."
