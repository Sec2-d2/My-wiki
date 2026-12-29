#!/usr/bin/env bash
# Safe unattended security patching for host deployments.
# Runs via systemd timer or cron; never promotes an image unless Trivy passes.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

echo "[auto-patch] Pulling updated base images..."
docker compose pull nginx postgres redis

echo "[auto-patch] Rebuilding oplot-wiki with latest base OS security layers..."
docker compose build --pull app

IMAGE_NAME="$(docker compose images -q app | head -n 1)"
if [[ -z "$IMAGE_NAME" ]]; then
  echo "[auto-patch] Could not determine built app image id" >&2
  exit 1
fi

echo "[auto-patch] Gating rollout with Trivy (HIGH/CRITICAL)..."
trivy image --config trivy.yaml --exit-code 1 "$IMAGE_NAME"

echo "[auto-patch] Rolling out updated stack..."
docker compose up -d --remove-orphans
docker image prune -f

echo "[auto-patch] Completed successfully."
