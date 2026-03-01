#!/bin/bash

IMAGES=false
ALL=false

for arg in "$@"; do
  case $arg in
    --images) IMAGES=true ;;
    --all)    ALL=true; IMAGES=true ;;
  esac
done

echo "Stopping containers..."
docker compose down

if $IMAGES; then
  echo "Removing built images..."
  docker compose down --rmi local 2>/dev/null || true
fi

if $ALL; then
  echo "Removing frontend/node_modules..."
  rm -rf frontend/node_modules

  echo "Removing backend/.venv..."
  rm -rf backend/.venv
fi

echo "Done."
