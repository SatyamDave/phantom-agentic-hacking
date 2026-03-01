#!/bin/bash
set -e

# Check for .env
if [ ! -f .env ]; then
  echo "ERROR: .env file not found. Copy .env.example and fill in your keys."
  exit 1
fi

# Parse flags
BUILD=false
DETACH=true
LOCAL=false
for arg in "$@"; do
  case $arg in
    --build|-b) BUILD=true ;;
    --fg)       DETACH=false ;;
    --local)    LOCAL=true ;;
  esac
done

# ─── LOCAL MODE ──────────────────────────────────────────────────────────────
# Sandboxes + Juice Shop run in Docker.
# Backend + frontend run natively (fast iteration, no rebuild needed).
# ─────────────────────────────────────────────────────────────────────────────
if $LOCAL; then
  SANDBOX_SERVICES="juice-shop sqli-sandbox ssrf-sandbox ssrf-internal xss-sandbox auth-sandbox idor-sandbox"
  BUILD_FLAG=""
  $BUILD && BUILD_FLAG="--build"

  echo "Starting sandbox containers..."
  docker compose up -d $BUILD_FLAG $SANDBOX_SERVICES

  # Load .env into this shell
  set -a; source .env; set +a

  # Point sandbox exploit runner at localhost (Docker exposes ports to host).
  # ssrf-internal stays as Docker-internal DNS — ssrf-sandbox reaches it directly.
  export SANDBOX_HOST_SQLI=localhost
  export SANDBOX_HOST_SSRF=localhost
  export SANDBOX_HOST_XSS=localhost
  export SANDBOX_HOST_AUTH=localhost
  export SANDBOX_HOST_IDOR=localhost

  # Backend — create venv on first run
  echo "Starting backend..."
  if [ ! -d backend/.venv ]; then
    echo "  Creating Python venv..."
    python3 -m venv backend/.venv
    backend/.venv/bin/pip install -q -r backend/requirements.txt
  fi
  backend/.venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000 --reload --app-dir backend &
  BACKEND_PID=$!

  # Frontend — install deps on first run
  echo "Starting frontend..."
  if [ ! -d frontend/node_modules ]; then
    echo "  Installing npm dependencies..."
    (cd frontend && npm install -q)
  fi
  (cd frontend && npm run dev) &
  FRONTEND_PID=$!

  # Cleanup on Ctrl+C
  trap "echo ''; echo 'Stopping...'; kill $BACKEND_PID $FRONTEND_PID 2>/dev/null; docker compose stop $SANDBOX_SERVICES 2>/dev/null; exit 0" INT TERM

  # Wait for backend
  echo -n "Waiting for backend"
  for i in $(seq 1 30); do
    if curl -sf http://localhost:8000/health > /dev/null 2>&1; then
      echo " ready."
      break
    fi
    echo -n "."
    sleep 2
  done

  echo ""
  echo "Phantom is running (local mode):"
  echo "  Dashboard  →  http://localhost:5173"
  echo "  Backend    →  http://localhost:8000"
  echo "  Juice Shop →  http://localhost:3000"
  echo ""
  echo "Start a scan:"
  echo "  curl -X POST http://localhost:8000/scans \\"
  echo "    -H 'Content-Type: application/json' \\"
  echo "    -d '{\"url\": \"http://localhost:3000\", \"email\": \"you@example.com\"}'"
  echo ""
  echo "Press Ctrl+C to stop all processes."
  wait $BACKEND_PID $FRONTEND_PID

# ─── DOCKER MODE ─────────────────────────────────────────────────────────────
else
  CMD="docker compose up"
  $BUILD  && CMD="$CMD --build"
  $DETACH && CMD="$CMD -d"

  echo "Starting Phantom..."
  $CMD

  if $DETACH; then
    echo -n "Waiting for backend"
    for i in $(seq 1 30); do
      if curl -sf http://localhost:8000/health > /dev/null 2>&1; then
        echo " ready."
        break
      fi
      echo -n "."
      sleep 2
    done

    echo ""
    echo "Phantom is running:"
    echo "  Dashboard  →  http://localhost:5173"
    echo "  Backend    →  http://localhost:8000"
    echo "  Juice Shop →  http://localhost:3000"
    echo ""
    echo "Start a scan:"
    echo "  curl -X POST http://localhost:8000/scans \\"
    echo "    -H 'Content-Type: application/json' \\"
    echo "    -d '{\"url\": \"http://juice-shop:3000\", \"email\": \"you@example.com\"}'"
    echo ""
    echo "Logs:  docker compose logs -f"
    echo "Stop:  docker compose down"
  fi
fi
