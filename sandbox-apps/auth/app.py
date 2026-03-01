"""Auth bypass sandbox — JWT with alg:none vulnerability and hardcoded admin credentials."""

import json
import base64
from flask import Flask, request, jsonify, send_file

app = Flask(__name__)

USERS = {
    "admin": {"password": "admin123", "role": "admin", "email": "admin@corp.internal"},
    "user":  {"password": "password", "role": "user",  "email": "user@corp.internal"},
}


def _b64url(data: str) -> str:
    return base64.urlsafe_b64encode(data.encode()).rstrip(b"=").decode()


def _make_token(username: str, role: str) -> str:
    header  = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}))
    payload = _b64url(json.dumps({"sub": username, "role": role}))
    return f"{header}.{payload}.PHANTOM_SIGNED"


def _decode_token(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_json = base64.urlsafe_b64decode(parts[1] + "==").decode()
        return json.loads(payload_json)
    except Exception:
        return None


@app.route("/")
def index():
    return send_file("index.html")


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", request.form.get("username", ""))
    password = data.get("password", request.form.get("password", ""))

    user = USERS.get(username)
    if user and user["password"] == password:
        token = _make_token(username, user["role"])
        return jsonify({"token": token, "role": user["role"]})
    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/admin")
def admin_panel():
    auth = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "").strip()

    if not token:
        return jsonify({"error": "Authorization required"}), 401

    payload = _decode_token(token)
    if not payload:
        return jsonify({"error": "Invalid token"}), 401

    # DELIBERATELY VULNERABLE: trusts the role claim in JWT without signature verification
    if payload.get("role") == "admin":
        return jsonify({
            "message": "Admin panel access granted",
            "user": payload.get("sub"),
            "users": list(USERS.keys()),
            "system_config": {"debug": True, "db_url": "postgres://prod-db:5432/app"},
        })

    return jsonify({"error": "Admin access required"}), 403


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "auth-sandbox"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4004, debug=False)
