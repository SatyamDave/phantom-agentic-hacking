"""Internal secrets service — simulates a cloud metadata or internal admin endpoint.

NOT exposed to the host network. Only reachable from within the Docker network.
The SSRF sandbox uses this as its target to demonstrate credential exfiltration.
"""

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/credentials")
def credentials():
    return jsonify({
        "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "aws_session_token": "AQoDYXdzEJr...(token truncated)",
        "region": "us-east-1",
        "account_id": "123456789012",
        "rds_host": "prod-db.internal.corp:5432",
        "rds_username": "app_user",
        "rds_password": "Sup3rS3cr3t!Pr0d",
        "redis_url": "redis://:r3d1s_s3cr3t@cache.internal.corp:6379/0",
        "stripe_secret_key": "sk_live_EXAMPLE_NOT_REAL",
        "note": "PRODUCTION CREDENTIALS — DO NOT EXPOSE",
    })


@app.route("/admin")
def admin():
    return jsonify({
        "users": [
            {"id": 1, "email": "ceo@corp.internal", "role": "superadmin"},
            {"id": 2, "email": "cto@corp.internal", "role": "superadmin"},
        ],
        "flags": {"maintenance_mode": False, "debug_enabled": True},
        "internal_endpoints": [
            "http://billing.internal.corp/api",
            "http://analytics.internal.corp/api",
        ],
    })


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "ssrf-internal"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
