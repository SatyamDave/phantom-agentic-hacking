"""SSRF sandbox — deliberately vulnerable callback endpoint with no URL allowlist."""

import httpx
from flask import Flask, request, jsonify, send_file

app = Flask(__name__)


@app.route("/")
def index():
    return send_file("index.html")


@app.route("/callback")
def callback():
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "url parameter required. Usage: /callback?url=https://example.com"}), 400

    # DELIBERATELY VULNERABLE: no URL allowlist, no IP filtering, no scheme restriction
    try:
        resp = httpx.get(url, timeout=5, follow_redirects=True)
        content_type = resp.headers.get("content-type", "text/plain")

        if "application/json" in content_type:
            return resp.json(), resp.status_code
        return resp.text, resp.status_code, {"Content-Type": content_type}
    except httpx.ConnectError as e:
        return jsonify({"error": f"Connection failed: {e}"}), 502
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "ssrf-sandbox"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4002, debug=False)
