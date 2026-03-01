"""XSS sandbox — deliberately vulnerable search endpoint that reflects input unsanitized."""

from flask import Flask, request, jsonify, send_file

app = Flask(__name__)

PRODUCTS = [
    {"id": 1, "name": "Widget Pro", "price": 49.99},
    {"id": 2, "name": "Gadget Plus", "price": 99.99},
    {"id": 3, "name": "Doohickey Max", "price": 29.99},
]


@app.route("/")
def index():
    return send_file("index.html")


@app.route("/search")
def search():
    query = request.args.get("q", "")

    # DELIBERATELY VULNERABLE: user input reflected directly into HTML without escaping
    results = [p for p in PRODUCTS if query.lower() in p["name"].lower()] if query else PRODUCTS

    html = f"""<!DOCTYPE html>
<html>
<head><title>Product Search</title></head>
<body>
  <h2>Search Results for: {query}</h2>
  <p>Found {len(results)} result(s)</p>
  <ul>
    {''.join(f'<li>{p["name"]} — ${p["price"]}</li>' for p in results)}
  </ul>
  <p>Session token: <span id="token">sess_abc123xyz_user_token</span></p>
</body>
</html>"""
    return html, 200, {"Content-Type": "text/html"}


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "xss-sandbox"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4003, debug=False)
