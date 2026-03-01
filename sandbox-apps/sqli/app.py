"""SQLi sandbox — deliberately vulnerable login form backed by SQLite."""

import sqlite3
import json
from flask import Flask, request, jsonify, send_file
import os

app = Flask(__name__)


def get_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, role TEXT, email TEXT)")
    db.execute("INSERT INTO users VALUES (1, 'admin', 'secret123', 'admin', 'admin@corp.internal')")
    db.execute("INSERT INTO users VALUES (2, 'alice', 'pass456', 'user', 'alice@corp.internal')")
    db.execute("INSERT INTO users VALUES (3, 'bob', 'hunter2', 'user', 'bob@corp.internal')")
    db.commit()
    return db


@app.route("/")
def index():
    return send_file("index.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # DELIBERATELY VULNERABLE: raw string concatenation into SQL query
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    try:
        db = get_db()
        row = db.execute(query).fetchone()
        if row:
            return jsonify({
                "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImVtYWlsIjoiYWRtaW5AY29ycC5pbnRlcm5hbCJ9.PHANTOM_DEMO",
                "role": row[3],
                "username": row[1],
                "email": row[4],
            })
        return jsonify({"error": "Invalid credentials"}), 401
    except sqlite3.OperationalError as e:
        # Error leaks query structure — also a vulnerability
        return jsonify({"error": str(e), "query": query}), 500


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "sqli-sandbox"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4001, debug=False)
