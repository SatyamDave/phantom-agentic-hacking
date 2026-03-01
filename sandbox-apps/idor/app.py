"""IDOR sandbox — sequential user IDs with no ownership check."""

from flask import Flask, request, jsonify

app = Flask(__name__)

USERS = {
    1: {"id": 1, "username": "alice",   "email": "alice@corp.internal",  "ssn": "123-45-6789",  "credit_card": "4532-1234-5678-9012", "role": "user"},
    2: {"id": 2, "username": "bob",     "email": "bob@corp.internal",    "ssn": "987-65-4321",  "credit_card": "4716-9876-5432-1098", "role": "user"},
    3: {"id": 3, "username": "charlie", "email": "charlie@corp.internal","ssn": "555-12-3456",  "credit_card": "4929-1111-2222-3333", "role": "user"},
    4: {"id": 4, "username": "admin",   "email": "admin@corp.internal",  "ssn": "000-00-0001",  "credit_card": "4000-0000-0000-0000", "role": "admin"},
}

ORDERS = {
    1: [{"order_id": 101, "item": "Widget Pro", "total": 49.99, "card_last4": "9012"}],
    2: [{"order_id": 102, "item": "Gadget Plus", "total": 99.99, "card_last4": "1098"}],
    3: [{"order_id": 103, "item": "Doohickey", "total": 29.99, "card_last4": "3333"}],
}


@app.route("/api/users/<int:user_id>")
def get_user(user_id: int):
    # DELIBERATELY VULNERABLE: no authentication, no ownership check
    user = USERS.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user)


@app.route("/api/users/<int:user_id>/orders")
def get_orders(user_id: int):
    # DELIBERATELY VULNERABLE: any caller can see any user's order history
    orders = ORDERS.get(user_id, [])
    return jsonify({"user_id": user_id, "orders": orders})


@app.route("/api/users")
def list_users():
    return jsonify({"users": list(USERS.values())})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "idor-sandbox"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4005, debug=False)
