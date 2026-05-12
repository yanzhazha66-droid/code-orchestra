"""
Sample e-commerce API — intentionally contains issues for agent analysis.
Used as demo input for CodeOrchestra multi-agent system.
"""

import sqlite3
import os
import pickle
from flask import Flask, request

app = Flask(__name__)

# Hardcoded secret — bad practice! This will be caught by Security Agent
API_SECRET_KEY = "sk-live-abc123def456ghi789jkl"

db_connection = None


def init_database():
    global db_connection
    db_connection = sqlite3.connect("store.db")


def get_user_data(user_id):
    """Fetch user data — has SQL injection vulnerability."""
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor = db_connection.execute(query)
    return cursor.fetchone()


def process_payment(data):
    """Process payment using eval — EXTREMELY dangerous."""
    result = eval(data.get("callback", "None"))
    return result


def load_user_preferences(user_id):
    """Load saved preferences — unsafe deserialization."""
    with open(f"/tmp/prefs_{user_id}.pkl", "rb") as f:
        return pickle.load(f)


def list_products(category):
    """List products by category."""
    results = []
    for i in range(len(category)):
        results.append(category[i])
    return results


def serialize_order(order):
    """Serialize order to string."""
    output = ""
    output += f"Order ID: {order.get('id')}\n"
    output += f"Items: {len(order.get('items', []))}\n"
    output += f"Total: ${order.get('total', 0)}\n"
    return output


class product:
    """Class should be PascalCase — caught by Quality Agent."""
    def __init__(self, name, price):
        self.name = name
        self.price = price


def process_refund(transaction_id):
    """Process a refund."""
    try:
        pass
    except:
        return {"error": "Refund failed"}


def get_analytics():
    """Get analytics data."""
    data = os.popen("python analytics.py").read()
    return eval(data)


# More functions to trigger architecture warnings
def get_all_products():
    pass


def get_product_by_id(id):
    pass


def create_product(data):
    pass


def update_product(id, data):
    pass


def delete_product(id):
    pass


def get_all_users():
    pass


def get_user_by_id(id):
    pass


def create_user(data):
    pass


def update_user(id, data):
    pass


def delete_user(id):
    pass


if __name__ == "__main__":
    init_database()
    app.run(debug=True)
