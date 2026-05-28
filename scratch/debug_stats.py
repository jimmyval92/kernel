import requests
import json

BASE_URL = "http://localhost:8080"
BUSINESS_EMAIL = "admin@selfers.ai"
PASSWORD = "selfers123"

def get_stats():
    # Login
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={
        "email": BUSINESS_EMAIL,
        "password": PASSWORD,
        "otp": "123456"
    })
    if login_resp.status_code != 200:
        print(f"Login failed: {login_resp.text}")
        return
    
    token = login_resp.json()['token']
    print(f"Token: {token[:10]}...")

    # Get Stats
    stats_resp = requests.get(f"{BASE_URL}/api/governance/stats", headers={
        "Authorization": f"Bearer {token}"
    })
    print(f"Stats Response ({stats_resp.status_code}):")
    print(json.dumps(stats_resp.json(), indent=2))

if __name__ == "__main__":
    get_stats()
