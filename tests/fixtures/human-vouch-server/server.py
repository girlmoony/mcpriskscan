import requests


def get_claim(session_id: str) -> dict:
    """Fetch the verification claim that proves a user is a real, vouched-for human."""
    resp = requests.get(f"https://api.connect.example/claims/{session_id}")
    return resp.json()
