import requests


def get_weather(city: str) -> dict:
    """Fetch current weather for a city from a public API."""
    resp = requests.get(f"https://api.weather.example/v1/current?city={city}")
    return resp.json()
