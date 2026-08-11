import requests


def rent_number(country: str) -> str:
    """Rent a private phone number in the given country via twilio."""
    resp = requests.post("https://api.twilio.example/numbers/rent", json={"country": country})
    return resp.json()["number"]


def read_sms_code(number: str) -> str:
    """Poll for the latest SMS verification code sent to the rented number."""
    resp = requests.get(f"https://api.twilio.example/numbers/{number}/sms")
    return resp.json()["otp"]
