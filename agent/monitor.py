import os
import time
import requests
from pathlib import Path
from dotenv import load_dotenv

# Load device token
env_path = Path(__file__).with_name(".env")
load_dotenv(env_path)

DEVICE_TOKEN = os.getenv("DEVICE_TOKEN")
API_URL = "http://127.0.0.1:8000/api/devices/heartbeat"

if not DEVICE_TOKEN:
    raise SystemExit("ERROR: DEVICE_TOKEN not found in agent/.env")

print("SecureGuard Monitoring Agent Started")
print("Device: My Acer Laptop")

while True:
    try:
        response = requests.post(
            API_URL,
            json={"device_token": DEVICE_TOKEN},
            timeout=10
        )

        if response.status_code == 200:
            print("Heartbeat sent successfully - Device ONLINE")
        else:
            print("Heartbeat failed:", response.status_code)

    except requests.RequestException:
        print("Cannot connect to SecureGuard server")

    time.sleep(30)