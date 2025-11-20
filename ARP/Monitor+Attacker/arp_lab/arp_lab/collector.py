from flask import Flask, request, jsonify
import json, time, threading
from collections import defaultdict
import requests
import subprocess

# ==================== CONFIG ====================
GATEWAY_IP = "10.227.18.55"
GATEWAY_MAC = "b6:a9:80:72:d5:36"   # REMOVE the space
WHATSAPP_ENABLED = True

PHONE_NUMBER_ID = "828495120354449"
ACCESS_TOKEN = "EAAKNU8jVSP4BPwmrG4yNkqUbeMHDUHKZCK7YBYyqtKx97sGVgEG9j222lZCFDvnb4ZBVcByQnqMwAEvvMBfhWYAyVeSKz6ZArLsgnKdRiNRYex37ppL2MdhlXsDAHuZC71EWtWiPtE0MdZAWeu0Y7kbrL2JLzATR0UyOE14oSZArIkPlWLwSu9Vr4r2lfwuHHvOhUl88fxX56PRRqrlTYzDHlX44oX2ZA7MjJsxel9EF1QBxM6KGdFFkHbQeJSAiMQZA2GkEZB9ykU8NaTrvPH1D4EvWvh"

DEVICE_PHONE_MAP = {
    "victim-1": "+923002406420",
    "victim-2": "+923182333721"
}

LOCK = threading.Lock()
app = Flask(__name__)

last_seen_gateway_mac = {}   # Store last gateway MAC per device


# ==================== SCAPY HEAL ====================
from scapy.all import sendp, Ether, ARP, conf

def heal_arp(victim_ip, gateway_ip, gateway_mac, iface="Wi-Fi"):
    try:
        print(f"[HEAL] Restoring for victim {victim_ip}")

        conf.iface = iface

        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        arp = ARP(
            op=2,
            psrc=gateway_ip,
            hwsrc=gateway_mac,
            pdst=victim_ip,
            hwdst="ff:ff:ff:ff:ff:ff"
        )

        for _ in range(10):
            sendp(ether / arp, verbose=False)
            time.sleep(0.3)

        print("[HEAL] Sent correct gateway mapping.")

    except Exception as e:
        print("ERROR:", e)



# ==================== WHATSAPP ====================
def send_whatsapp_text(device_id, message):
    if device_id not in DEVICE_PHONE_MAP:
        return

    url = f"https://graph.facebook.com/v20.0/{PHONE_NUMBER_ID}/messages"
    payload = {
        "messaging_product": "whatsapp",
        "to": DEVICE_PHONE_MAP[device_id],
        "type": "text",
        "text": {"body": message}
    }
    headers = {
        "Authorization": f"Bearer {ACCESS_TOKEN}",
        "Content-Type": "application/json"
    }

    try:
        r = requests.post(url, json=payload, headers=headers, timeout=10)
        print(f"WhatsApp: {r.status_code} | {r.text}")
    except Exception as e:
        print("WA ERROR:", e)



# ==================== SIMPLE ALERT (only when gateway poisoned) ====================
def send_gateway_spoof_alert(device_id, attacker_mac, victim_ip):

    message = (
    "⚠️ SECURITY ALERT – NETWORK ATTACK DETECTED ⚠️\n\n"
    "Your internet connection appears to be under a suspicious activity.\n"
    "Someone may be trying to interfere with your network traffic.\n\n"
    "✔ We have detected unusual changes in your router connection.\n"
    "✔ Your device is now being protected.\n\n"
    "No action needed from your side. Stay alert and avoid using sensitive accounts during the attack.\n"
    "🛡️ Protection is active..."
)


    send_whatsapp_text(device_id, message)

    # Start ARP healing
    heal_arp(victim_ip, GATEWAY_IP, GATEWAY_MAC)



# ==================== REPORT ONLY GATEWAY SPOOFING ====================
@app.route("/report", methods=["POST"])
def report():
    device_id = request.headers.get("X-Device-Id")
    if device_id not in DEVICE_PHONE_MAP:
        return "unauthorized", 401

    data = request.get_json(force=True)
    arp_table = data.get("full", {})
    victim_ip = data.get("my_ip")   # IMPORTANT: sent by client device

    with LOCK:

        # Only look at gateway row
        if GATEWAY_IP in arp_table:

            current_gateway_mac = arp_table[GATEWAY_IP].get("mac", "").lower()
            previous_mac = last_seen_gateway_mac.get(device_id)

            # If first time seeing
            if previous_mac is None:
                last_seen_gateway_mac[device_id] = current_gateway_mac
                return jsonify({"status": "ok", "alert": False})

            # If MAC changed → ATTACK
            if current_gateway_mac != GATEWAY_MAC.lower():
                print("\n===== GATEWAY SPOOF DETECTED =====")
                print("Device:", device_id)
                print("Victim IP:", victim_ip)
                print("Attacker MAC:", current_gateway_mac)
                print("====================================\n")

                send_gateway_spoof_alert(
                    device_id=device_id,
                    attacker_mac=current_gateway_mac,
                    victim_ip=victim_ip
                )

            # Update history
            last_seen_gateway_mac[device_id] = current_gateway_mac

    return jsonify({"status": "ok"})



# ==================== RUN SERVER ====================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
