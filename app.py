import json
import flask
import requests
import secrets
from datetime import datetime, timedelta
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from collections import OrderedDict
from flask import request, jsonify

app = flask.Flask(__name__)

# =========================
# HOME ROUTE
# =========================
@app.route("/")
def home():
    return jsonify({"status": "API running successfully"})

# =========================
# STATIC KEYS
# =========================
keys = ["arifi_777", "arifi_1_1", "arifi"]
key_store = {}

# =========================
# AES CONFIG
# =========================
key = b'Yg&tc%DEuh6%Zc^8'
iv = b'6oyZDr22E3ychjM%'

# =========================
# SAFE REQUEST WRAPPER
# =========================
def safe_get(url, headers=None, timeout=10):
    try:
        return requests.get(url, headers=headers, timeout=timeout)
    except Exception as e:
        print("GET ERROR:", e)
        return None

def safe_post(url, headers=None, data=None, timeout=15):
    try:
        return requests.post(url, headers=headers, data=data, timeout=timeout)
    except Exception as e:
        print("POST ERROR:", e)
        return None

# =========================
# VARINT + PROTOBUF (unchanged core)
# =========================
def encode_varint(number):
    encoded_bytes = []
    while True:
        byte = number & 0x7F
        number >>= 7
        if number:
            byte |= 0x80
        encoded_bytes.append(byte)
        if not number:
            break
    return bytes(encoded_bytes)

def create_varint_field(field_number, value):
    return encode_varint((field_number << 3) | 0) + encode_varint(value)

def create_length_delimited_field(field_number, value):
    encoded_value = value.encode() if isinstance(value, str) else value
    return encode_varint((field_number << 3) | 2) + encode_varint(len(encoded_value)) + encoded_value

def create_protobuf_packet(fields):
    packet = bytearray()

    for field, value in fields.items():
        if isinstance(value, int):
            packet.extend(create_varint_field(int(field), value))
        else:
            packet.extend(create_length_delimited_field(int(field), value))

    padded = pad(packet, AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(padded)

def decode_varint(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos

def decode_protobuf_to_dict(data: bytes):
    pos = 0
    result = OrderedDict()

    try:
        while pos < len(data):
            tag, pos = decode_varint(data, pos)
            field_number = str(tag >> 3)
            wire_type = tag & 0x07

            if wire_type == 2:
                length, pos = decode_varint(data, pos)
                value = data[pos:pos+length]
                pos += length
                try:
                    result[field_number] = value.decode()
                except:
                    result[field_number] = value.hex()
    except:
        return result

    return result

# =========================
# OPEN ID (SAFE)
# =========================
def get_open_id(access_token):
    url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
    headers = {"User-Agent": "GarenaMSDK/Stable"}

    response = safe_get(url, headers=headers)

    if response and response.status_code == 200:
        try:
            return response.json().get("open_id")
        except:
            return None
    return None

# =========================
# TOKEN REQUEST (SAFE)
# =========================
def get_token(access_token):
    try:
        open_id = get_open_id(access_token)

        if not open_id:
            return None

        payload = {
            22: open_id,
            29: access_token,
        }

        data = create_protobuf_packet(payload)

        url = "https://loginbp.ggblueshark.com/MajorLogin"
        headers = {"Content-Type": "application/octet-stream"}

        response = safe_post(url, headers=headers, data=data, timeout=15)

        if response and response.status_code == 200:
            dec = decode_protobuf_to_dict(response.content)
            return dec.get("8")

        return None

    except Exception as e:
        print("TOKEN ERROR:", e)
        return None

# =========================
# KEY CHECK
# =========================
def is_key_valid(user_key):
    if user_key in keys:
        return True
    if user_key in key_store:
        return True
    return False

# =========================
# API ROUTE
# =========================
@app.route('/get_token')
def main():
    try:
        access_token = request.args.get("access_token")
        user_key = request.args.get("key")

        if not access_token or not user_key:
            return jsonify({"error": "missing params"}), 400

        if not is_key_valid(user_key):
            return jsonify({"status": "invalid key"}), 403

        token = get_token(access_token)

        if not token:
            return jsonify({"status": "failed", "token": None})

        return jsonify({"status": "success", "token": token})

    except Exception as e:
        return jsonify({"error": "server error", "details": str(e)}), 500

# =========================
# CREATE KEY
# =========================
@app.route('/create_key', methods=['POST'])
def create_key():
    admin = request.args.get("admin")

    if admin != "true":
        return jsonify({"status": "unauthorized"}), 403

    new_key = secrets.token_hex(8)

    key_store[new_key] = {
        "created": str(datetime.now()),
        "expire": str(datetime.now() + timedelta(days=1))
    }

    return jsonify({"status": "success", "key": new_key})

# =========================
# RUN
# =========================
if __name__ == "__main__":
    app.run()