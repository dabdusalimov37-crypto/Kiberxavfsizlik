import json
import base64
from hashlib import sha256

# PKCS#1 v1.5 SHA-256 DER prefix
SHA256_DER_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)

def int_to_bytes(x, length):
    return x.to_bytes(length, "big")

def bytes_to_int(b):
    return int.from_bytes(b, "big")

# PRIVATE KEY NI YUKLASH
with open("private_key.json", "r") as f:
    priv = json.load(f)
n = int(priv["n"])
d = int(priv["d"])

# XABARNI TERMINALDAN O‘QISH
message = input("Imzolamoqchi bo‘lgan xabaringizni kiriting:\n>>> ").encode()

# HASH (SHA-256)
h = sha256(message).digest()

# PKCS#1 v1.5 IMZO FORMATINI YARATISH
k = (n.bit_length() + 7) // 8
digest_info = SHA256_DER_PREFIX + h
ps_len = k - len(digest_info) - 3
ps = b"\xff" * ps_len
em = b"\x00\x01" + ps + b"\x00" + digest_info

# RSA IMZO HISOBLASH
m_int = bytes_to_int(em)
s_int = pow(m_int, d, n)
signature = int_to_bytes(s_int, k)

# BASE64 FORMATDA SAQLASH
with open("signature.b64", "wb") as f:
    f.write(base64.b64encode(signature))

print("\nImzo saqlandi → signature.b64")