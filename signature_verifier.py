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

# PUBLIC KEY NI O‘QISH
with open("public_key.json", "r") as f:
    pub = json.load(f)

n = int(pub["n"])
e = int(pub["e"])

# INTERAKTIV XABAR KIRITISH
message = input("Tekshirmoqchi bo‘lgan asl xabaringizni kiriting:\n>>> ").encode()

# IMZONI KIRITISH (BASE64)
sig_b64 = input("\nImzoni (signature.b64 dagi) Base64 ko‘rinishda kiriting:\n>>> ")
signature = base64.b64decode(sig_b64)

# RSA MODUL UZUNLIGI
k = (n.bit_length() + 7) // 8

# IMZONI OCHISH (RSA VERIFY)
s_int = bytes_to_int(signature)
m_int = pow(s_int, e, n)
em = int_to_bytes(m_int, k)

# ASL HASH (SHA-256)
h = sha256(message).digest()
digest_info = SHA256_DER_PREFIX + h

# PKCS#1 v1.5 FORMATINI TEKSHIRISH
if em.startswith(b"\x00\x01") and b"\x00" in em[2:]:
    idx = em.find(b"\x00", 2)
    recovered = em[idx + 1:]

    if recovered == digest_info:
        print("\n✅ Imzo TO‘G‘RI!")
    else:
        print("\n❌ Imzo NOTO‘G‘RI!")
else:
    print("\n❌ Imzo NOTO‘G‘RI!")