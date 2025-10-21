import socket
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# --- RSA Keys ---
if not os.path.exists("alice_private_key.pem"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open("alice_private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    public_key = private_key.public_key()
    with open("alice_public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
else:
    with open("alice_private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    with open("alice_public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

# --- Load Bob's public key ---
with open("bob_public_key.pem", "rb") as f:
    bob_public_key = serialization.load_pem_public_key(f.read())

# --- AES key ---
aes_key = os.urandom(32)  # AES-256
encrypted_session_key = bob_public_key.encrypt(
    aes_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
)

def encrypt_message(aes_key, plaintext):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return iv + ciphertext

HOST = '127.0.0.1'
PORT = 65432

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    s.send(encrypted_session_key)  # send session key first
    print("AES session key sent to Bob. You can start messaging now.")

    while True:
        msg = input("You: ")
        if msg.lower() == "exit":
            break
        s.send(encrypt_message(aes_key, msg))

print("Disconnected from server.")
