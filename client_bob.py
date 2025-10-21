import socket
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# --- RSA Keys ---
if not os.path.exists("bob_private_key.pem"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open("bob_private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    public_key = private_key.public_key()
    with open("bob_public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
else:
    with open("bob_private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    with open("bob_public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

def decrypt_message(aes_key, ciphertext):
    iv = ciphertext[:16]
    actual_cipher = ciphertext[16:]
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
    decryptor = cipher.decryptor()
    return (decryptor.update(actual_cipher) + decryptor.finalize()).decode()

HOST = '127.0.0.1'
PORT = 65432

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    print("Connected to server. Waiting for AES session key...")

    # Receive exact 256 bytes for RSA-2048 session key
    received_key = b""
    while len(received_key) < 256:
        received_key += s.recv(256 - len(received_key))

    aes_key = private_key.decrypt(
        received_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    print("AES session key received. Ready to receive messages.")

    while True:
        data = s.recv(4096)
        if not data:
            continue
        try:
            plaintext = decrypt_message(aes_key, data)
            print(f"Alice: {plaintext}")
        except Exception as e:
            print("Error decrypting message:", e)
