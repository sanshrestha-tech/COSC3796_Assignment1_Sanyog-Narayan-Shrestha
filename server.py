import socket
import threading

clients = []

def handle_client(conn, addr):
    print(f"Connected by {addr}")
    clients.append(conn)
    try:
        while True:
            try:
                data = conn.recv(4096)
                if not data:
                    continue  # don’t disconnect if temporarily no data
                print(f"Received (ciphertext): {data}")
                # Forward to all other clients
                for client in clients:
                    if client != conn:
                        try:
                            client.send(data)
                        except:
                            pass
            except:
                continue
    finally:
        print(f"Disconnected {addr}")
        if conn in clients:
            clients.remove(conn)
        conn.close()

HOST = '127.0.0.1'
PORT = 65432

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # reuse port
    s.bind((HOST, PORT))
    s.listen()
    print(f"Server listening on {HOST}:{PORT}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
