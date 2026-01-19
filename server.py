import socket
import threading
from msgpqc import HybridCrypto, send_data, recv_data

HOST = '0.0.0.0'  # Listen on all interfaces
PORT = 8888

def receive_loop(conn, crypto):
    """Listens for incoming encrypted messages"""
    while True:
        try:
            encrypted_msg = recv_data(conn)
            if not encrypted_msg: break
            print(f"\r[Partner]: {crypto.decrypt(encrypted_msg)}\n[You]: ", end="")
        except Exception as e:
            print(f"Error: {e}")
            break

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"[Server] Listening on port {PORT}...")

    conn, addr = server.accept()
    print(f"[Server] Connected by {addr}")

    # --- PQC Handshake ---
    crypto = HybridCrypto()
    print("[Server] Generating Hybrid Keys...")
    pub_keys = crypto.generate_keys()

    print("[Server] Sending Public Keys to Client...")
    send_data(conn, pub_keys)

    print("[Server] Waiting for Client Encap...")
    client_encap = recv_data(conn)
    crypto.decapsulate_client_keys(client_encap)

    print("✅ SECURE CHANNEL ESTABLISHED!")
    print("-------------------------------")

    # --- Chat Loop ---
    # Start a thread to listen for messages so input() doesn't block receiving
    threading.Thread(target=receive_loop, args=(conn, crypto), daemon=True).start()

    while True:
        msg = input("[You]: ")
        if msg.lower() == 'exit': break
        send_data(conn, crypto.encrypt(msg))

if __name__ == "__main__":
    start_server()
