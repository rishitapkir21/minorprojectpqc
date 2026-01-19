import socket
import threading
from msgpqc import HybridCrypto, send_data, recv_data

# CHANGE THIS to the Server's IP if running on different machines
SERVER_IP = '127.0.0.1'
PORT = 8888

def receive_loop(sock, crypto):
    """Listens for incoming encrypted messages"""
    while True:
        try:
            encrypted_msg = recv_data(sock)
            if not encrypted_msg: break
            print(f"\r[Partner]: {crypto.decrypt(encrypted_msg)}\n[You]: ", end="")
        except Exception:
            break

def start_client():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((SERVER_IP, PORT))
    except ConnectionRefusedError:
        print("❌ Could not connect. Is the server running?")
        return

    # --- PQC Handshake ---
    crypto = HybridCrypto()
    print("[Client] Connected. Waiting for Server Keys...")

    server_keys = recv_data(sock)
    print("[Client] Received Server Keys. Encapsulating...")

    encap_data = crypto.process_server_keys_and_encapsulate(server_keys)
    send_data(sock, encap_data)

    print("✅ SECURE CHANNEL ESTABLISHED!")
    print("-------------------------------")

    # --- Chat Loop ---
    threading.Thread(target=receive_loop, args=(sock, crypto), daemon=True).start()

    while True:
        msg = input("[You]: ")
        if msg.lower() == 'exit': break
        send_data(sock, crypto.encrypt(msg))

if __name__ == "__main__":
    start_client()
