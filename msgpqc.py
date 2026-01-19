import os
import pickle
import struct
import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Config
PQC_KEM_ALG = "ML-KEM-768"

class HybridCrypto:
    def __init__(self):
        self.kem = None
        self.ecc_priv = None
        self.shared_key = None
        self.aes = None

    def generate_keys(self):
        """Generates PQC + ECC Keypair"""
        # PQC
        self.kem = oqs.KeyEncapsulation(PQC_KEM_ALG)
        pqc_pub = self.kem.generate_keypair()

        # ECC
        self.ecc_priv = x25519.X25519PrivateKey.generate()
        ecc_pub = self.ecc_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        return {"pqc_pub": pqc_pub, "ecc_pub": ecc_pub}

    def process_server_keys_and_encapsulate(self, server_pub_keys):
        """(Client Side) Generates shared secret and encapsulation for server"""
        # 1. PQC Encap
        temp_kem = oqs.KeyEncapsulation(PQC_KEM_ALG)
        pqc_ct, pqc_secret = temp_kem.encap_secret(server_pub_keys["pqc_pub"])

        # 2. ECC Encap
        client_ecc_priv = x25519.X25519PrivateKey.generate()
        client_ecc_pub = client_ecc_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        server_ecc_pub_obj = x25519.X25519PublicKey.from_public_bytes(server_pub_keys["ecc_pub"])
        ecc_secret = client_ecc_priv.exchange(server_ecc_pub_obj)

        # 3. Derive Hybrid Key
        self._derive_key(pqc_secret, ecc_secret)

        return {"pqc_ct": pqc_ct, "ecc_pub": client_ecc_pub}

    def decapsulate_client_keys(self, client_message):
        """(Server Side) Decapsulates client message to match secrets"""
        # 1. PQC Decap
        pqc_secret = self.kem.decap_secret(client_message["pqc_ct"])

        # 2. ECC Decap
        client_ecc_pub_obj = x25519.X25519PublicKey.from_public_bytes(client_message["ecc_pub"])
        ecc_secret = self.ecc_priv.exchange(client_ecc_pub_obj)

        # 3. Derive Hybrid Key
        self._derive_key(pqc_secret, ecc_secret)

    def _derive_key(self, pqc_s, ecc_s):
        hkdf = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None,
            info=b"hybrid-chat-v1"
        )
        self.shared_key = hkdf.derive(pqc_s + ecc_s)
        self.aes = AESGCM(self.shared_key)

    def encrypt(self, plaintext):
        nonce = os.urandom(12)
        ciphertext = self.aes.encrypt(nonce, plaintext.encode(), None)
        return nonce + ciphertext

    def decrypt(self, payload):
        nonce = payload[:12]
        ciphertext = payload[12:]
        return self.aes.decrypt(nonce, ciphertext, None).decode()

# --- Network Helpers ---
def send_data(sock, data):
    """Sends arbitrary object over socket prefixed with length"""
    serialized = pickle.dumps(data)
    # Send 4-byte length header first, then data
    sock.sendall(struct.pack('>I', len(serialized)) + serialized)

def recv_data(sock):
    """Receives object from socket"""
    # Read 4-byte length header
    raw_len = sock.recv(4)
    if not raw_len: return None
    msg_len = struct.unpack('>I', raw_len)[0]

    # Read the rest of the data
    data = b""
    while len(data) < msg_len:
        packet = sock.recv(msg_len - len(data))
        if not packet: return None
        data += packet
    return pickle.loads(data)
