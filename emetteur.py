import socket
import os
import random
from aes_encrypt import aes128_encrypt_block
from hamming_ecc import encode_block_hamming, pack_message_with_crc, change_random_bit

HOST = "127.0.0.1"
PORT = 65432
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def pkcs7_pad(data: bytes, block_size: int = 12) -> bytes:
    """Complète les données pour obtenir un multiple exact de 12 octets."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def simulate_noisy_channel(packet_32b: bytes, max_faults: int = 5) -> tuple[bytes, int]:
    """
    Simule un canal bruité injectant entre 0 et max_faults bits d'erreur par envoi.
    Ajustez max_faults pour observer les corrections vs les retransmissions NACK.
    """
    nb_faults = random.randint(0, max_faults)
    if nb_faults == 0:
        return packet_32b, 0
    return change_random_bit(packet_32b, nb_faults), nb_faults


def send_message(message: str, max_channel_faults: int = 5):
    raw_bytes = message.encode("utf-8")
    padded_bytes = pkcs7_pad(raw_bytes, block_size=12)
    chunks_12b = [padded_bytes[i : i + 12] for i in range(0, len(padded_bytes), 12)]

    # Vecteur d'initialisation (IV) aléatoire pour le mode CBC
    iv = os.urandom(16)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect((HOST, PORT))
        print(f"[ÉMETTEUR] Connecté au récepteur {HOST}:{PORT}")

        # 1. Envoi de l'IV (16 octets) et du nombre de blocs (4 octets)
        client.sendall(iv)
        client.sendall(len(chunks_12b).to_bytes(4, byteorder="big"))

        prev_cipher_block = iv
        total_transmissions = 0

        # 2. Chiffrement, encodage Hamming et boucle d'envoi ARQ par bloc
        for idx, chunk in enumerate(chunks_12b):
            # Ajout du CRC-32 (12 + 4 = 16 octets) puis chaînage CBC + AES-128
            block_16b = pack_message_with_crc(chunk)
            cbc_input = bytes(a ^ b for a, b in zip(block_16b, prev_cipher_block))
            cipher_block = aes128_encrypt_block(cbc_input, KEY)

            # Encodage matriciel Hamming (16 -> 32 octets)
            clean_encoded_32b = encode_block_hamming(cipher_block)

            attempt = 0
            while True:
                attempt += 1
                total_transmissions += 1

                # Passage sur le canal bruité (altération aléatoire)
                transmitted_32b, injected = simulate_noisy_channel(clean_encoded_32b, max_faults=max_channel_faults)
                client.sendall(transmitted_32b)

                # Attente de la réponse du récepteur (ACK ou NACK)
                response = client.recv(32).decode("utf-8")

                if response == "ACK_OK":
                    print(f"  [Bloc {idx + 1}/{len(chunks_12b)}] Tentative #{attempt} ({injected} faute(s) sur canal) -> ACK_OK")
                    prev_cipher_block = cipher_block
                    break
                else:
                    print(f"  [Bloc {idx + 1}/{len(chunks_12b)}] Tentative #{attempt} ({injected} faute(s) sur canal) -> {response} (Retransmission...)")

        print(f"\n[ÉMETTEUR] Transmission terminée : {len(chunks_12b)} blocs validés en {total_transmissions} envois au total.")


if __name__ == "__main__":
    secret_text = (
        "Communication sécurisée AES-128 CBC protégée par matrice de Hamming (8,4) "
        "et protocole de retransmission automatique ACK/NACK."
    )
    send_message(secret_text, max_channel_faults=6)