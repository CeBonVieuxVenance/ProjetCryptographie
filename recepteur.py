import socket
import os
from aes_decrypt import aes128_decrypt_block
from hamming_ecc import decode_block_hamming, verify_and_unpack_crc, UnrecoverableError

HOST = "127.0.0.1"
PORT = 65432
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def recv_exact(conn: socket.socket, n: int) -> bytes:
    """Garantit la lecture exacte de n octets sur le flux TCP."""
    data = bytearray()
    while len(data) < n:
        packet = conn.recv(n - len(data))
        if not packet:
            raise ConnectionError("Connexion fermée prématurément par l'émetteur.")
        data.extend(packet)
    return bytes(data)


def pkcs7_unpad(padded_data: bytes) -> bytes:
    """Retire le remplissage PKCS#7 en fin de message complet."""
    pad_len = padded_data[-1]
    if pad_len < 1 or pad_len > 12 or padded_data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding PKCS#7 invalide.")
    return padded_data[:-pad_len]


def start_receiver():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(1)
        print(f"[RÉCEPTEUR] En écoute sur {HOST}:{PORT}...")

        conn, addr = server.accept()
        with conn:
            print(f"[RÉCEPTEUR] Connexion établie avec {addr}")

            # 1. Réception de l'IV (16 octets) et du nombre total de blocs (4 octets)
            iv = recv_exact(conn, 16)
            total_blocks = int.from_bytes(recv_exact(conn, 4), byteorder="big")
            print(f"[RÉCEPTEUR] IV reçu : {iv.hex()} | Blocs attendus : {total_blocks}\n")

            prev_cipher_block = iv
            recovered_chunks = []

            # 2. Réception bloc par bloc avec boucle ARQ (ACK / NACK)
            for block_idx in range(total_blocks):
                while True:
                    encoded_32b = recv_exact(conn, 32)

                    # Étape A : Correction matricielle de Hamming (8,4)
                    try:
                        repaired_cipher, bits_corrected = decode_block_hamming(encoded_32b)
                    except UnrecoverableError as e:
                        print(f"  [Bloc {block_idx + 1}/{total_blocks}] REJET HAMMING -> Demande de renvoi (NACK)")
                        conn.sendall(b"NACK_HAMMING")
                        continue

                    # Étape B : Déchiffrement AES-128 en mode CBC
                    decrypted_16b = aes128_decrypt_block(repaired_cipher, KEY)
                    plain_with_crc = bytes(a ^ b for a, b in zip(decrypted_16b, prev_cipher_block))

                    # Étape C : Contrôle d'intégrité CRC-32
                    is_valid, payload_12b = verify_and_unpack_crc(plain_with_crc)
                    if not is_valid:
                        print(f"  [Bloc {block_idx + 1}/{total_blocks}] REJET CRC (>= 3 fautes sur un mot) -> Demande de renvoi (NACK)")
                        conn.sendall(b"NACK_CRC")
                        continue

                    # Bloc valide : mise à jour du chaînage CBC et envoi de l'ACK
                    prev_cipher_block = repaired_cipher
                    recovered_chunks.append(payload_12b)
                    print(f"  [Bloc {block_idx + 1}/{total_blocks}] ACK_OK ({bits_corrected} bit(s) corrigé(s))")
                    conn.sendall(b"ACK_OK")
                    break

            # 3. Réassemblage du message complet
            full_padded = b"".join(recovered_chunks)
            final_message = pkcs7_unpad(full_padded).decode("utf-8")
            print("\n" + "=" * 55)
            print(f"[RÉCEPTEUR] Message complet reconstitué avec succès :\n\"{final_message}\"")
            print("=" * 55)


if __name__ == "__main__":
    start_receiver()