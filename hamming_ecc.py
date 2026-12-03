import random
import zlib
import numpy as np
from aes_decrypt import aes128_decrypt_block

# Matrice génératrice G (4x8) pour le code de Hamming étendu (8, 4) - SECDED
G = np.array([
    [1, 0, 0, 0,  1, 1, 0,  1],
    [0, 1, 0, 0,  1, 0, 1,  1],
    [0, 0, 1, 0,  0, 1, 1,  1],
    [0, 0, 0, 1,  1, 1, 1,  0]
], dtype=np.uint8)

# Matrice de contrôle de parité H (4x8) telle que (G @ H.T) % 2 == 0
H = np.array([
    [1, 1, 0, 1,  1, 0, 0,  0],
    [1, 0, 1, 1,  0, 1, 0,  0],
    [0, 1, 1, 1,  0, 0, 1,  0],
    [1, 1, 1, 0,  0, 0, 0,  1]
], dtype=np.uint8)

# Table de correspondance : syndrome (entier 0..15) -> index du bit à corriger (0..7)
SYNDROME_TO_BIT = {
    int("".join(map(str, H[:, col])), 2): col for col in range(8)
}


class UnrecoverableError(Exception):
    """Levée lorsqu'une altération dépasse la capacité de correction (demande de renvoi)."""
    pass


def change_random_bit(valeur: bytes, nb: int) -> bytes:
    """Altère aléatoirement nb bits distincts dans une séquence d'octets."""
    b = bytearray(valeur)
    total_bits = len(b) * 8
    positions = random.sample(range(total_bits), k=min(nb, total_bits))
    for pos in positions:
        b[pos // 8] ^= (1 << (pos % 8))
    return bytes(b)


def hamming(hex1: str, hex2: str) -> int:
    """Calcule la distance de Hamming binaire entre deux chaînes hexadécimales."""
    print(hex1)
    print(hex2)
    b1 = bytearray.fromhex(hex1)
    b2 = bytearray.fromhex(hex2)
    return sum((x ^ y).bit_count() for x, y in zip(b1, b2))


def encode_block_hamming(aes_block: bytes) -> bytes:
    """Encode un bloc AES de 16 octets en 32 octets via la matrice génératrice G."""
    assert len(aes_block) == 16, "Le bloc AES doit faire 16 octets."
    bits = np.unpackbits(np.frombuffer(aes_block, dtype=np.uint8))
    nibbles = bits.reshape((32, 4))
    encoded_words = (nibbles @ G) % 2
    return np.packbits(encoded_words).tobytes()


def decode_block_hamming(encoded_block: bytes) -> tuple[bytes, int]:
    """Vérifie et corrige un bloc encodé de 32 octets via la matrice de contrôle H."""
    assert len(encoded_block) == 32, "Le bloc encodé doit faire 32 octets."
    words = np.unpackbits(np.frombuffer(encoded_block, dtype=np.uint8)).reshape((32, 8))
    syndromes = (words @ H.T) % 2

    corrected_count = 0
    for i in range(32):
        syn_vec = syndromes[i]
        if np.any(syn_vec != 0):
            syn_val = int("".join(map(str, syn_vec)), 2)
            if syn_val in SYNDROME_TO_BIT:
                err_pos = SYNDROME_TO_BIT[syn_val]
                words[i, err_pos] ^= 1
                corrected_count += 1
            else:
                raise UnrecoverableError(
                    f"Erreur double irrécupérable détectée sur le mot {i} (syndrome={syn_vec.tolist()}). Renvoi requis."
                )

    decoded_nibbles = words[:, :4]
    return np.packbits(decoded_nibbles).tobytes(), corrected_count


def pack_message_with_crc(message_12b: bytes) -> bytes:
    """Assemble 12 octets de données utiles + 4 octets de checksum CRC-32."""
    assert len(message_12b) == 12, "Le message utile doit faire 12 octets."
    crc = zlib.crc32(message_12b).to_bytes(4, byteorder="big")
    return message_12b + crc


def verify_and_unpack_crc(decrypted_block: bytes) -> tuple[bool, bytes]:
    """Vérifie l'intégrité du bloc de 16 octets après déchiffrement AES."""
    payload = decrypted_block[:12]
    received_crc = decrypted_block[12:]
    expected_crc = zlib.crc32(payload).to_bytes(4, byteorder="big")
    return (received_crc == expected_crc), payload


def receiver_process(transmitted_32b: bytes, key: bytes) -> dict:
    """
    Simule le comportement complet du récepteur :
    1. Décodage et correction matricielle de Hamming (8,4)
    2. Déchiffrement AES-128
    3. Vérification de l'intégrité par CRC-32
    """
    try:
        repaired_cipher, bits_corrected = decode_block_hamming(transmitted_32b)
    except UnrecoverableError as e:
        return {
            "status": "NACK_HAMMING",
            "bits_corrected": 0,
            "data": None,
            "detail": str(e),
        }

    decrypted_block = aes128_decrypt_block(repaired_cipher, key)
    is_valid, payload = verify_and_unpack_crc(decrypted_block)

    if is_valid:
        return {
            "status": "ACK_OK",
            "bits_corrected": bits_corrected,
            "data": payload,
            "detail": f"Message intact ({bits_corrected} bit(s) corrigé(s)).",
        }
    else:
        return {
            "status": "NACK_CRC",
            "bits_corrected": bits_corrected,
            "data": None,
            "detail": "Faux positif Hamming (>= 3 erreurs sur un mot) : CRC invalide après déchiffrement.",
        }
