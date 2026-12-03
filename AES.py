import numpy as np
import random
import zlib
import matplotlib.pyplot as plt

# Table S-Box standard (FIPS 197) --> Permet la substitution non-linéaire des octets
SBOX = np.array([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
], dtype=np.uint8)

# Constantes de ronde (Rcon[1..10])
RCON = np.array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36], dtype=np.uint8)


def xtime(arr: np.ndarray) -> np.ndarray:
    
    shifted = arr << 1
    reduction = np.where((arr & 0x80) != 0, 0x1b, 0x00).astype(np.uint8)
    return shifted ^ reduction

#Décomposition de la clé en clés de ronde (11 clés car AES 128)
def key_expansion(key: bytes) -> list[np.ndarray]:
    w = np.zeros((44, 4), dtype=np.uint8)
    w[:4] = np.frombuffer(key, dtype=np.uint8).reshape(4, 4)

    for i in range(4, 44):
        temp = w[i - 1].copy()
        if i % 4 == 0:
            temp = SBOX[np.roll(temp, -1)]
            temp[0] ^= RCON[i // 4]
        w[i] = w[i - 4] ^ temp

    return [w[4 * r : 4 * (r + 1)].T for r in range(11)]


def sub_bytes(state: np.ndarray) -> np.ndarray:
    return SBOX[state]


def shift_rows(state: np.ndarray) -> np.ndarray:
    shifted = state.copy()
    for r in range(1, 4):
        shifted[r] = np.roll(state[r], -r)
    return shifted


def mix_columns(state: np.ndarray) -> np.ndarray:
    s0, s1, s2, s3 = state[0], state[1], state[2], state[3]
    x0, x1, x2, x3 = xtime(s0), xtime(s1), xtime(s2), xtime(s3)

    out = np.empty_like(state)
    out[0] = x0 ^ (x1 ^ s1) ^ s2 ^ s3
    out[1] = s0 ^ x1 ^ (x2 ^ s2) ^ s3
    out[2] = s0 ^ s1 ^ x2 ^ (x3 ^ s3)
    out[3] = (x0 ^ s0) ^ s1 ^ s2 ^ x3
    return out


def add_round_key(state: np.ndarray, round_key: np.ndarray) -> np.ndarray:
    return state ^ round_key


def aes128_encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    #Assure la normalisation du block 4x4 à chiffrer ainsi que de la clé
    assert len(plaintext) == 16 and len(key) == 16

    # Chargement colonne par colonne
    state = np.frombuffer(plaintext, dtype=np.uint8).reshape((4, 4), order='F').copy()
    round_keys = key_expansion(key)

    # Première étape du chiffrement = ajout de la clé de ronde initiale au block à chiffrer 
    state = add_round_key(state, round_keys[0])

    # 9 rondes principales
    #   - Substitution des octets 
    #   - Décalage des lignes 
    #   - Mélange des colonnes
    #   - Ajout de la clé de ronde
    
    for r in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])

    # dernière ronde (sans MixColumns)
    #   - Substitution des octets 
    #   - Décalage des lignes 
    #   - Ajout de la clé de ronde

    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])

    # Extraction colonne par colonne
    return state.tobytes(order='F')

def change_random_bit(valeur, nb):
    b = bytearray(valeur)
    total_bits = len(b) * 8
    positions = random.sample(range(total_bits), k=min(nb, total_bits))
    for pos in positions:
        b[pos // 8] ^= (1 << (pos % 8))
    return bytes(b)

def hamming(hex1, hex2):
    print(hex1)
    print(hex2)
    b1 = bytearray.fromhex(hex1)
    b2 = bytearray.fromhex(hex2)
    return sum((x ^ y).bit_count() for x, y in zip(b1, b2))

#############################################################
#
#           Déchiffrement AES-128
#
#############################################################

# Table S-Box Inverse (FIPS 197)
INV_SBOX = np.array([
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
], dtype=np.uint8)


def inv_sub_bytes(state: np.ndarray) -> np.ndarray:
    
    return INV_SBOX[state]


def inv_shift_rows(state: np.ndarray) -> np.ndarray:

    shifted = state.copy()
    
    for r in range(1, 4):
        shifted[r] = np.roll(state[r], r)
    return shifted


def inv_mix_columns(state: np.ndarray) -> np.ndarray:

    s0, s1, s2, s3 = state[0], state[1], state[2], state[3]

    # Précalcul des puissances de 2 (x2, x4, x8) via xtime
    x2_0, x2_1, x2_2, x2_3 = xtime(s0), xtime(s1), xtime(s2), xtime(s3)
    x4_0, x4_1, x4_2, x4_3 = xtime(x2_0), xtime(x2_1), xtime(x2_2), xtime(x2_3)
    x8_0, x8_1, x8_2, x8_3 = xtime(x4_0), xtime(x4_1), xtime(x4_2), xtime(x4_3)

    # Décomposition binaire dans GF(2^8) :
    # 0x09 = 8 ^ 1
    # 0x0b = 8 ^ 2 ^ 1
    # 0x0d = 8 ^ 4 ^ 1
    # 0x0e = 8 ^ 4 ^ 2
    m09_0, m09_1, m09_2, m09_3 = x8_0 ^ s0, x8_1 ^ s1, x8_2 ^ s2, x8_3 ^ s3
    m0b_0, m0b_1, m0b_2, m0b_3 = x8_0 ^ x2_0 ^ s0, x8_1 ^ x2_1 ^ s1, x8_2 ^ x2_2 ^ s2, x8_3 ^ x2_3 ^ s3
    m0d_0, m0d_1, m0d_2, m0d_3 = x8_0 ^ x4_0 ^ s0, x8_1 ^ x4_1 ^ s1, x8_2 ^ x4_2 ^ s2, x8_3 ^ x4_3 ^ s3
    m0e_0, m0e_1, m0e_2, m0e_3 = x8_0 ^ x4_0 ^ x2_0, x8_1 ^ x4_1 ^ x2_1, x8_2 ^ x4_2 ^ x2_2, x8_3 ^ x4_3 ^ x2_3

    out = np.empty_like(state)
    out[0] = m0e_0 ^ m0b_1 ^ m0d_2 ^ m09_3
    out[1] = m09_0 ^ m0e_1 ^ m0b_2 ^ m0d_3
    out[2] = m0d_0 ^ m09_1 ^ m0e_2 ^ m0b_3
    out[3] = m0b_0 ^ m0d_1 ^ m09_2 ^ m0e_3
    return out


def aes128_decrypt_block(ciphertext: bytes, key: bytes) -> bytes:

    assert len(ciphertext) == 16 and len(key) == 16, "Le bloc et la clé doivent faire 16 octets."

    state = np.frombuffer(ciphertext, dtype=np.uint8).reshape((4, 4), order='F').copy()
    round_keys = key_expansion(key)

    # Ronde initiale inverse (Ronde 10)
    state = add_round_key(state, round_keys[10])
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)

    # 9 rondes principales inverses (de 9 à 1)
    for r in range(9, 0, -1):
        state = add_round_key(state, round_keys[r])
        state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)

    # Ajout de la clé initiale (Ronde 0)
    state = add_round_key(state, round_keys[0])

    return state.tobytes(order='F')

#############################################################
#
#           Hamming
#
#############################################################

def change_random_bit(valeur, nb):
    b = bytearray(valeur)
    total_bits = len(b) * 8
    positions = random.sample(range(total_bits), k=min(nb, total_bits))
    for pos in positions:
        b[pos // 8] ^= (1 << (pos % 8))
    return bytes(b)

def hamming(hex1, hex2):
    print(hex1)
    print(hex2)
    b1 = bytearray.fromhex(hex1)
    b2 = bytearray.fromhex(hex2)
    return sum((x ^ y).bit_count() for x, y in zip(b1, b2))

#############################################################
#
#           Matrice corrective
#
#############################################################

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
# Si le syndrome n'est pas dans cette table, il y a au moins 2 erreurs (irrécupérable)
SYNDROME_TO_BIT = {
    int("".join(map(str, H[:, col])), 2): col for col in range(8)
}


class UnrecoverableError(Exception):
    
    pass


def encode_block_hamming(aes_block: bytes) -> bytes:
    
    assert len(aes_block) == 16, "Le bloc AES doit faire 16 octets."
    
    # Conversion en tableau de 128 bits, regroupés en 32 quartets de 4 bits
    bits = np.unpackbits(np.frombuffer(aes_block, dtype=np.uint8))
    nibbles = bits.reshape((32, 4))
    
    # Encodage matriciel dans GF(2) : (32, 4) @ (4, 8) -> (32, 8)
    encoded_words = (nibbles @ G) % 2
    
    # Reconversion en 32 octets
    return np.packbits(encoded_words).tobytes()


def decode_block_hamming(encoded_block: bytes) -> tuple[bytes, int]:
    
    assert len(encoded_block) == 32, "Le bloc encodé doit faire 32 octets."
    
    words = np.unpackbits(np.frombuffer(encoded_block, dtype=np.uint8)).reshape((32, 8))
    
    # Calcul des 32 syndromes simultanément : (32, 8) @ (8, 4) -> (32, 4)
    syndromes = (words @ H.T) % 2
    
    corrected_count = 0
    for i in range(32):
        syn_vec = syndromes[i]
        if np.any(syn_vec != 0):
            syn_val = int("".join(map(str, syn_vec)), 2)
            if syn_val in SYNDROME_TO_BIT:
                # 1 erreur détectée : correction par inversion du bit fautif
                err_pos = SYNDROME_TO_BIT[syn_val]
                words[i, err_pos] ^= 1
                corrected_count += 1
            else:
                # Syndrome inconnu (parité globale incohérente) : >= 2 erreurs dans ce mot
                raise UnrecoverableError(
                    f"Erreur double irrécupérable détectée sur le mot {i} (syndrome={syn_vec.tolist()}). Renvoi requis."
                )
    
    # Extraction des 4 premiers bits (données) de chaque mot corrigé -> 32 * 4 = 128 bits
    decoded_nibbles = words[:, :4]
    return np.packbits(decoded_nibbles).tobytes(), corrected_count

def pack_message_with_crc(message_12b: bytes) -> bytes:
    """
    Assemble 12 octets de données utiles + 4 octets de checksum CRC-32
    pour former un bloc AES exact de 16 octets.
    """
    assert len(message_12b) == 12, "Le message utile doit faire 12 octets."
    crc = zlib.crc32(message_12b).to_bytes(4, byteorder="big")
    return message_12b + crc


def verify_and_unpack_crc(decrypted_block: bytes) -> tuple[bool, bytes]:
    """
    Vérifie l'intégrité du bloc de 16 octets après déchiffrement AES.
    Retourne (True, message_12b) si le CRC est valide, (False, b"") sinon.
    """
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


def run_deterministic_tests():
    """Vérifie chaque cas limite de manière reproductible."""
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    secret_msg = b"ProjetAES128"  # 12 octets exacts
    block_16b = pack_message_with_crc(secret_msg)

    cipher = aes128_encrypt_block(block_16b, key)
    encoded_32b = encode_block_hamming(cipher)

    print("=== 1. TESTS DÉTERMINISTES ===")

    # Cas A : Aucune erreur (0 bit modifié)
    res_0 = receiver_process(encoded_32b, key)
    assert res_0["status"] == "ACK_OK" and res_0["data"] == secret_msg
    print(f"[OK] Cas 0 erreur   -> {res_0['status']} | {res_0['detail']}")

    # Cas B : 1 bit modifié sur chacun des 256 bits possibles (test exhaustif)
    for bit_pos in range(256):
        corrupted = bytearray(encoded_32b)
        corrupted[bit_pos // 8] ^= 1 << (bit_pos % 8)
        res_1 = receiver_process(bytes(corrupted), key)
        assert res_1["status"] == "ACK_OK" and res_1["data"] == secret_msg, f"Échec sur le bit {bit_pos}"
    print("[OK] Cas 1 erreur   -> 256/256 positions testées et corrigées à 100 %.")

    # Cas C : 2 bits modifiés dans le MÊME octet (mot de code Hamming) -> Doit lever NACK_HAMMING
    corrupted_2 = bytearray(encoded_32b)
    corrupted_2[0] ^= 0b00000011  # Bascule les bits 0 et 1 du premier mot de 8 bits
    res_2 = receiver_process(bytes(corrupted_2), key)
    assert res_2["status"] == "NACK_HAMMING"
    print(f"[OK] Cas 2 erreurs  -> {res_2['status']} | Demande de renvoi déclenchée.")

    # Cas D : 3 bits modifiés dans le MÊME octet -> Trompe Hamming, mais rattrapé par CRC-32 !
    corrupted_3 = bytearray(encoded_32b)
    corrupted_3[0] ^= 0b00000111  # Bascule 3 bits dans le même mot
    res_3 = receiver_process(bytes(corrupted_3), key)
    assert res_3["status"] == "NACK_CRC"
    print(f"[OK] Cas 3 erreurs  -> {res_3['status']} | {res_3['detail']}")


def run_statistical_benchmark(trials: int = 1000, max_faults: int = 25):
    """Mesure les taux de récupération selon le nombre de fautes aléatoires et trace le graphique."""
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    block_16b = pack_message_with_crc(b"ProjetAES128")
    encoded_32b = encode_block_hamming(aes128_encrypt_block(block_16b, key))

    faults_range = list(range(0, max_faults + 1))
    ack_rates = []
    hamming_reject_rates = []
    crc_reject_rates = []

    print(f"\n=== 2. SIMULATION STATISTIQUE ({trials} essais par niveau de faute) ===")
    print(f"{'Fautes':<8} | {'Corrigés (ACK)':<16} | {'Rejet Hamming':<16} | {'Rejet CRC':<12}")
    print("-" * 60)

    for nb_faults in faults_range:
        counts = {"ACK_OK": 0, "NACK_HAMMING": 0, "NACK_CRC": 0}
        for _ in range(trials):
            buf = bytearray(encoded_32b)
            if nb_faults > 0:
                for pos in random.sample(range(256), k=nb_faults):
                    buf[pos // 8] ^= 1 << (pos % 8)
            res = receiver_process(bytes(buf), key)
            counts[res["status"]] += 1

        pct_ack = counts["ACK_OK"] / trials * 100
        pct_hamming = counts["NACK_HAMMING"] / trials * 100
        pct_crc = counts["NACK_CRC"] / trials * 100

        ack_rates.append(pct_ack)
        hamming_reject_rates.append(pct_hamming)
        crc_reject_rates.append(pct_crc)

        print(
            f"{nb_faults:<8} | "
            f"{pct_ack:>13.1f} % | "
            f"{pct_hamming:>13.1f} % | "
            f"{pct_crc:>9.1f} %"
        )

    plt.figure(figsize=(10, 6))

    plt.plot(faults_range, ack_rates, marker="o", linewidth=2, color="#2ca02c", label="Corrigés (ACK)")
    plt.plot(faults_range, hamming_reject_rates, marker="s", linewidth=2, color="#ff7f0e", label="Rejet Hamming")
    plt.plot(faults_range, crc_reject_rates, marker="^", linewidth=2, color="#d62728", label="Rejet CRC")

    plt.title(f"Résilience AES-128 + Hamming (8,4) + CRC-32 ({trials} essais / point)", fontsize=13, fontweight="bold")
    plt.xlabel("Nombre de fautes injectées (bits altérés sur 256 bits)", fontsize=11)
    plt.ylabel("Pourcentage (%)", fontsize=11)
    plt.xticks(faults_range)
    plt.ylim(-2, 105)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend(loc="center right", fontsize=10)
    plt.tight_layout()

    plt.savefig("courbes_resilience_aes.png", dpi=300)
    plt.show()


# Test du chiffrement 

if __name__ == "__main__":
    texte_clair = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    cle_secrete = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    attendu     = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

    chiffre = aes128_encrypt_block(texte_clair, cle_secrete)

    print(f"Chiffré obtenu : {chiffre.hex()}")
    print(f"Attendu (NIST) : {attendu.hex()}")
    assert chiffre == attendu, "Erreur dans le chiffrement !"
    print("Test NIST validé avec succès.")

    for i in range(0, 5):
        erreur = change_random_bit(texte_clair, i)
        chiffre_erreur = aes128_encrypt_block(erreur, cle_secrete)
        print(f"{i} bits changés : {chiffre_erreur.hex()} Hamming : {hamming(attendu.hex(), chiffre_erreur.hex())}")

    dechiffre = aes128_decrypt_block(chiffre, cle_secrete)
    print(f"Déchiffré      : {dechiffre.hex()}")
    assert dechiffre == texte_clair, "Erreur dans le déchiffrement !"
    print("Déchiffrement NIST validé avec succès.")

    run_deterministic_tests()
    run_statistical_benchmark(trials=1000)