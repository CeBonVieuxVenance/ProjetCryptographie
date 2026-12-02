import numpy as np
import random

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
    octets_possibles = list(range(0, 15))
    if nb == 0: return b;
    for i in range(1, nb):
        byte_id = random.randint(0, 15)
        #bit_id = random.randint(0, 15)
        #b[byte_id] ^= 1 << bit_id 
        b[byte_id] = b[byte_id] + 1

    return b

def hamming(hex1, hex2):
    print(hex1)
    print(hex2)
    return sum(c1 != c2 for c1, c2 in zip(hex1, hex2))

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