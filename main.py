import random
import matplotlib.pyplot as plt

from aes_encrypt import aes128_encrypt_block
from aes_decrypt import aes128_decrypt_block, aes128_decrypt_steps
from hamming_ecc import (
    change_random_bit,
    hamming,
    encode_block_hamming,
    pack_message_with_crc,
    receiver_process,
)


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

    # Cas C : 2 bits modifiés dans le MÊME octet -> Doit lever NACK_HAMMING
    corrupted_2 = bytearray(encoded_32b)
    corrupted_2[0] ^= 0b00000011
    res_2 = receiver_process(bytes(corrupted_2), key)
    assert res_2["status"] == "NACK_HAMMING"
    print(f"[OK] Cas 2 erreurs  -> {res_2['status']} | Demande de renvoi déclenchée.")

    # Cas D : 3 bits modifiés dans le MÊME octet -> Trompe Hamming, mais rattrapé par CRC-32 !
    corrupted_3 = bytearray(encoded_32b)
    corrupted_3[0] ^= 0b00000111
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


if __name__ == "__main__":
    texte_clair = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    cle_secrete = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    attendu     = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

    chiffre = aes128_encrypt_block(texte_clair, cle_secrete)
    chiffre_erreur = bytes.fromhex("3925841d02dc09fbdc118597196a0b33") # On a simplement ajouté 1

    # Chiffrage AES
    print(f"Chiffré obtenu : {chiffre.hex()}")
    print(f"Attendu (NIST) : {attendu.hex()}")
    assert chiffre == attendu, "Erreur dans le chiffrement !"
    print("Test NIST validé avec succès.")

    # Déchiffrage AES
    dechiffre = aes128_decrypt_block(chiffre, cle_secrete)
    print(f"Déchiffré      : {dechiffre.hex()}")
    assert dechiffre == texte_clair, "Erreur dans le déchiffrement !"
    print("Déchiffrement NIST validé avec succès.")

    # Effet cascade
    shift_correct, mix_correct = aes128_decrypt_steps(chiffre, cle_secrete)
    shift_erreur, mix_erreur = aes128_decrypt_steps(chiffre_erreur, cle_secrete)
    shift_diff = []
    mix_diff = []
    # Effet cascade remarqué dès la 3-4ème itération -> D'où le range(3)
    for i in range(3):
        shift_diff.append(shift_correct[i] - shift_erreur[i])
        mix_diff.append(mix_correct[i] - mix_erreur[i])

    print("Erreurs en cascade après chaque ShiftedRow :\n", shift_diff)
    print("Erreurs en cascade après chaque MixColumns :\n", mix_diff)

    # -> On remarque que l'information est complètement perdue très rapidement

    
    run_deterministic_tests()
    run_statistical_benchmark(trials=1000, max_faults=25)
    