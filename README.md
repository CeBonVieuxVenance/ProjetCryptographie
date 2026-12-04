César LE COUAZER
Eliott VENANCE

# Projet Cryptographie
# AES : Attaque par fautes et contre-mesures

## Objectifs
L’objectif de ce projet est d’étudier l’effet cascade engendré par différents niveaux de modification d’un message dans un contexte de cryptage AES. A la suite de l’étude de ces effets, nous nous intéresserons aux éventuels correctifs pouvant être appliqués pour permettre de retrouver le message d’origine

## Sources
- aes_encrypt.py : Fonctions usuelles et d'encryptage de messages de 16 octets vers AES128
- aes_decrypt.py : Fonctions de décryptage des messages AES128
- emetteur.py : Code réseau "Client" du projet permettant en plus le padding du message (si nécessaire), la simulation d'un canal bruité et l'envoie au récepteur
- recepteur.py : Code réseau "Serveur" du projet permettant de décoder AES128 ET de détecter & corriger les éventuelles erreurs du message
- hamming_ecc.py : Implémentation de matrices de Hamming et de CRC pour la détection et la correction. Aussi une fonction permettant de modifier un bit aléatoire dans une chaîne binaire
- main.py : Exécute le tout du projet : Le chiffrage, déchiffrage, démontre l'effet cascade et teste la robustesse de la détection et de la correction avec différents scénarios d'étude (Contrôlé et statistique)

## AES
AES128 se charge de réaliser 10 passes de différentes fonctions en considérant le message de 16 octets comme une matrice 4x4. Ces étapes sont :
- AddRoundKey : XOR avec la clé d'origine
- 9x SubBytes : Application de la matrice de confusion S-Box
- 9x ShiftRows : Décalage des lignes de la matrice
- 9x MixColumns : Mélange des valeurs des colonnes
- 9x AddroundKey : XOR avec une sous-clé
- SubBytes : Dernière passe
- ShiftRows : Dernière passe
- AddRoundKey : Dernière passe
Après le dernier AddRoundKey, nous avons notre chiffré de 16 octets

Le déchiffrage consiste en l'application de ce mécanisme, dans le sens inverse
## Détection et correction de fautes
2 Mécanismes de détection:
- Hamming : Permet de détecter les erreurs et de les corriger quand il y en a suffisamment peu
- CRC : Permet de détecter les erreurs en ajoutant une checksum de 4 octets au message
### Propagation d'erreur durant le décryptage
Prenons notre bon chiffré et ajoutons-y 1. Quel effet cela a-t-il à chaque étape ShiftRows et MixColumns ?
Ce tableaux montrent la différence des états lors du déchiffrage entre notre bon chiffré et notre chiffré avec erreur.

| Etape | Diff. ShiftRows | Diff. MixColumns |
| ----- | --------------- | ---------------- |
| 1 | [  0,   0,   0,   0] <br> [  0,   0,   0,   0] <br> [  0,   0,   0,   0] <br> [  0,   0, 255,   0] | [  0,   0, 236,   0] <br> [  0,   0,   1,   0] <br> [  0,   0,  88,   0] <br> [  0,   0, 191,   0] |
| 2 | [  0,   0, 236,   0] <br> [  0,   0,   0,   1] <br> [ 88,   0,   0,   0] <br> [  0, 191,   0,   0] | [ 83, 188, 212,  83] <br> [ 22,  74,  30,   1] <br> [235, 143,  96, 124] <br> [174, 136,  61, 213] |
| 3 | [ 83, 188, 212,  83] <br> [  1,  22,  74,  30] <br> [ 96, 124, 235, 143] <br> [136,  61, 213, 174] | [ 47,  74,  44,  68] <br> [ 46, 178,   6, 182] <br> [ 52, 189, 110,   7] <br> [ 12,  14, 168, 177] |

L'effet "cascade" est clair : Une différence de 1 bit engendre un déchiffré complètement différent à la fin. Ce changement s'opère, en plus, très rapidement 

## Etudes de cas

### 4 Cas types
Ces 4 cas contrôlés permettent d'illustrer nos cas de détection et de correction.
3 messages peuvent alors être envoyés par le récepteur:
- ACK_OK : Le message est valide et a éventuellement été corrigé
- NACK_HAMMING : Le message a une erreur et n'est pas récupérable
- NACK_CRC : La checksum CRC a été touchée et le message est en erreur
#### Aucune erreur
Le message est directement validé et n'a même pas été corrigé (ACK_OK)

#### 1 bit modifié
Le message est corrigé par la matrice de Hamming (ACK_OK)

#### 2 bits modifiés dans le même octet
Distance de Hamming trop haute, erreur irrésolvable -> Il faut renvoyer le message (NACK_HAMMING)

#### 3 bits modifiés
Hamming ne détecte pas l'erreur, CRC la détecte -> Il faut renvoyer le message (NACK_CRC)

### Statistique
L'idée est ici de voir, en quelles proportions les messages AES peuvent être détectés comme ayant une erreur et éventuellement corrigés, en lien avec le nombre de fautes qu'ils contiennent
![](./courbes_resilience_aes.png)