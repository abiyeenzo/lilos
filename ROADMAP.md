# Feuille de route

Cette feuille de route est ouverte : chaque ligne devient un ticket, et chacun peut en prendre une. Dites-le dans le ticket pour qu'on ne travaille pas à deux sur la même chose.

## Fait

- Noyau 32 bits, paging PAE, W^X, NX, SMEP, piles protégées
- Mode utilisateur (ring 3), appels système, isolation des processus
- Ordonnanceur préemptif, programmes en arrière-plan
- Comptes multi-utilisateurs, mots de passe salés, droits sur les fichiers
- Réseau : RTL8139, Intel PRO/1000, AMD PCnet, ARP, IPv4, ICMP, UDP, TCP et HTTP (clients), DNS, DHCP
- Vérification de signatures Ed25519 dans le noyau (commande `verifier`)
- Client TLS 1.3 avec vérification des certificats, HTTPS
- Mise à jour du noyau (`miseajour`) : deux emplacements, retour arrière, refus des anciennes versions
- Shell en français, clavier AZERTY, accents
- Tests : fuzzers, attaques depuis le mode utilisateur, attaques réseau
- Pilote disque ATA (PIO), comptes et fichiers conservés sur un disque dédié
- Releases signées (Ed25519) et site avec démo dans le navigateur

## Ensuite

- Pilote clavier USB et pilote réseau supplémentaire (e1000)
- Mémoire virtuelle par processus avec tas utilisateur (`brk`)
- Une vraie bibliothèque C pour les programmes utilisateur
- Support UEFI
- Documentation pas à pas pour apprendre en lisant le noyau

## Comment proposer

Ouvrez une [discussion](https://github.com/abiyeenzo/lilos/discussions) pour une idée, ou un ticket pour une tâche précise.
