# Audit de Sécurité Interne - ACME

## Mission 1 — Cartographier et justifier ses observations

### 1a — Qui répond ?

Afin de cartographier l'infrastructure interne d'ACME sans alerter inutilement d'éventuels systèmes de détection, un scan de découverte rapide (`Ping Scan`) a été effectué sur les deux segments Docker autorisés.

#### Commandes exécutées :
```bash
sudo nmap -sn 172.21.0.0/24
sudo nmap -sn 172.22.0.0/24
```

#### Résultats et Hôtes trouvés :

*   **Segment 172.21.0.0/24 :**
    *   `172.21.0.1` : Passerelle (Interface réseau locale de notre machine Kali - exclue de l'audit).
    *   `172.21.0.10` : Hôte actif (Conteneur ACME).
    *   `172.21.0.11` : Hôte actif (Conteneur ACME).
    *   `172.21.0.13` : Hôte actif (Conteneur ACME).
    *   `172.21.0.14` : Hôte actif (Conteneur ACME).
*   **Segment 172.22.0.0/24 :**
    *   `172.22.0.1` : Passerelle (Interface réseau locale de notre machine Kali - exclue de l'audit).
    *   `172.22.0.12` : Hôte actif (Conteneur ACME).
    *   `172.22.0.13` : Hôte actif (Conteneur ACME).
    *   `172.22.0.14` : Hôte actif (Conteneur ACME).

#### Preuves (Captures d'écran) :

<img width="797" height="843" alt="Capture d&#39;écran 2026-10-23 143444" src="https://github.com/user-attachments/assets/f5e0c408-57c4-45af-86c5-b73b7e4a7962" />

<img width="796" height="851" alt="Capture d&#39;écran 2026-10-23 143539" src="https://github.com/user-attachments/assets/3f0277a8-ca51-42f1-b5de-ae47aa2d3de9" />


#### Hypothèses initiales sur le rôle des cibles :
Le script de vérification du laboratoire nous a indiqué la présence des services suivants : *Web, SSH, Redis, MySQL, SMB, SNMP*, ainsi qu'un *hôte discret sans aucun service*. 
1. Les machines répertoriées ci-dessus se partagent ces différents rôles d'infrastructure réseau.
2. L'une de ces adresses IP correspond à l'hôte discret. Il répond aux requêtes de niveau 3 (Ping), mais ne devrait exposer aucun port ouvert lors des étapes d'énumération suivantes.