# Compte-rendu - TP1 OSINT & Stéganographie

---

## Mission 0 - Lancement de la cible

L'environnement de test a été déployé avec succès sur la machine Kali Linux à l'aide de Docker Compose. Le conteneur de l'application cible tourne correctement.
* **Point de contrôle :** L'application est accessible localement à l'adresse `http://localhost:8080`.
* **Statut du conteneur :** Actif (`Container tp1-cible-acme Started` sur le port `8080`).

---

## Mission 1 - La Vitrine ACME-BE

### 1. Organigramme et informations de contact (Reconnaissance)
En explorant les pages publiques et les métadonnées de la vitrine d'ACME-BE, l'organigramme de l'entreprise a pu être cartographié :
* **Jean Lefevre** : CEO (Direction générale — Cible principale pour une fraude au CEO)
* **Sophie Maes** : Responsable IT (Gestion de l'infrastructure et sécurité)
* **Karim Haddad** : Développeur (Chargé des projets web)
* **M. Vandenberghe** : Administrateur système (Découvert via la note de migration interne)

**Format standard des adresses e-mail :** `p.nom@acme-be.example` (première lettre du prénom, point, nom de famille, domaine).
* *Exemples générés :* `j.lefevre@acme-be.example`, `s.maes@acme-be.example`, `k.haddad@acme-be.example`, `m.vandenberghe@acme-be.example`.

### 2. Renseignements stratégiques et failles d'infrastructure
L'analyse minutieuse des sources ouvertes (OSINT) a révélé deux opportunités critiques pour un attaquant :
* **Indisponibilité temporelle (Fenêtre de tir) :** Le billet de blog indique que le CEO Jean Lefevre sera présent au salon *EuroElec de Munich du 17 au 20 novembre 2026*. Durant cette période, il est spécifié qu'il sera **joignable uniquement par e-mail**. C'est le moment parfait pour déclencher une fraude au CEO, car aucune vérification téléphonique directe ne sera facilement réalisable par les équipes.
* **Faiblesse d'architecture d'authentification :** Une note technique interne révèle que le **webmail**, le **VPN** et les **sessions Windows** partagent tous le même couple identifiant/mot de passe, et que la double authentification (MFA) n'est pas encore activée. Compromettre un seul identifiant donne un accès total au système d'information.
* **Empreinte matérielle :** L'analyse des métadonnées avec `exiftool` sur l'image publicitaire `siege.jpg` montre qu'elle a été prise par Sophie Maes avec un **iPhone 13** (version logicielle 16.3.1), donnant des indications sur la flotte mobile de l'entreprise.

### 3. Flags trouvés et fuites d'informations
* **Flag 1 (Dossier secret) :** `ACME{robots_cache_le_backup}`  
  Trouvé en analysant le fichier public `http://localhost:8080/robots.txt` qui exposait une directive `Disallow: /interne-old/`. Cette URL menait vers une page d'ancienne sauvegarde contenant des notes techniques confidentielles de l'administration système.
* **Flag 2 (Sécurité physique) :** `ACME{zoom_sur_le_post_it}`  
  Découvert en inspectant visuellement la photo de l'équipe (`/files/equipe-2024.jpg`). Un post-it jaune collé sur le tableau blanc en arrière-plan divulguait publiquement le SSID (`ACME-Guest`) et le mot de passe du réseau sans fil destiné aux invités.

### 4. Réflexion : Publication volontaire vs Fuite d'informations
* **Publications volontaires :** La liste de l'équipe, la description des rôles, et les annonces d'événements (déplacement au salon). Ces éléments servent à la communication marketing et commerciale légitime de la PME.
* **Fuites d'informations (Leaks) :** Le mot de passe Wi-Fi visible sur un post-it en arrière-plan d'une photo, les répertoires de développement obsolètes oubliés dans le fichier `robots.txt`, et les détails d'architecture d'authentification partagés sur une page non protégée.

**Pourquoi la différence compte-t-elle ?**  
Les publications volontaires permettent à un attaquant de dresser l'organigramme et de cibler les profils clés (comme le comptable ou le CEO). Les fuites d'informations, quant à elles, réduisent l'effort de l'attaquant en lui fournissant directement des données techniques (mots de passe, structures de comptes, faiblesses d'architecture). Exploiter ces erreurs de configuration ou négligences humaines permet de contourner les défenses technologiques sans déclencher d'alertes complexes.

---

## Mission 2 - Les fichiers parlent (Métadonnées)

### 1. Réponses aux questions de l'énoncé
* **Où se trouve le siège d'ACME ?**  
  Le siège social d'ACME-BE se situe à la **Place de l'Université, 1348 Ottignies-Louvain-la-Neuve, Belgique**. Les coordonnées géographiques brutes (`50°40'09.84"N, 4°36'51.84"E`) ont été extraites de la photo du siège puis résolues via Google Maps.
* **Qui a produit chaque document ? Avec quel outil ? Quand ?**  
  * **`siege.jpg` :** Produit par **Sophie Maes** (`s.maes`) le **12 mars 2025 à 08:47:00** à l'aide d'un **iPhone 13** (version iOS 16.3.1).
  * **`rapport-2025.pdf` :** Produit par l'utilisateur **`j.lefevre`** à l'aide de **Microsoft Word 2019**.
  * **`equipe-2024.jpg` :** Produit par **Sophie Maes** (`s.maes`) le **28 novembre 2024 à 16:05:41** avec l'outil *ACME PhotoCam 2.0*.
* **Une personne travaille chez ACME mais n'apparaît pas sur le site : qui ?**  
  Il s'agit de **M. Vandenberghe, administrateur système** (découvert sous les initiales *MV* dans le fichier `notes.txt` puis formellement identifié sur la page secrète de sauvegarde `/interne-old/`).
* **Pourquoi une photo de téléphone embarque-t-elle des coordonnées GPS ?**  
  Les smartphones intègrent automatiquement les données de leur puce GPS interne dans les balises métadonnées **EXIF** des fichiers JPEG. Cette fonctionnalité sert initialement à trier les photos par lieu pour l'utilisateur, mais expose l'emplacement physique si elle n'est pas désactivée.
* **Qu'est-ce qu'un fraudeur peut faire d'un nom de compte Windows ?**  
  L'attaquant détient ainsi la moitié des identifiants nécessaires pour une intrusion. Il peut s'en servir pour mener des attaques par **Force Brute / Password Spraying** sur les services exposés (Webmail, VPN) ou crédibiliser une attaque d'ingénierie sociale (phishing) imitant une alerte de sécurité Windows.

### 2. Flags trouvés dans le cadre de la mission
* **Flag 3 (Adresse du siège d'ACME) :** Place de l'Université, 1348 Ottignies-Louvain-la-Neuve, Belgique.
* **Flag 4 (Texte caché dans le PDF) :** `ACME{pdf_metadata_auteur}` (trouvé dans le champ *Keywords* du document `rapport-2025.pdf`).
* **Flag 5 (Outil de création) :** `Microsoft Word 2019` (identifié dans la section *Producer* du document `rapport-2025.pdf`).
* **Flag 9 (QR Code Wi-Fi) :** `ACME{qr_code_scanne}` (obtenu en décodant l'image du QR Code via `zbarimg`).

---

## Mission 3 - Les fichiers qui mentent (Stéganographie)

### 1. Résolution des défis (Flags 6, 7, 8)
* 🚩 **Flag 6 (L'image double) :** `ACME{binwalk_zip_planque}`  
  Découvert en analysant le fichier `logo.png` avec l'outil `binwalk`. L'image dissimulait une archive ZIP cachée contenant un fichier secret `secret.txt` qui a été extrait via la commande `binwalk -e`.
* 🚩 **Flag 7 (La chaîne faussement chiffrée) :** `ACME{base64_facile_a_lire}`  
  Trouvé dans le fichier de configuration `notes.txt`. La chaîne n'était pas chiffrée mais simplement encodée. Elle a été lue à l'aide de la commande `echo "QUNNRXtiYXNlNjRfZmFjaWxlX2FfbGlyZX0=" | base64 -d`.
* 🚩 **Flag 8 (Le carré noir et blanc) :** `ACME{qr_code_scanne}`  
  *(Correspond également au Flag 9 de la mission précédente).* Représente le décodage réussi du QR Code de la section Wi-Fi invités via l'utilitaire `zbarimg`.

### 2. Réponses aux questions théoriques
* **Quelle différence entre encoder et chiffrer ?**
  * *Encoder* (ex: Base64) sert uniquement à changer le format d'affichage d'une donnée pour qu'elle soit compatible avec différents protocoles informatiques. Tout le monde peut la décoder librement, il n'y a aucune sécurité.
  * *Chiffrer* (ex: AES) consiste à rendre une information totalement incompréhensible à l'aide d'une clé de sécurité. Seules les personnes possédant la clé de déchiffrement secrète peuvent retrouver la donnée originale.
* **Pourquoi ne jamais se fier à l'extension d'un fichier ?**
  * L'extension (`.png`, `.txt`, `.pdf`) n'est qu'une étiquette visuelle modifiable à volonté. Un attaquant peut renommer un fichier exécutable malveillant en `.png` pour tromper la victime. Pour connaître la nature réelle d'un document, il faut lire sa signature brute (les *magic bytes*) au début du fichier avec une commande système comme `file`.
