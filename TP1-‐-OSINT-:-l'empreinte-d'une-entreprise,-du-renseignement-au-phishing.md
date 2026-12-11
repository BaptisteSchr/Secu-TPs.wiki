# Compte-rendu - TP1 OSINT & Stéganographie

* **Auteur** : Baptiste Schraepen
* **Cibles autorisées** : ACME-BE en local (`http://localhost:8080` et ses fichiers) + `ephec.be` en lecture seule / OSINT passif (sans toucher aux serveurs de l'EPHEC) + recherche sur soi-même uniquement
* **Cadre** : MITRE ATT&CK - Tactique *Reconnaissance* (`TA0043`), techniques `T1594`, `T1589`, `T1593`, `T1591` ; démonstration encadrée de *Phishing* (`T1566`) en laboratoire isolé (VM locale uniquement)

---

## 0. Mise en bouche - Vous, vu d'Internet

### Démarche et observations
Avant d'analyser ACME-BE, les vérifications ont porté uniquement sur l'empreinte publique personnelle en lecture seule :
1. **Recherche nominale dans un moteur de recherche** : la recherche exacte `"Baptiste Schraepen"` fait ressortir en premier des profils publics de réseaux sociaux (notamment LinkedIn et Facebook) ainsi que des vignettes d'images associées.
2. **Vérification de fuites de données (*Have I Been Pwned*)** : la vérification sur `haveibeenpwned.com` indique `0 Data Breaches` pour l'adresse testée.
3. **Services associés à une adresse e-mail (*Epieos*)** : la requête sur `epieos.com` montre un compte Google rattaché à l'adresse ainsi que d'autres icônes de services partiellement masquées par l'invite de connexion.
4. **Recherche d'un pseudo sur plusieurs plateformes (*Sherlock*)** : la commande `sherlock BapMatSyl` interroge des dizaines de services et identifie des profils correspondants sur plusieurs plateformes (`7Cups`, `Airliners`, `Apple Developer`, `Apple Discussions`, `Archive.org`, `CGTrader`, `Championat`, `Chatujme.cz`, `Discord`, `Envato Forum`, `F3.cool`, `Freelance.habr`, `Freelancer`, `GaiaOnline`, `GeeksforGeeks`, `GitHub`, `HackerEarth`, `Hashnode`, `Hubski`, `kaskus` visibles à l'écran).

### Réponse aux questions de la mise en bouche
* **Combien de comptes oubliés retrouve-t-on ?** Plusieurs profils apparaissent sur des plateformes variées (réseaux, forums, services techniques ou anciens comptes), ce qui montre qu'un pseudonyme laisse une trace multi-plateformes souvent oubliée.
* **Quel risque à réutiliser le même pseudo partout ?** Un attaquant peut relier facilement plusieurs comptes entre eux (corrélation d'identité), reconstituer des habitudes, des centres d'intérêt ou d'anciennes informations personnelles, et cibler des attaques de type *credential stuffing* ou ingénierie sociale.

---

## Mission 0 - Lancement de la cible

L'environnement de test a été déployé avec succès sur la machine Linux à l'aide de Docker Compose (après clonage de `https://github.com/xavierdubruille/secu_tp.git` et configuration des droits Docker via `newgrp docker` dans `secu_tp/TP1-osint/cible`). Le conteneur de l'application cible tourne correctement.
- **Point de contrôle :** L'application est accessible localement à l'adresse `http://localhost:8080`.
- **Statut du conteneur :** Actif (`tp1-cible-acme`, basé sur `nginx:alpine`, exposé sur le port `8080`).

---

## Mission 1 - La Vitrine ACME-BE

### 1. Organigramme et informations de contact (Reconnaissance)
En explorant les pages publiques et les métadonnées de la vitrine d'ACME-BE, l'organigramme de l'entreprise a pu être cartographié :
- **Jean Lefevre** : CEO (Direction générale - Cible principale pour une fraude au CEO)
- **Sophie Maes** : Responsable IT (`s.maes@acme-be.example` - Gestion de l'infrastructure et sécurité)
- **Karim Haddad** : Développeur (`k.haddad@acme-be.example` - Chargé des projets web)
- **M. Vandenberghe** : Administrateur système (Découvert via la note de migration interne et les initiales `MV` dans `files/notes.txt`)

**Format standard des adresses e-mail :** `p.nom@acme-be.example` (première lettre du prénom, point, nom de famille, domaine).
- *Exemples générés :* `j.lefevre@acme-be.example`, `s.maes@acme-be.example`, `k.haddad@acme-be.example`, `m.vandenberghe@acme-be.example`.

### 2. Renseignements stratégiques et failles d'infrastructure
L'analyse minutieuse des sources ouvertes (OSINT) a révélé plusieurs opportunités critiques pour un attaquant :
- **Indisponibilité temporelle (Fenêtre de tir) :** Le billet de blog (`blog.html`) indique que le CEO Jean Lefevre sera présent au salon *EuroElec 2026 de Munich du 17 au 20 novembre*. Durant cette période, il est spécifié qu'il sera **joignable uniquement par e-mail**. C'est le moment parfait pour déclencher une fraude au CEO, car aucune vérification téléphonique directe ne sera facilement réalisable par les équipes.
- **Faiblesse d'architecture d'authentification :** Une note technique interne sur `/interne-old/` révèle que le **webmail**, le **VPN** et les **sessions Windows** partagent tous le même couple identifiant/mot de passe, et que la double authentification (MFA) n'est pas encore activée avant migration, en plus de la mention d'un mot de passe admin partagé fixé par M. Vandenberghe. Compromettre un seul identifiant donne un accès lourd sur le système d'information.
- **Empreinte matérielle et notes internes :** L'analyse des métadonnées avec `exiftool` sur `siege.jpg` montre qu'elle a été prise par Sophie Maes avec un **iPhone 13** (version logicielle `16.3.1`), et `files/notes.txt` contient un pense-bête (`TODO (MV) : desactiver l'autoindex de /files/...`) ainsi qu'une chaîne base64 étiquetée `jeton de demo (base64)`.

### 3. Flags trouvés et fuites d'informations
- **Flag 1 (Dossier secret) :** `ACME{robots_cache_le_backup}`
  Trouvé en analysant le fichier public `http://localhost:8080/robots.txt` qui exposait une directive `Disallow: /interne-old/` (avec un rappel que `robots.txt` n'interdit rien et ne protège pas). Cette URL menait vers une ancienne sauvegarde contenant des notes techniques confidentielles.
- **Flag 2 (Sécurité physique) :** `ACME{zoom_sur_le_post_it}`
  Découvert en inspectant visuellement la photo de l'équipe (`/files/equipe-2024.jpg`). Un post-it jaune collé sur le tableau blanc en arrière-plan divulguait publiquement le SSID (`ACME-Guest`) et le mot de passe / flag du réseau sans fil destiné aux invités.

### 4. Réflexion : Publication volontaire vs Fuite d'informations
- **Publications volontaires :** La liste de l'équipe (`equipe.html`), le format des adresses e-mail, les annonces d'événements et projets (`blog.html` : déplacement à Munich, migration VPN, liens vers `siege.jpg`, `rapport-2025.pdf`, `qr.png`), ainsi que le rapport d'activité public 2025 (CA en hausse, site e-commerce en préparation, `communication@acme-be.example`).
- **Fuites d'informations (Leaks) :** Le mot de passe Wi-Fi visible sur un post-it en arrière-plan d'une photo (`equipe-2024.jpg`), le répertoire `/interne-old/` listé dans `robots.txt` révélant l'architecture d'authentification partagée et M. Vandenberghe, et le pense-bête + jeton dans `files/notes.txt`.

**Pourquoi la différence compte-t-elle ?**
Les publications volontaires relèvent de la communication et permettent à un attaquant de dresser l'organigramme et de cibler les profils clés. Les fuites d'informations révèlent des erreurs de configuration, d'hygiène ou de publication qui réduisent l'effort de l'attaquant en lui fournissant directement des données techniques (mots de passe, structures de comptes, faiblesses d'architecture) que l'organisation peut corriger rapidement par du durcissement et de la sensibilisation.

---

## Mission 2 - Les fichiers parlent (Métadonnées)

### 1. Réponses aux questions de l'énoncé
- **Où se trouve le siège d'ACME ?**
  Le siège social d'ACME-BE se situe à **Ottignies-Louvain-la-Neuve, Belgique** (code Plus `MJ97+QQ2`). Les coordonnées géographiques (`50 deg 40' 9.84" N` et `4 deg 36' 51.84" E` / `50°40'09.8"N 4°36'51.8"E`) ont été extraites de `siege.jpg` avec `exiftool` puis vérifiées sur Google Maps.
- **Qui a produit chaque document ? Avec quel outil ? Quand ?**
  - **`siege.jpg` :** Auteur / artiste **Sophie Maes**, copyright **ACME**, modifié le **12 mars 2025 à 08:47:00** à l'aide d'un **iPhone 13** (logiciel `16.3.1`).
  - **`rapport-2025.pdf` :** Auteur **`j.lefevre`**, titre `Rapport ACME 2025`, sujet `public`, produit avec **Microsoft Word 2019**.
  - **`equipe-2024.jpg` :** Description `Reunion equipe IT - migration VPN`, artiste **`s.maes`**, date d'origine **28 novembre 2024 à 16:05:41**, appareil `Apple iPhone 13`, logiciel *ACME PhotoCam 2.0*.
- **Une personne travaille chez ACME mais n'apparaît pas sur le site : qui ?**
  Il s'agit de **M. Vandenberghe, administrateur système** (et des initiales **`MV`** dans `files/notes.txt`), qui n'apparaît pas sur `equipe.html`.
- **Pourquoi une photo de téléphone embarque-t-elle des coordonnées GPS ?**
  Les smartphones dotés d'un GPS intègrent automatiquement les données de position (latitude/longitude) dans les balises métadonnées **EXIF** au moment de la prise de vue afin de faciliter le classement géographique des photos pour l'utilisateur ou la galerie.
- **Qu'est-ce qu'un fraudeur peut faire d'un nom de compte Windows ?**
  Un nom d'utilisateur ou identifiant de compte (comme `j.lefevre`, `s.maes` ou un login Windows) permet de déduire le format des comptes internes, d'orienter des campagnes de phishing ciblé, de tester des mots de passe connus ou par défaut sur des services exposés, ou d'affiner des attaques par force brute / *password spraying* en laboratoire autorisé.

### 2. Flags trouvés dans le cadre de la mission
- **Flag 3 (Coordonnées / localisation du siège d'ACME) :** `50°40'09.8"N 4°36'51.8"E` (`50 deg 40' 9.84" N`, `4 deg 36' 51.84" E`, code Plus `MJ97+QQ2`) - Ottignies-Louvain-la-Neuve, Belgique.
- **Flag 4 (Texte caché dans le PDF) :** `ACME{pdf_metadata_auteur}` (trouvé dans le champ *Keywords* des métadonnées de `rapport-2025.pdf` via `exiftool`).
- **Flag 5 (Outil de création) :** `Microsoft Word 2019` (identifié dans le champ *Producer* de `rapport-2025.pdf`).
- **Flag 9 (QR Code Wi-Fi) :** `ACME{qr_code_scanne}` (obtenu en décodant `qr.png` via `zbarimg qr.png` -> `WIFI:S:ACME-Guest;T:WPA;P:ACME{qr_code_scanne};;`, après vérification avec `binwalk qr.png` qu'il s'agit d'un PNG `246 x 246` sans archive imbriquée).

---

## Mission 3 - Les fichiers qui mentent (Stéganographie)

### 1. Résolution des défis (Flags 6, 7, 8)
- **Flag 6 (L'image double) :** `ACME{binwalk_zip_planque}`
  Découvert en analysant `logo.png` (`200 x 120`) avec `binwalk logo.png`, qui détecte après l'image un certificat DER x509 v3 (`0x6B4`), des données Zlib (`0x16B3`) et une archive ZIP (`0x1B4D`) contenant `secret.txt`. L'extraction via `binwalk -e logo.png` crée `_logo.png.extracted` et `cat secret.txt` révèle le flag. (`binwalk siege.jpg` et `binwalk equipe-2024.jpg` ne montrent pas d'archive imbriquée au-delà de l'en-tête JPEG/TIFF/EXIF).
- **Flag 7 (La chaîne faussement chiffrée) :** `ACME{base64_facile_a_lire}`
  Trouvé dans `files/notes.txt` (`jeton de demo (base64)`). La chaîne n'était pas chiffrée mais simplement encodée en Base64, et a été décodée via `echo "QUNNRXtiYXNlNjRfZmFjaWxlX2FfbGlyZX0=" | base64 -d`.
- **Flag 8 (Le carré noir et blanc) :** `ACME{qr_code_scanne}`
  *(Correspond au décodage du QR code `qr.png` via `zbarimg qr.png`).*

### 2. Réponses aux questions théoriques
- **Quelle différence entre encoder et chiffrer ?**
  - *Encoder* (ex. Base64, QR code) transforme des données selon un format réversible public pour faciliter le transport ou l'affichage, **sans clé secrète** : n'importe qui peut décoder.
  - *Chiffrer* transforme des données à l'aide d'un algorithme cryptographique et d'une **clé** (symétrique ou asymétrique) afin que seules les personnes autorisées possédant la clé puissent retrouver le texte clair.
- **Pourquoi ne jamais se fier à l'extension d'un fichier ?**
  - L'extension (`.png`, `.jpg`, `.pdf`, `.txt`) est une simple convention de nommage modifiable à volonté et ne garantit pas la nature réelle du contenu ni l'absence de données ou d'archives concaténées à la suite du fichier ; il faut vérifier la signature/structure réelle du fichier avec des outils comme `file` ou `binwalk`.

---

## Mission 4 - L'entreprise vue des sources publiques en ligne (`ephec.be`)

*Rappel éthique :* toutes les recherches sur `ephec.be` ont été effectuées en **reconnaissance passive** (lecture de sources publiques uniquement, sans scan ni interaction intrusive avec les serveurs de l'EPHEC, et sans ficher d'employés réels).

### 4A. Nom de domaine, WHOIS et DNS (`whois`, `dig`)
- `whois ephec.be` indique le registrar **BELNET** (`https://domains.belnet.be`), les serveurs de noms `ns1.belnet.be`, `ns2.belnet.be`, `ns3.belnet.be` et le verrouillage `clientTransferProhibited`.
- `dig ephec.be MX +short` retourne `0 ephec-be.mail.protection.outlook.com.` (messagerie orientée **Microsoft 365 / Exchange Online Protection**).
- `dig ephec.be TXT +short` montre l'enregistrement SPF (`v=spf1 ... include:spf.protection.outlook.com ... -all`) ainsi que des enregistrements de vérification/indices de services tiers.
- **Intérêt pour un fraudeur :** connaître la passerelle mail (Outlook Protection) et le SPF (`-all`) renseigne sur les expéditeurs légitimes et permet d'adapter le thème d'un leurre ou de calibrer un prétexte à partir des domaines/sous-domaines observés.

### 4B. Sous-domaines via Certificate Transparency (`crt.sh`)
- La requête sur `crt.sh/?q=EPHEC` liste des certificats TLS publics révélant des sous-domaines comme `oui.ephec.be`, `toto.ephec.be`, `testephec.ephec.be`, `rds.ephec.be`, `ravada.ephec.be`, `moodleadmin.ephec.be`, `dev.ephec.be`, `ws100.ephec.be`, `wiki.ephec.be`, `ticket.ephec.be`, `projet-accrochage.ephec.be`.
- **Sous-domaines intéressants pour un attaquant :** accès distant/administration (`rds`, `moodleadmin`, `ticket`, `wiki`), environnements de test/développement (`dev`, `testephec`, `toto`) ou applications/projets, susceptibles d'exposer des portails d'authentification, des versions moins surveillées ou des services de démo.

### 4C. Archives historiques (`Wayback Machine`)
- La *Wayback Machine* conserve de nombreuses captures d'`ephec.be` (par exemple une capture du 5 février 2015 montrant la composition du conseil d'administration et l'adresse du siège social à Woluwe-Saint-Lambert).
- **Pourquoi une information retirée reste trouvable :** les robots d'archivage enregistrent des instantanés de pages publiques au fil du temps ; supprimer une page actuelle n'efface pas rétroactivement les archives déjà stockées.

### 4D. Google Dorks et Google Hacking Database
- `site:ephec.be filetype:pdf` permet de repérer des documents PDF publics indexés.
- `site:ephec.be "@ephec.be"` permet d'identifier des adresses e-mail et portails publics (ex. `inscriptions-he@ephec.be`, `https://portail.ephec.be`).
- **Dork le plus rentable / recoupement avec `crt.sh` :** les dorks visant les documents (`filetype:pdf`, `filetype:xls`), répertoires ouverts (`intitle:"index of"`) ou portails de connexion (`inurl:login` / `inurl:webmail`) sont particulièrement révélateurs ; `site:*.ephec.be` recoupe partiellement `crt.sh`, mais `crt.sh` repose sur les logs de certificats TLS et non sur l'indexation web. Sur la GHDB, les catégories liées aux fichiers exposés, répertoires ouverts et interfaces de connexion sont prioritaires.

### 4E. Reconnaissance passive automatisée (`SpiderFoot`)
- *SpiderFoot v4.0.0* a été lancé en local (`http://127.0.0.1:5001`) avec le scan `EPHEC-Passive` sur `ephec.be` en mode **Passive** uniquement pour agréger passivement des informations (domaines/IP/IPv6 affiliés, sites co-hébergés, enregistrements DNS SPF/TXT, etc.) sans sonder directement la cible.

---

## Mission 5 - Le profil de la cible

| Question du fraudeur | Réponse | Source |
| :--- | :--- | :--- |
| **Qui dois-je convaincre de faire un virement ?** | La personne du service comptabilité ou finances chargée d'effectuer les virements | Organigramme et informations de la vitrine ACME (Mission 1) |
| **Au nom de qui vais-je écrire ?** | Jean Lefevre, CEO d'ACME | Informations de la vitrine ACME (Mission 1) |
| **Quelle adresse e-mail vais-je imiter ? (déduite, pas publiée)** | `j.lefevre@acme-be.example` (déduite du format `p.nom@acme-be.example`) | Mission 1 (`equipe.html` et métadonnées `rapport-2025.pdf`) |
| **Quand frapper ?** | Pendant l'absence professionnelle annoncée du CEO, du **17 au 20 novembre** (salon *EuroElec 2026* à Munich, joignable uniquement par e-mail) | Mission 1 (`blog.html`) |
| **Quels détails internes rendront mon message crédible ? (au moins 2)** | Noms et fonctions de l'équipe (Jean Lefevre, Sophie Maes, Karim Haddad, M. Vandenberghe), déplacement du CEO à Munich, projet de migration VPN, siège à Louvain-la-Neuve (`siege.jpg`) et contexte d'activité (`rapport-2025.pdf`) | Missions 1 et 2 (`equipe.html`, `blog.html`, `siege.jpg`, `rapport-2025.pdf`, `/interne-old/`) |
| **Par quel portail l'employé se connecte-t-il ?** | Le **Webmail** et le **VPN** (partageant les identifiants de session Windows selon la note de `/interne-old/`) | Mission 1 (`blog.html` et `/interne-old/`) |

- **Maillon le plus facile à casser par ACME :** instaurer une **procédure de vérification indépendante hors bande** (appel téléphonique vers un numéro vérifié) et une **double validation** (deux personnes distinctes) pour toute demande de virement ou de modification bancaire, même si le message semble venir du CEO en déplacement.

---

## Mission 6 - Le phishing kit : SET en labo isolé

*Cadre strict :* test effectué uniquement dans la VM locale sur `http://localhost:8080/webmail.html` avec écoute locale `127.0.0.1` et identifiants fictifs (`test` / `test123`), sans envoi de lien ni ciblage d'un service réel.

### Déroulement et observations
- Lancement de *SET* (`setoolkit`), choix de *Social-Engineering Attacks* -> *Website Attack Vectors* -> *Credential Harvester Attack Method* -> *Site Cloner*, avec IP d'écoute `127.0.0.1` et URL clonée `http://localhost:8080/webmail.html`.
- L'inspection via `curl http://127.0.0.1/` et l'affichage côte à côte avec `http://localhost:8080/webmail.html` montrent une page visuellement identique (formulaire e-mail/mot de passe, mise en page, commentaire HTML interne présent dans la source).

### Réponses aux questions de la Mission 6
- **(a) Quel seul détail dans le navigateur trahissait la fausse page ?** L'URL affichée dans la barre d'adresse (`http://127.0.0.1/` au lieu de l'adresse légitime `http://localhost:8080/webmail.html`), alors que l'apparence visuelle de la page est identique.
- **(b) Pourquoi la double authentification (MFA) réduit-elle fortement l'intérêt de cette attaque ?** Parce que la capture du mot de passe seul ne suffit plus à ouvrir la session : l'attaquant a besoin d'un second facteur (application TOTP, clé FIDO2/WebAuthn résistante au phishing, validation push) pour se connecter.
- **(c) Pourquoi un gestionnaire de mots de passe vous protège-t-il presque automatiquement ?** Parce qu'il associe les identifiants à l'origine/domaine exact du site légitime et ne propose pas l'auto-remplissage sur un domaine ou une adresse différente.
- **Réflexion personnelle :** la facilité avec laquelle une fausse page peut reproduire l'apparence d'un portail légitime montre qu'il ne faut jamais se fier uniquement à l'aspect visuel ni à l'urgence d'un message, et qu'il faut toujours contrôler l'adresse exacte et utiliser MFA + gestionnaire de mots de passe.

---

## Mission 7 - Se défendre (recommandations et action personnelle)

### 3 recommandations concrètes pour ACME (dont une anti-phishing)
1. **Hygiène de publication, métadonnées et exposition web (fuites de fichiers / `robots.txt` / EXIF) :** supprimer les sauvegardes ou fichiers internes exposés (`/interne-old/`, notes de travail, identifiants/mots de passe Wi-Fi ou jetons dans les fichiers publics), désactiver l'auto-indexation des répertoires inutiles, et nettoyer systématiquement les métadonnées (GPS, auteur, logiciels) des documents et photos avant publication (ex. avec `mat2` et une politique de publication).
2. **Séparation des identifiants et renforcement des accès (comptes / mots de passe partagés) :** mettre fin au partage de mots de passe administrateur et éviter la réutilisation du même mot de passe entre session Windows, webmail et VPN, tout en généralisant l'authentification forte.
3. **Lutte anti-phishing et fraude au CEO (MFA résistant au phishing + double validation financière) :** déployer le MFA sur l'ensemble des comptes (webmail, VPN, messagerie) et imposer une double validation avec vérification hors bande (téléphone) pour toute demande de virement, particulièrement lors des absences de direction.

### Une action pour moi
- Vérifier et activer le **MFA** sur mes comptes importants, ranger mes identifiants dans un **gestionnaire de mots de passe** afin d'éviter la réutilisation de mots de passe ou de pseudos sensibles, et faire le ménage dans mes anciens comptes/profils publics.