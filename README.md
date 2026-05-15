# 🔐 CryptoLint AI

Analyseur de sécurité cryptographique pour code Android (Java/Kotlin), avec Risk Reasoning par IA.

## Fonctionnalités

- **11 règles de détection** : MD5, SHA-1, AES/ECB, AES/CBC, DES, clés hardcodées, RNG faible, TLS permissif...
- **Classement critique / majeur / mineur**
- **IA intégrée (Claude)** : score de risque, vecteur d'attaque, impact réel, conseils Android
- **Documentation complète** intégrée
- **Export rapport** en .txt
- Fonctionne **100% en local** dans le navigateur

## Lancement en local

```bash
# Option 1 : Python (recommandé)
python3 -m http.server 8080
# Puis ouvrir http://localhost:8080

# Option 2 : Node.js
npx serve .
# Puis ouvrir http://localhost:3000

# Option 3 : VS Code
# Installer l'extension "Live Server" et cliquer "Go Live"
```

> ⚠️ Ne pas ouvrir index.html directement depuis le bureau (file://) —
> les appels à l'API Anthropic nécessitent un serveur HTTP local.

## Structure du projet

```
cryptolint-ai/
├── index.html          # Application complète (SPA)
├── css/
│   └── style.css       # Thème sombre professionnel
├── js/
│   ├── detector.js     # Moteur de détection statique (11 règles)
│   ├── ai.js           # Intégration API Anthropic (Risk Reasoning)
│   └── app.js          # Contrôleur UI et navigation
└── README.md
```

## Créer le dépôt GitHub

```bash
# 1. Dans le dossier du projet
git init
git add .
git commit -m "feat: CryptoLint AI initial commit"

# 2. Créer un repo sur github.com (bouton "New repository")
#    Nom suggéré : cryptolint-ai
#    Visibilité : Public ou Private

# 3. Lier et pousser
git remote add origin https://github.com/TON_USERNAME/cryptolint-ai.git
git branch -M main
git push -u origin main
```

## Technologies

- HTML5 / CSS3 / JavaScript ES2022 (vanilla, aucun framework)
- API Anthropic (Claude Sonnet) pour le Risk Reasoning
- Tabler Icons pour les icônes
- Google Fonts (Syne, DM Mono, DM Sans)

## Couverture académique

| Chapitre | Contenu |
|----------|---------|
| Chap. 12 | Hash Functions (MD5, SHA-1, SHA-256), Randomness |
| Chap. 15 | Symmetric Encryption (AES-GCM), Key Management, TLS |
| Lab 4    | Android Keystore, clés hardcodées |
| Lab 5    | EncryptedSharedPreferences, stockage sécurisé |
