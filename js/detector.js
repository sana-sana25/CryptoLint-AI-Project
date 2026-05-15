/**
 * CryptoLint AI — Moteur de détection statique
 * Analyse le code Java/Kotlin à la recherche de mauvaises pratiques cryptographiques
 */

const RULES = [

  // ── HACHAGE FAIBLE ──────────────────────────────────────────────
  {
    id: 'HASH_MD5',
    title: 'Algorithme MD5 détecté',
    severity: 'critical',
    category: 'Hachage faible',
    pattern: /\b(MessageDigest\.getInstance\s*\(\s*["']MD5["']|md5|MD5)\b/gi,
    linePattern: /md5|MessageDigest\.getInstance\s*\(\s*["']MD5["']/i,
    explanation: `MD5 est un algorithme de hachage cryptographiquement cassé depuis 2004. Il est vulnérable aux attaques par collision (deux inputs différents produisent le même hash), ce qui peut permettre à un attaquant de forger des signatures ou de contourner les vérifications d'intégrité. Sur Android, il est trivial de le bruteforcer avec des rainbow tables.`,
    codePattern: `MessageDigest.getInstance("MD5")`,
    fix: `MessageDigest.getInstance("SHA-256")
// Ou pour du hachage de mots de passe, utiliser BCrypt :
// BCrypt.hashpw(password, BCrypt.gensalt(12))`,
    tags: ['CWE-327', 'OWASP M5', 'NIST SP 800-131A'],
    chapter: 'Chap. 12 — Hash Functions'
  },

  {
    id: 'HASH_SHA1',
    title: 'Algorithme SHA-1 détecté',
    severity: 'critical',
    category: 'Hachage faible',
    pattern: /\b(MessageDigest\.getInstance\s*\(\s*["']SHA-?1["']|sha1|SHA1)\b/gi,
    linePattern: /sha-?1|MessageDigest\.getInstance\s*\(\s*["']SHA-?1["']/i,
    explanation: `SHA-1 a été officiellement déprécié par le NIST en 2011 et des attaques par collision pratiques ont été démontrées en 2017 (SHAttered attack). Les certificats TLS signés avec SHA-1 sont rejetés par les navigateurs modernes et les stores d'applications.`,
    codePattern: `MessageDigest.getInstance("SHA-1")`,
    fix: `MessageDigest.getInstance("SHA-256")
// Pour TLS/certificats, utiliser au minimum SHA-256
// Pour le hachage de données sensibles : SHA-3 ou SHA-512`,
    tags: ['CWE-327', 'OWASP M5', 'CVE SHAttered'],
    chapter: 'Chap. 12 — Hash Functions'
  },

  // ── CHIFFREMENT SYMÉTRIQUE ───────────────────────────────────────
  {
    id: 'AES_ECB',
    title: 'AES en mode ECB (non authentifié)',
    severity: 'critical',
    category: 'Chiffrement non authentifié',
    pattern: /Cipher\.getInstance\s*\(\s*["']AES["']\s*\)|["']AES\/ECB/gi,
    linePattern: /Cipher\.getInstance\s*\(\s*["']AES["']|AES\/ECB/i,
    explanation: `Le mode ECB (Electronic Codebook) chiffre chaque bloc de 16 octets indépendamment. Des blocs identiques en clair produisent des blocs identiques chiffrés — ce qui révèle des patterns dans les données. C'est le problème illustré par le "pingouin ECB" : une image chiffrée en ECB reste visuellement reconnaissable. De plus, AES sans mode d'authentification (GCM/CCM) ne protège pas contre les modifications malveillantes des données.`,
    codePattern: `Cipher.getInstance("AES") // ou "AES/ECB/PKCS5Padding"`,
    fix: `// Utiliser AES-GCM avec IV aléatoire et tag d'authentification
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
byte[] iv = new byte[12]; // 96 bits recommandé pour GCM
new SecureRandom().nextBytes(iv);
GCMParameterSpec spec = new GCMParameterSpec(128, iv);
cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);`,
    tags: ['CWE-327', 'CWE-330', 'OWASP M5'],
    chapter: 'Chap. 15 — Symmetric Encryption'
  },

  {
    id: 'AES_CBC',
    title: 'AES/CBC sans authentification',
    severity: 'major',
    category: 'Chiffrement non authentifié',
    pattern: /["']AES\/CBC/gi,
    linePattern: /AES\/CBC/i,
    explanation: `AES-CBC n'offre pas d'authentification. Un attaquant peut modifier les données chiffrées (bit-flipping attack) et le système déchiffrera silencieusement des données corrompues. CBC est aussi vulnérable aux attaques par oracle de padding (POODLE, BEAST). Il manque l'intégrité et l'authenticité que fournit GCM.`,
    codePattern: `Cipher.getInstance("AES/CBC/PKCS5Padding")`,
    fix: `// Remplacer par AES-GCM qui assure confidentialité + intégrité + authenticité
Cipher.getInstance("AES/GCM/NoPadding")
// Si vous devez garder CBC, ajouter un HMAC-SHA256 séparé (Encrypt-then-MAC)`,
    tags: ['CWE-327', 'CVE POODLE', 'OWASP M5'],
    chapter: 'Chap. 15 — Symmetric Encryption'
  },

  {
    id: 'DES_3DES',
    title: 'DES / 3DES détecté',
    severity: 'critical',
    category: 'Algorithme obsolète',
    pattern: /Cipher\.getInstance\s*\(\s*["'](DES|DESede|3DES)/gi,
    linePattern: /Cipher\.getInstance\s*\(\s*["'](DES|DESede|3DES)/i,
    explanation: `DES (56 bits) est cassable en quelques heures avec du matériel moderne. 3DES (Triple DES) est officiellement déprécié par le NIST depuis 2023 (NIST SP 800-131A Rev. 2) et interdit pour les nouveaux systèmes. Sa taille de bloc de 64 bits le rend vulnérable aux attaques Sweet32.`,
    codePattern: `Cipher.getInstance("DESede/CBC/PKCS5Padding")`,
    fix: `// Migrer vers AES-256-GCM
Cipher.getInstance("AES/GCM/NoPadding")
// Avec une clé AES-256 générée via Android Keystore`,
    tags: ['CWE-326', 'NIST SP 800-131A', 'CVE Sweet32'],
    chapter: 'Chap. 15 — Symmetric Encryption'
  },

  // ── CLÉS STATIQUES ───────────────────────────────────────────────
  {
    id: 'HARDCODED_KEY',
    title: 'Clé cryptographique hardcodée',
    severity: 'critical',
    category: 'Gestion des clés',
    pattern: /(SecretKeySpec|SecretKey|AESKey|new\s+SecretKeySpec)\s*\([^)]*"[^"]{8,}"/gi,
    linePattern: /SecretKeySpec\s*\(|("key"|"secret"|"password"|"aes_key"|"encryption_key")\s*[:=]/i,
    explanation: `Une clé cryptographique hardcodée dans le code source est exposée à quiconque décompile l'APK (jadx, apktool le font en secondes). La clé est identique pour tous les utilisateurs et ne peut pas être changée sans une mise à jour de l'app. Dès qu'elle est découverte, toutes les données chiffrées sont compromises.`,
    codePattern: `String key = "MySecretKey12345";
SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(), "AES");`,
    fix: `// Utiliser Android Keystore — la clé ne quitte jamais le matériel sécurisé
KeyGenerator keyGen = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
keyGen.init(new KeyGenParameterSpec.Builder(
    "myKeyAlias",
    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .build());
SecretKey key = keyGen.generateKey();`,
    tags: ['CWE-321', 'OWASP M1', 'Lab 4'],
    chapter: 'Chap. 15 — Key Management'
  },

  {
    id: 'STATIC_SALT',
    title: 'Salt statique ou constant',
    severity: 'major',
    category: 'Gestion des clés',
    pattern: /byte\s*\[\s*\]\s*\w*[Ss]alt\s*=\s*\{|String\s*\w*[Ss]alt\s*=\s*"/gi,
    linePattern: /\b(salt|SALT|Salt)\s*=\s*["'\{]/i,
    explanation: `Un salt statique (même valeur pour tous les utilisateurs) annule la protection du salt. Son but est de rendre uniques les hashes de mots de passe identiques. Avec un salt fixe, les attaques par rainbow table restent efficaces sur l'ensemble de la base utilisateurs.`,
    codePattern: `byte[] salt = {0x01, 0x02, 0x03, 0x04}; // DANGEREUX`,
    fix: `// Générer un salt aléatoire cryptographiquement sûr par utilisateur
byte[] salt = new byte[32];
new SecureRandom().nextBytes(salt);
// Stocker le salt avec le hash (il n'est pas secret)`,
    tags: ['CWE-760', 'OWASP M5'],
    chapter: 'Chap. 12 — Password Hashing'
  },

  // ── RNG FAIBLE ───────────────────────────────────────────────────
  {
    id: 'WEAK_RNG',
    title: 'Générateur aléatoire non sécurisé (java.util.Random)',
    severity: 'critical',
    category: 'Générateur aléatoire',
    pattern: /new\s+Random\s*\(|java\.util\.Random/gi,
    linePattern: /new\s+Random\s*\(|java\.util\.Random/i,
    explanation: `java.util.Random est un PRNG (pseudo-random) déterministe basé sur une graine linéaire congruente. Si un attaquant observe quelques valeurs générées, il peut prédire toutes les suivantes. Pour tout usage cryptographique (IV, clés, tokens, nonces), cela est inacceptable. Sur Android < 4.2, il y avait même un bug dans la seed par défaut.`,
    codePattern: `Random random = new Random();
byte[] iv = new byte[16];
random.nextBytes(iv); // PRÉDICTIBLE !`,
    fix: `// Toujours utiliser SecureRandom pour les usages crypto
SecureRandom secureRandom = new SecureRandom();
byte[] iv = new byte[12]; // 96 bits pour GCM
secureRandom.nextBytes(iv);`,
    tags: ['CWE-330', 'CWE-338', 'OWASP M5'],
    chapter: 'Chap. 12 — Randomness'
  },

  {
    id: 'SEEDED_RANDOM',
    title: 'SecureRandom avec seed fixe',
    severity: 'critical',
    category: 'Générateur aléatoire',
    pattern: /SecureRandom\s*\([^)]+\)|\.setSeed\s*\(/gi,
    linePattern: /new\s+SecureRandom\s*\([^)]+\)|\.setSeed\s*\(/i,
    explanation: `Initialiser SecureRandom avec une seed fixe ou hardcodée le transforme en générateur déterministe — les mêmes séquences sont produites à chaque démarrage. C'est précisément le même problème que java.util.Random pour les usages cryptographiques.`,
    codePattern: `SecureRandom sr = new SecureRandom(fixedSeed); // DÉTERMINISTE`,
    fix: `// Ne jamais fournir de seed à SecureRandom
SecureRandom sr = new SecureRandom();
// Android gère l'entropie correctement via /dev/urandom`,
    tags: ['CWE-330', 'CWE-338'],
    chapter: 'Chap. 12 — Randomness'
  },

  // ── STOCKAGE DE CLÉS ─────────────────────────────────────────────
  {
    id: 'SHAREDPREFS_KEY',
    title: 'Clé stockée en clair dans SharedPreferences',
    severity: 'critical',
    category: 'Stockage des clés',
    pattern: /getSharedPreferences|SharedPreferences.*put[Ss]tring.*[Kk]ey|putString.*[Pp]assword/gi,
    linePattern: /putString\s*\(\s*["'][^"']*[Kk]ey[^"']*["']|putString\s*\(\s*["'][^"']*[Pp]ass[^"']*["']/i,
    explanation: `SharedPreferences est stocké en clair dans un fichier XML sur le disque. Sur un appareil rooté ou via une sauvegarde Android (adb backup), ce fichier est accessible sans déchiffrement. Stocker une clé cryptographique ici compromet toute sécurité basée sur cette clé.`,
    codePattern: `prefs.edit().putString("encryption_key", keyBase64).apply();`,
    fix: `// Utiliser Android Keystore — les clés sont protégées par le matériel (TEE/StrongBox)
// La clé ne peut jamais être exportée hors du Keystore
KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
keyStore.load(null);
// Pour les données en clair sensibles, utiliser EncryptedSharedPreferences
EncryptedSharedPreferences.create(
    "secure_prefs",
    masterKey,
    context,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
);`,
    tags: ['CWE-312', 'OWASP M1', 'Lab 5'],
    chapter: 'Chap. 15 — Key Storage'
  },

  // ── TLS / RÉSEAU ─────────────────────────────────────────────────
  {
    id: 'TRUST_ALL_CERTS',
    title: 'TrustManager acceptant tous les certificats',
    severity: 'critical',
    category: 'Configuration TLS',
    pattern: /X509TrustManager|TrustAllCerts|checkClientTrusted|checkServerTrusted\s*\([^{]*\)\s*\{?\s*\}/gi,
    linePattern: /TrustAllCerts|X509TrustManager|checkServerTrusted\s*\(\s*\)/i,
    explanation: `Un TrustManager qui accepte tous les certificats désactive complètement la vérification TLS. Toute connexion HTTPS devient aussi sécurisée qu'une connexion HTTP. Un attaquant sur le même réseau WiFi (café, aéroport) peut intercepter et modifier tout le trafic chiffré — c'est une attaque Man-in-the-Middle triviale. Google Play rejette les apps avec ce pattern.`,
    codePattern: `new X509TrustManager() {
    public void checkServerTrusted(X509Certificate[] c, String a) { }
    // Accepte N'IMPORTE quel certificat !
}`,
    fix: `// Utiliser le TrustManager par défaut d'Android (vérifie le store système)
// Pour du certificate pinning, utiliser OkHttp :
OkHttpClient client = new OkHttpClient.Builder()
    .certificatePinner(new CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAA...BASE64==")
        .build())
    .build();`,
    tags: ['CWE-295', 'OWASP M3', 'CVE-2014-1266'],
    chapter: 'Chap. 15 — TLS'
  },

  {
    id: 'HOSTNAME_VERIFIER_OFF',
    title: 'Vérification du hostname désactivée',
    severity: 'critical',
    category: 'Configuration TLS',
    pattern: /ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*(ALLOW_ALL|null)/gi,
    linePattern: /ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*(ALLOW_ALL|null)/i,
    explanation: `Désactiver la vérification du hostname permet à n'importe quel serveur présentant un certificat valide (même pour un autre domaine) de se faire passer pour votre serveur. Combiné avec un certificat auto-signé ou compromis, c'est une attaque MitM complète.`,
    codePattern: `HttpsURLConnection.setDefaultHostnameVerifier(
    SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);`,
    fix: `// Retirer cette ligne — la vérification par défaut est correcte
// OU pour du pinning strict :
HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
conn.setHostnameVerifier(OkHostnameVerifier.INSTANCE);`,
    tags: ['CWE-297', 'OWASP M3'],
    chapter: 'Chap. 15 — TLS'
  },

  {
    id: 'HTTP_CLEARTEXT',
    title: 'URL HTTP en clair (non chiffrée)',
    severity: 'major',
    category: 'Configuration TLS',
    pattern: /["']http:\/\/(?!localhost|127\.0\.0\.1|10\.|192\.168)/gi,
    linePattern: /["']http:\/\/(?!localhost|127\.0\.0\.1)/i,
    explanation: `Les connexions HTTP ne sont pas chiffrées. Toutes les données (tokens, mots de passe, données personnelles) transitent en clair et sont lisibles par n'importe qui sur le réseau. Android 9+ bloque les connexions HTTP par défaut (cleartext traffic).`,
    codePattern: `String apiUrl = "http://api.example.com/users";`,
    fix: `// Utiliser HTTPS systématiquement
String apiUrl = "https://api.example.com/users";
// Dans le network_security_config.xml, ne jamais mettre cleartextTrafficPermitted="true"`,
    tags: ['CWE-319', 'OWASP M3'],
    chapter: 'Chap. 15 — TLS'
  }
];

/**
 * Analyse le code source et retourne les vulnérabilités trouvées
 * @param {string} code - Le code source à analyser
 * @returns {Array} - Liste des DetectionResult
 */
function analyzeCode(code) {
  const lines = code.split('\n');
  const results = [];
  const foundRuleIds = new Set();

  for (const rule of RULES) {
    // Chercher dans chaque ligne
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (rule.linePattern && rule.linePattern.test(line)) {
        if (!foundRuleIds.has(rule.id)) {
          foundRuleIds.add(rule.id);
          results.push({
            ...rule,
            lineNumber: i + 1,
            snippet: line.trim().substring(0, 120),
            pattern: undefined,
            linePattern: undefined
          });
        }
        break;
      }
    }

    // Fallback: cherche dans le code complet si pas trouvé ligne par ligne
    if (!foundRuleIds.has(rule.id)) {
      rule.pattern.lastIndex = 0;
      const match = rule.pattern.exec(code);
      if (match) {
        // Trouver le numéro de ligne du match
        const linesBefore = code.substring(0, match.index).split('\n');
        const lineNumber = linesBefore.length;
        foundRuleIds.add(rule.id);
        results.push({
          ...rule,
          lineNumber,
          snippet: lines[lineNumber - 1]?.trim().substring(0, 120) || match[0],
          pattern: undefined,
          linePattern: undefined
        });
      }
    }
  }

  // Trier : critical → major → minor
  const order = { critical: 0, major: 1, minor: 2 };
  results.sort((a, b) => order[a.severity] - order[b.severity]);
  return results;
}

/**
 * Retourne des stats sur les résultats
 */
function getStats(results) {
  return {
    critical: results.filter(r => r.severity === 'critical').length,
    major:    results.filter(r => r.severity === 'major').length,
    minor:    results.filter(r => r.severity === 'minor').length,
    total:    results.length
  };
}

/**
 * Exemples de code vulnérable pour la démo
 */
const SAMPLE_CODES = {
  java_bad: `package com.example.app;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Random;
import java.net.URL;
import javax.net.ssl.*;

public class CryptoUtils {

    // Clé AES hardcodée - MAUVAISE PRATIQUE
    private static final String SECRET_KEY = "MyHardcodedKey123";
    private static final byte[] SALT = {0x01, 0x02, 0x03, 0x04};

    public static String hashPassword(String password) {
        // MD5 - algorithme cassé !
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] hash = md.digest(password.getBytes());
        return bytesToHex(hash);
    }

    public static byte[] encryptData(String data) {
        // AES en mode ECB - révèle les patterns !
        SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(data.getBytes());
    }

    public static byte[] generateToken() {
        // Random non sécurisé pour usage crypto !
        Random random = new Random();
        byte[] token = new byte[16];
        random.nextBytes(token);
        return token;
    }

    private void setupInsecureHttps() {
        // Accepte TOUS les certificats - MitM trivial !
        TrustManager[] trustAllCerts = new TrustManager[]{
            new X509TrustManager() {
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return null; }
            }
        };
        // URL HTTP en clair
        String apiUrl = "http://api.monapp.com/login";
    }

    private void storeKey(Context ctx) {
        // Stockage de clé dans SharedPreferences - accessible en clair !
        SharedPreferences prefs = ctx.getSharedPreferences("crypto", 0);
        prefs.edit().putString("encryption_key", SECRET_KEY).apply();
    }
}`,
  kotlin_bad: `package com.example.app

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.util.Random

class CryptoManager {

    companion object {
        // SHA-1 déprécié + clé hardcodée
        const val SECRET = "hardcoded_aes_key_bad"
    }

    fun hashData(input: String): String {
        val md = MessageDigest.getInstance("SHA-1")
        return md.digest(input.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    fun encrypt(data: String): ByteArray {
        // AES/CBC sans authentification
        val key = SecretKeySpec(SECRET.toByteArray(), "AES")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.doFinal(data.toByteArray())
    }

    fun generateIV(): ByteArray {
        // Random non-sécurisé !
        val rng = Random(12345) // seed fixe - complètement déterministe
        return ByteArray(16).also { rng.nextBytes(it) }
    }
    
    fun connectToApi() {
        // Désactive la vérification hostname
        HttpsURLConnection.setDefaultHostnameVerifier(
            SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER
        )
        val url = "http://api.example.com/data"
    }
}`
};
