/**
 * CryptoLint AI — Moteur IA (Risk Reasoning)
 * Génère des explications enrichies et des patches via Featherless API
 */

const AI_API_KEY = CONFIG.AI_API_KEY; 
const AI_API_URL = 'https://api.featherless.ai/v1/chat/completions';
const AI_MODEL = CONFIG.AI_MODEL;

const AI_SYSTEM_PROMPT = `Tu es CryptoLint AI, un expert en sécurité cryptographique Android.
Tu analyses des vulnérabilités crypto dans du code Java/Kotlin Android.

Pour chaque vulnérabilité fournie, génère une analyse JSON avec :
- "riskScore": score de 1 à 10
- "attackVector": vecteur d'attaque concret et réaliste
- "realWorldImpact": impact concret si exploité
- "patchExplanation": pourquoi le patch proposé est meilleur
- "additionalContext": conseils supplémentaires spécifiques au contexte Android

Réponds UNIQUEMENT en JSON valide, sans markdown ni backticks.`;

/**
 * Enrichit un résultat de détection avec l'analyse IA
 */
async function enrichWithAI(detectionResult) {
  // Envoi des métadonnées structurées pour une meilleure précision
  const userPrompt = JSON.stringify({
    instruction: "Analyze this detected vulnerability",
    vulnerability: {
      rule_id: detectionResult.id,
      title: detectionResult.title,
      severity: detectionResult.severity,
      context_line: detectionResult.lineNumber,
      code_snippet: detectionResult.snippet,
      static_explanation: detectionResult.explanation
    }
  });

  try {
    const response = await fetch(AI_API_URL, {
      method: 'POST',
      headers: { 
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${AI_API_KEY}`
      },
      body: JSON.stringify({
        model: AI_MODEL,
        messages: [
          { role: 'system', content: AI_SYSTEM_PROMPT },
          { role: 'user', content: userPrompt }
        ],
        temperature: 0.2
      })
    });

    if (!response.ok) throw new Error(`API error: ${response.status}`);

    const data = await response.json();
    console.log("Featherless AI Response Received:", data);
    const text = data.choices[0].message.content.trim();
    
    // Extraction robuste du JSON (au cas où le modèle ajoute du texte avant/après)
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    const cleanJson = jsonMatch ? jsonMatch[0] : text;
    const aiData = JSON.parse(cleanJson);

    return {
      ...detectionResult,
      ai: aiData,
      aiEnriched: true
    };

  } catch (err) {
    console.warn('AI enrichment failed, using fallback:', err.message);
    // Fallback : retourner le résultat sans enrichissement IA
    return {
      ...detectionResult,
      ai: getFallbackAI(detectionResult),
      aiEnriched: false
    };
  }
}

/**
 * Fallback local si l'API n'est pas disponible
 */
function getFallbackAI(result) {
  const fallbacks = {
    critical: {
      riskScore: 9,
      attackVector: 'Décompilation de l\'APK avec jadx ou apktool (moins de 5 minutes)',
      realWorldImpact: 'Compromission complète de la confidentialité des données chiffrées',
      patchExplanation: 'Le correctif proposé suit les recommandations NIST et Google Android Security',
      additionalContext: 'Activer Android Lint et SpotBugs dans votre CI/CD pour détecter automatiquement ces patterns'
    },
    major: {
      riskScore: 7,
      attackVector: 'Attaque réseau (MitM) ou accès physique à l\'appareil',
      realWorldImpact: 'Exposition partielle des données, possibilité de modification silencieuse',
      patchExplanation: 'Le correctif renforce l\'intégrité et l\'authenticité en plus de la confidentialité',
      additionalContext: 'Considérer une revue de sécurité complète de la couche réseau et de stockage'
    },
    minor: {
      riskScore: 4,
      attackVector: 'Exploitation complexe nécessitant des conditions spécifiques',
      realWorldImpact: 'Risque limité mais non négligeable selon le contexte de l\'application',
      patchExplanation: 'Amélioration de la robustesse cryptographique selon les best practices modernes',
      additionalContext: 'Planifier la migration dans le prochain cycle de développement'
    }
  };
  return fallbacks[result.severity] || fallbacks.minor;
}

/**
 * Génère un résumé global du rapport via l'IA
 */
async function generateSummary(results) {
  if (results.length === 0) return null;

  const stats = {
    critical: results.filter(r => r.severity === 'critical').length,
    major:    results.filter(r => r.severity === 'major').length,
    minor:    results.filter(r => r.severity === 'minor').length
  };

  const issues = results.map(r => `- ${r.severity.toUpperCase()}: ${r.title}`).join('\n');

  try {
    const response = await fetch(AI_API_URL, {
      method: 'POST',
      headers: { 
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${AI_API_KEY}`
      },
      body: JSON.stringify({
        model: AI_MODEL,
        messages: [
          { 
            role: 'system', 
            content: 'Tu es CryptoLint AI. Génère un résumé exécutif JSON. Réponds UNIQUEMENT en JSON avec : "overallRisk" (Critique/Élevé/Moyen/Faible), "summary", "topPriority", "estimatedFixTime".' 
          },
          {
            role: 'user',
            content: `Résume ce rapport crypto Android :
Statistiques: ${stats.critical} critique(s), ${stats.major} majeur(es), ${stats.minor} mineure(s)
Vulnérabilités:
${issues}`
          }
        ],
        temperature: 0.3
      })
    });

    if (!response.ok) throw new Error(`API error`);
    const data = await response.json();
    const text = data.choices[0].message.content.trim();

    // Extraction robuste du JSON
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    const cleanJson = jsonMatch ? jsonMatch[0] : text;
    return JSON.parse(cleanJson);

  } catch {
    const risk = stats.critical > 0 ? 'Critique' : stats.major > 0 ? 'Élevé' : 'Moyen';
    return {
      overallRisk: risk,
      summary: `${results.length} vulnérabilité(s) détectée(s) dont ${stats.critical} critique(s). Une révision immédiate est recommandée.`,
      topPriority: results[0]?.title || 'Corriger les vulnérabilités critiques en priorité',
      estimatedFixTime: `${results.length * 1}-${results.length * 2} heures`
    };
  }
}
