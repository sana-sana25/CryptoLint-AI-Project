/**
 * CryptoLint AI — Moteur IA (Risk Reasoning)
 * Génère des explications enrichies et des patches via Claude API
 */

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
 * @param {Object} detectionResult - Résultat de détectionEngine.analyzeCode()
 * @returns {Promise<Object>} - Résultat enrichi
 */
async function enrichWithAI(detectionResult) {
  const userPrompt = `Analyse cette vulnérabilité crypto Android :

ID: ${detectionResult.id}
Titre: ${detectionResult.title}
Sévérité: ${detectionResult.severity}
Catégorie: ${detectionResult.category}
Ligne ${detectionResult.lineNumber}: ${detectionResult.snippet}

Explication de base: ${detectionResult.explanation}

Génère une analyse JSON avec les champs: riskScore, attackVector, realWorldImpact, patchExplanation, additionalContext.`;

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        max_tokens: 1000,
        system: AI_SYSTEM_PROMPT,
        messages: [{ role: 'user', content: userPrompt }]
      })
    });

    if (!response.ok) throw new Error(`API error: ${response.status}`);

    const data = await response.json();
    const text = data.content.map(b => b.text || '').join('');
    const clean = text.replace(/```json|```/g, '').trim();
    const aiData = JSON.parse(clean);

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
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        max_tokens: 1000,
        system: `Tu es CryptoLint AI. Génère un résumé exécutif JSON d'un rapport de sécurité crypto.
Réponds UNIQUEMENT en JSON avec : "overallRisk" (Critique/Élevé/Moyen/Faible), "summary" (2-3 phrases), "topPriority" (action la plus urgente), "estimatedFixTime" (ex: "2-4 heures").`,
        messages: [{
          role: 'user',
          content: `Résume ce rapport crypto Android :
Statistiques: ${stats.critical} critique(s), ${stats.major} majeur(es), ${stats.minor} mineure(s)
Vulnérabilités:
${issues}`
        }]
      })
    });

    if (!response.ok) throw new Error(`API error`);
    const data = await response.json();
    const text = data.content.map(b => b.text || '').join('');
    const clean = text.replace(/```json|```/g, '').trim();
    return JSON.parse(clean);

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
