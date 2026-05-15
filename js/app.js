/**
 * CryptoLint AI — Contrôleur principal de l'interface
 */

// ── État global ────────────────────────────────────────────────────
const state = {
  currentPage: 'home',
  results: [],
  summary: null,
  isAnalyzing: false,
  activeTab: 'paste'
};

// ── Navigation ─────────────────────────────────────────────────────
function navigate(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

  const pageEl = document.getElementById(`page-${page}`);
  if (pageEl) pageEl.classList.add('active');

  const navEl = document.querySelector(`[data-page="${page}"]`);
  if (navEl) navEl.classList.add('active');

  state.currentPage = page;
  window.scrollTo(0, 0);
}

// ── Tabs (Paste / Upload) ──────────────────────────────────────────
function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelector(`[data-tab="${tab}"]`)?.classList.add('active');

  const textarea = document.getElementById('code-input');
  const uploadZone = document.getElementById('upload-zone');

  if (tab === 'paste') {
    textarea.style.display = 'flex';
    uploadZone.classList.remove('show');
  } else {
    textarea.style.display = 'none';
    uploadZone.classList.add('show');
  }
}

// ── Upload fichier ─────────────────────────────────────────────────
function setupUpload() {
  const zone = document.getElementById('upload-zone');
  const input = document.getElementById('file-input');

  zone.addEventListener('click', () => input.click());

  zone.addEventListener('dragover', e => {
    e.preventDefault();
    zone.style.borderColor = 'var(--accent)';
    zone.style.background = 'var(--accent-dim)';
  });

  zone.addEventListener('dragleave', () => {
    zone.style.borderColor = '';
    zone.style.background = '';
  });

  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.style.borderColor = '';
    const file = e.dataTransfer.files[0];
    if (file) readFile(file);
  });

  input.addEventListener('change', e => {
    if (e.target.files[0]) readFile(e.target.files[0]);
  });
}

function readFile(file) {
  const allowed = ['.java', '.kt', '.txt'];
  const ext = file.name.toLowerCase().substring(file.name.lastIndexOf('.'));
  if (!allowed.includes(ext)) {
    showToast('⚠️ Format non supporté. Utilisez .java, .kt ou .txt', 'warning');
    return;
  }
  const reader = new FileReader();
  reader.onload = e => {
    switchTab('paste');
    document.getElementById('code-input').value = e.target.result;
    showToast(`✓ Fichier "${file.name}" chargé`);
    document.getElementById('upload-zone').querySelector('.upload-text').textContent =
      `✓ ${file.name} chargé`;
  };
  reader.readAsText(file);
}

// ── Analyse ────────────────────────────────────────────────────────
async function startAnalysis() {
  const code = document.getElementById('code-input').value.trim();
  if (!code) {
    showToast('⚠️ Collez du code ou chargez un fichier d\'abord', 'warning');
    return;
  }

  if (state.isAnalyzing) return;
  state.isAnalyzing = true;

  // UI loading
  const btn = document.getElementById('analyze-btn');
  const loadingBar = document.getElementById('loading-bar');
  const resultsPanel = document.getElementById('results-panel');

  btn.disabled = true;
  btn.innerHTML = `<span class="btn-spinner">⟳</span> Analyse en cours…`;
  loadingBar.classList.add('show');
  resultsPanel.innerHTML = renderLoadingState();

  try {
    // 1. Détection statique (synchrone, rapide)
    const raw = analyzeCode(code);
    const stats = getStats(raw);

    // 2. Affichage intermédiaire rapide
    renderResults(raw, stats, false);

    // 3. Enrichissement IA (asynchrone)
    if (raw.length > 0) {
      const enriched = await Promise.all(raw.map(r => enrichWithAI(r)));
      const summary  = await generateSummary(enriched);
      state.results  = enriched;
      state.summary  = summary;
      renderResults(enriched, stats, true, summary);
    } else {
      state.results = [];
      renderCleanResult();
    }

  } catch (err) {
    console.error(err);
    showToast('Erreur lors de l\'analyse. Vérifiez votre connexion.', 'error');
  } finally {
    state.isAnalyzing = false;
    btn.disabled = false;
    btn.innerHTML = `🔍 Analyser le code`;
    loadingBar.classList.remove('show');
  }
}

// ── Rendu des résultats ────────────────────────────────────────────
function renderLoadingState() {
  return `
    <div style="display:flex;flex-direction:column;gap:12px">
      ${[1,2,3].map(() => `
        <div style="background:var(--bg-0);border:1px solid var(--border);border-radius:12px;padding:16px;animation:pulse 1.5s infinite">
          <div style="width:60%;height:14px;background:var(--bg-3);border-radius:4px;margin-bottom:8px"></div>
          <div style="width:40%;height:12px;background:var(--bg-2);border-radius:4px"></div>
        </div>
      `).join('')}
      <style>@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}</style>
    </div>`;
}

function renderCleanResult() {
  document.getElementById('results-panel').innerHTML = `
    <div class="results-empty">
      <div class="empty-icon">🛡️</div>
      <div style="color:var(--safe);font-family:var(--font-display);font-size:18px;font-weight:700">Code propre !</div>
      <p>Aucune mauvaise pratique cryptographique détectée.</p>
      <span class="sev-pill safe" style="margin-top:8px">✓ Analyse terminée</span>
    </div>`;
}

function renderResults(results, stats, aiReady = false, summary = null) {
  const panel = document.getElementById('results-panel');

  let html = '';

  // Résumé IA global
  if (summary && aiReady) {
    const riskColor = {
      'Critique': 'var(--critical)',
      'Élevé': 'var(--major)',
      'Moyen': 'var(--minor)',
      'Faible': 'var(--safe)'
    }[summary.overallRisk] || 'var(--accent)';

    html += `
      <div style="background:var(--bg-0);border:1px solid var(--border);border-radius:14px;padding:18px;margin-bottom:16px">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;gap:12px;flex-wrap:wrap">
          <span style="font-family:var(--font-display);font-size:13px;font-weight:600;color:var(--text-secondary)">RAPPORT GLOBAL</span>
          <span style="color:${riskColor};font-family:var(--font-mono);font-size:12px;background:rgba(0,0,0,0.3);padding:4px 10px;border-radius:99px;border:1px solid ${riskColor}">
            Risque ${summary.overallRisk}
          </span>
        </div>
        <p style="font-size:13px;color:var(--text-secondary);line-height:1.6;margin-bottom:10px">${escHtml(summary.summary)}</p>
        <div style="display:flex;gap:16px;flex-wrap:wrap">
          <span style="font-size:12px;color:var(--text-muted)">⚡ Priorité : <span style="color:var(--text-primary)">${escHtml(summary.topPriority)}</span></span>
          <span style="font-size:12px;color:var(--text-muted)">⏱ Temps estimé : <span style="color:var(--text-primary)">${escHtml(summary.estimatedFixTime)}</span></span>
        </div>
      </div>`;
  }

  // Compteurs de sévérité
  html += `<div class="summary-bar">`;
  if (stats.critical) html += `<span class="sev-pill critical">● ${stats.critical} Critique${stats.critical > 1 ? 's' : ''}</span>`;
  if (stats.major)    html += `<span class="sev-pill major">● ${stats.major} Majeur${stats.major > 1 ? 's' : ''}</span>`;
  if (stats.minor)    html += `<span class="sev-pill minor">● ${stats.minor} Mineur${stats.minor > 1 ? 's' : ''}</span>`;
  if (aiReady)        html += `<span class="ai-badge" style="margin-left:auto">IA activée</span>`;
  html += `</div>`;

  // Cartes de résultats
  html += `<div class="results-list">`;
  for (const r of results) {
    html += renderResultCard(r, aiReady);
  }
  html += `</div>`;

  panel.innerHTML = html;

  // Attacher les événements d'expansion
  panel.querySelectorAll('.result-header').forEach(header => {
    header.addEventListener('click', () => {
      header.closest('.result-card').classList.toggle('expanded');
    });
  });
}

function renderResultCard(r, aiReady) {
  const sevLabel = { critical: 'Critique', major: 'Majeur', minor: 'Mineur' }[r.severity];
  const sevBg = {
    critical: 'var(--critical-dim)', major: 'var(--major-dim)', minor: 'var(--minor-dim)'
  }[r.severity];
  const sevColor = { critical: 'var(--critical)', major: 'var(--major)', minor: 'var(--minor)' }[r.severity];

  const aiStatus = r.aiEnriched 
    ? `<span class="ai-badge" style="font-size:9px; padding:2px 8px; vertical-align:middle">✦ LIVE AI</span>`
    : `<span style="font-size:9px; color:var(--major); background:var(--major-dim); border:1px solid rgba(255,140,0,0.2); padding:2px 8px; border-radius:99px; font-family:var(--font-mono)">⚠️ FALLBACK</span>`;

  const aiSection = aiReady && r.ai ? `
    <div class="result-section-title" style="display:flex; align-items:center; gap:8px">
      Analyse IA ${aiStatus}
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px">
      <div style="background:var(--bg-2);border-radius:8px;padding:10px">
        <div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px">Score de risque</div>
        <div style="font-family:var(--font-display);font-size:22px;font-weight:700;color:${sevColor}">${r.ai.riskScore}<span style="font-size:12px;color:var(--text-muted)">/10</span></div>
      </div>
      <div style="background:var(--bg-2);border-radius:8px;padding:10px">
        <div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px">Vecteur</div>
        <div style="font-size:12px;color:var(--text-secondary);line-height:1.4">${escHtml(r.ai.attackVector || '')}</div>
      </div>
    </div>
    <div style="background:rgba(255,69,96,0.06);border:1px solid rgba(255,69,96,0.15);border-radius:8px;padding:12px;margin-bottom:8px">
      <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px">IMPACT RÉEL</div>
      <div style="font-size:13px;color:var(--text-secondary)">${escHtml(r.ai.realWorldImpact || '')}</div>
    </div>
    ${r.ai.additionalContext ? `
      <div style="background:var(--accent-dim);border:1px solid rgba(0,212,255,0.15);border-radius:8px;padding:12px">
        <div style="font-size:11px;color:var(--accent);margin-bottom:4px">💡 CONSEIL ANDROID</div>
        <div style="font-size:13px;color:var(--text-secondary)">${escHtml(r.ai.additionalContext)}</div>
      </div>` : ''}
    ${r.ai.patchExplanation ? `
      <div style="margin-top:10px; padding: 10px; background: rgba(0,224,150,0.05); border-radius: 8px; border: 1px dashed var(--safe)">
        <div style="font-size:10px; color:var(--safe); text-transform:uppercase; margin-bottom:4px">Pourquoi ce correctif ?</div>
        <div style="font-size:12px; color:var(--text-secondary)">${escHtml(r.ai.patchExplanation)}</div>
      </div>` : ''}
  ` : '';

  return `
    <div class="result-card" id="card-${r.id}">
      <div class="result-header">
        <span class="sev-dot ${r.severity}"></span>
        <div class="result-info">
          <div class="result-title">${escHtml(r.title)}</div>
          <div class="result-meta">
            <span style="color:${sevColor}">${sevLabel}</span>
            <span>Ligne ${r.lineNumber}</span>
            <span>${escHtml(r.category)}</span>
            <span style="color:var(--text-muted)">${r.chapter}</span>
          </div>
        </div>
        <span class="result-arrow">▼</span>
      </div>
      <div class="result-body">
        <div class="result-section-title">Code détecté</div>
        <div class="result-code">${escHtml(r.snippet || r.codePattern)}</div>

        <div class="result-section-title">Explication</div>
        <div class="result-explanation">${escHtml(r.explanation)}</div>

        ${aiSection}

        <div class="result-section-title">Correctif recommandé</div>
        <div class="result-fix">${escHtml(r.fix)}</div>

        <div class="result-tags">
          ${(r.tags || []).map(t => `<span class="result-tag">${escHtml(t)}</span>`).join('')}
        </div>
      </div>
    </div>`;
}

// ── Toast ──────────────────────────────────────────────────────────
let toastTimeout;
function showToast(msg, type = 'info') {
  const toast = document.getElementById('toast');
  const colors = { info: 'var(--safe)', warning: 'var(--minor)', error: 'var(--critical)' };
  toast.style.borderLeftColor = colors[type] || colors.info;
  toast.textContent = msg;
  toast.classList.add('show');
  clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => toast.classList.remove('show'), 3500);
}

// ── Exemples ───────────────────────────────────────────────────────
function loadSample(lang) {
  const code = SAMPLE_CODES[lang];
  if (!code) return;
  document.getElementById('code-input').value = code;
  switchTab('paste');
  showToast(`✓ Exemple ${lang === 'java_bad' ? 'Java' : 'Kotlin'} chargé — prêt à analyser`);
}

// ── Copie de code ──────────────────────────────────────────────────
function copyCode(id) {
  const el = document.getElementById(id);
  if (!el) return;
  navigator.clipboard.writeText(el.textContent).then(() => showToast('✓ Copié dans le presse-papier'));
}

// ── Utilitaire XSS ────────────────────────────────────────────────
function escHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// ── Init ───────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  setupUpload();
  navigate('home');
});
