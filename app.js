/*!
 * AI Scam Shield - user interface.
 * MIT License (c) 2026 Youssef Yacoup
 */
(function () {
  'use strict';

  const Engine = window.ScamEngine;
  const AI = window.ScamAI;
  const $ = (id) => document.getElementById(id);
  const els = {
    input: $('input'), analyze: $('analyze'), clear: $('clear'), count: $('count'), error: $('input-error'),
    result: $('result'), gauge: $('gauge'), score: $('score'), verdict: $('verdict'), scamType: $('scam-type'),
    engineLine: $('engine-line'), explanation: $('explanation'), flags: $('flags'), highlight: $('highlight'),
    advice: $('advice'), copy: $('copy'), copyMsg: $('copy-msg'), status: $('ai-status'),
    apiKey: $('api-key'), model: $('model'), saveKey: $('save-key'), forgetKey: $('forget-key'), keyMsg: $('key-msg')
  };
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const state = { apiKey: '', model: AI.DEFAULT_MODEL, busy: false, report: '', runId: 0 };

  const store = {
    get(k) { try { return sessionStorage.getItem(k) || ''; } catch (e) { return ''; } },
    set(k, v) { try { if (v) sessionStorage.setItem(k, v); else sessionStorage.removeItem(k); } catch (e) { /* storage blocked */ } }
  };
  state.apiKey = store.get('ass.key');
  state.model = store.get('ass.model') || AI.DEFAULT_MODEL;
  els.model.value = state.model;

  function updateCount() { els.count.textContent = els.input.value.length + ' / ' + Engine.MAX_INPUT; }

  async function refreshStatus() {
    let text = 'Engine: explainable rules (on-device)';
    let mode = 'rules';
    if (state.apiKey) {
      text = 'AI: Gemini API · ' + state.model;
      mode = 'cloud';
    } else {
      const s = await AI.onDeviceStatus();
      if (s === 'available') { text = 'AI: Gemini Nano (on-device)'; mode = 'nano'; }
      else if (s === 'downloadable' || s === 'downloading') text = 'Rules engine · Gemini Nano can be enabled in Chrome';
    }
    els.status.textContent = text;
    els.status.dataset.mode = mode;
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function renderHighlight(text, ranges) {
    const frag = document.createDocumentFragment();
    let pos = 0;
    ranges.forEach((r) => {
      if (r.start > pos) frag.appendChild(document.createTextNode(text.slice(pos, r.start)));
      const mark = el('mark', 'lvl-' + r.level, text.slice(r.start, r.end));
      mark.title = r.labels.join(' · ');
      frag.appendChild(mark);
      pos = r.end;
    });
    if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
    els.highlight.replaceChildren(frag);
  }

  function renderFlags(rules, ai) {
    const list = [];
    const seen = new Set();
    const push = (title, why, evidence, tag, positive) => {
      const key = title.toLowerCase().slice(0, 48);
      if (seen.has(key)) return;
      seen.add(key);
      list.push({ title, why, evidence, tag, positive });
    };
    rules.signals.forEach((s) => {
      const strength = s.link ? s.rank || 0 : s.weight;
      if (strength > 0) push(s.label, s.why, s.evidence, s.link ? 'Link' : 'Rules', false);
      else if (s.id === 'url_official' || s.id === 'safety_advice') push(s.label, s.why, s.evidence, 'Good sign', true);
    });
    if (ai) ai.red_flags.forEach((f) => push(f.flag, '', f.evidence ? [f.evidence] : [], 'Gemini', false));
    const items = list.slice(0, 12).map((f) => {
      const li = el('li', f.positive ? 'flag good' : 'flag');
      const head = el('div', 'flag-head');
      head.appendChild(el('span', 'tag', f.tag));
      head.appendChild(el('strong', null, f.title));
      li.appendChild(head);
      if (f.why) li.appendChild(el('p', 'why', f.why));
      if (f.evidence && f.evidence.length) li.appendChild(el('p', 'evidence', '“' + f.evidence.slice(0, 2).join('”, “') + '”'));
      return li;
    });
    if (!items.length) items.push(el('li', 'flag good', 'No red flags found.'));
    els.flags.replaceChildren.apply(els.flags, items);
  }

  function render(rules, ai, engineLabel, note) {
    const score = ai ? Math.round(ai.risk_score * 0.6 + rules.score * 0.4) : rules.score;
    const verdict = Engine.verdictFor(score);
    els.result.hidden = false;
    els.result.dataset.level = verdict.level;
    els.score.textContent = String(score);
    els.gauge.style.setProperty('--p', String(score));
    els.gauge.setAttribute('aria-label', 'Risk score ' + score + ' out of 100: ' + verdict.headline);
    els.verdict.textContent = verdict.headline;
    const type = score >= 20 ? (ai && ai.scam_type ? ai.scam_type : rules.categoryLabel) : 'No strong scam pattern';
    els.scamType.textContent = score >= 20 ? 'Likely type: ' + type : type;
    els.engineLine.textContent = ai
      ? engineLabel + ': ' + ai.risk_score + '/100 · Rules engine: ' + rules.score + '/100 · combined'
      : 'Rules engine (on-device): ' + rules.score + '/100' + (note ? ' · ' + note : '');
    els.explanation.textContent = ai && ai.explanation ? ai.explanation : rules.summary;
    renderFlags(rules, ai);
    renderHighlight(rules.text, rules.highlights);

    const advice = [];
    const seen = new Set();
    (ai ? ai.advice : []).concat(rules.advice).forEach((a) => {
      const k = a.toLowerCase().slice(0, 40);
      if (!seen.has(k)) { seen.add(k); advice.push(a); }
    });
    els.advice.replaceChildren.apply(els.advice, advice.slice(0, 7).map((a) => el('li', null, a)));

    state.report = [
      'AI Scam Shield report',
      'Risk: ' + score + '/100 (' + verdict.headline + ')' + (score >= 20 ? ' · ' + type : ''),
      '',
      'Why: ' + els.explanation.textContent,
      '',
      'Red flags:',
      Array.from(els.flags.querySelectorAll('.flag:not(.good) strong')).map((n) => '- ' + n.textContent).join('\n') || '- none',
      '',
      'What to do:',
      advice.slice(0, 7).map((a, i) => (i + 1) + '. ' + a).join('\n'),
      '',
      'Checked with AI Scam Shield: https://youssef123ya.github.io/ai-scam-shield/'
    ].join('\n');
  }

  function setBusy(busy) {
    state.busy = busy;
    els.analyze.disabled = busy;
    els.analyze.textContent = busy ? 'Analyzing…' : 'Analyze risk';
    els.result.setAttribute('aria-busy', busy ? 'true' : 'false');
  }

  async function run() {
    const text = els.input.value;
    if (!text.trim()) {
      els.error.textContent = 'Paste a message, e-mail or link to check.';
      els.input.focus();
      return;
    }
    if (state.busy) return;
    els.error.textContent = '';
    els.copyMsg.textContent = '';
    const runId = ++state.runId;
    setBusy(true);
    const rules = Engine.analyze(text);
    render(rules, null, '', state.apiKey ? 'asking Gemini…' : 'checking for Gemini…');
    els.result.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'start' });
    try {
      const out = await AI.analyze(rules.text, rules, { apiKey: state.apiKey, model: state.model });
      if (runId !== state.runId) return;
      if (out && out.result) render(rules, out.result, out.engine);
      else render(rules, null, '', 'add a Gemini key below for an AI second opinion');
    } catch (err) {
      if (runId !== state.runId) return;
      const msg = err && err.message ? String(err.message).slice(0, 120) : 'error';
      render(rules, null, '', 'Gemini unavailable (' + msg + ')');
    } finally {
      if (runId === state.runId) setBusy(false);
    }
  }

  async function copyReport() {
    if (!state.report) return;
    try {
      await navigator.clipboard.writeText(state.report);
      els.copyMsg.textContent = 'Report copied.';
    } catch (e) {
      els.copyMsg.textContent = 'Copy blocked by the browser. Select the text manually.';
    }
  }

  els.analyze.addEventListener('click', run);
  els.clear.addEventListener('click', () => {
    els.input.value = '';
    els.result.hidden = true;
    els.error.textContent = '';
    updateCount();
    els.input.focus();
  });
  els.input.addEventListener('input', updateCount);
  els.input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); }
  });
  document.querySelectorAll('[data-sample]').forEach((b) => {
    b.addEventListener('click', () => {
      els.input.value = Engine.SAMPLES[b.dataset.sample] || '';
      updateCount();
      run();
    });
  });
  els.copy.addEventListener('click', copyReport);
  els.saveKey.addEventListener('click', () => {
    const key = els.apiKey.value.trim();
    const model = els.model.value.trim() || AI.DEFAULT_MODEL;
    if (!key) { els.keyMsg.textContent = 'Paste a key first.'; els.apiKey.focus(); return; }
    state.apiKey = key;
    state.model = model;
    store.set('ass.key', key);
    store.set('ass.model', model);
    els.apiKey.value = '';
    els.keyMsg.textContent = 'Gemini API enabled for this tab.';
    refreshStatus();
  });
  els.forgetKey.addEventListener('click', () => {
    state.apiKey = '';
    store.set('ass.key', '');
    els.apiKey.value = '';
    els.keyMsg.textContent = 'Key removed.';
    refreshStatus();
  });

  updateCount();
  refreshStatus();
})();
