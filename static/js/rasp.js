/* RASP Bypass console: 5-stage workflow controller */
(function () {
  const $ = (id) => document.getElementById(id);

  const form = $('raspForm');
  const analyzeBtn = $('raspAnalyzeBtn');
  const feedback = $('raspFeedback');
  const empty = $('raspEmpty');
  const results = $('raspResults');
  const layerBadges = $('raspLayerBadges');
  const findingsEl = $('raspFindings');
  const scanMeta = $('raspScanMeta');
  const targetBadge = $('raspTargetBadge');

  const modeUpload = $('raspModeUpload');
  const modePackage = $('raspModePackage');
  const uploadMode = $('raspUploadMode');
  const packageMode = $('raspPackageMode');
  const pkgSelect = $('raspPackageSelect');
  const pkgSearch = $('raspPackageSearch');
  const refreshPkgs = $('raspRefreshPkgs');

  const engineOutput = $('raspEngineOutput');
  const engineMeta = $('raspEngineMeta');
  const engineLayers = $('raspEngineLayers');

  const buildBtn = $('raspBuildBtn');
  const autoSelect = $('raspAutoSelect');
  const coverageBox = $('raspCoverage');
  const coverageRows = $('raspCoverageRows');
  const bundleMeta = $('raspBundleMeta');
  const previewBundle = $('raspPreviewBundle');
  const sendRunner = $('raspSendRunner');

  const matchBtn = $('raspMatchBtn');
  const runBtn = $('raspRunBtn');
  const aiResult = $('raspAiResult');
  const aiEmpty = $('raspAiEmpty');
  const verdict = $('raspVerdict');
  const aiModel = $('raspAiModel');
  const aiSummary = $('raspAiSummary');
  const aiLayers = $('raspAiLayers');
  const gapHooks = $('raspGapHooks');

  const previewModalEl = $('raspPreviewModal');
  const previewTitle = $('raspPreviewTitle');
  const previewBody = $('raspPreviewBody');

  let allPackages = [];
  let state = {
    analysisId: null,
    target: null,
    layers: [],
    findings: {},
    scripts: {},
    selected: [],
    coverage: [],
    ai: null,
    gap: null,
  };

  /* ---------------- shared UI helpers ---------------- */
  function showFeedback(msg, kind) {
    feedback.className = `alert py-2 px-3 mb-0 small alert-${kind || 'info'}`;
    feedback.textContent = msg;
    feedback.classList.remove('d-none');
  }
  function clearFeedback() { feedback.classList.add('d-none'); }

  function setStep(n) {
    document.querySelectorAll('#raspStepper [data-step]').forEach((el) => {
      const step = Number(el.dataset.step);
      el.className = step < n ? 'badge text-bg-success'
        : step === n ? 'badge text-bg-primary'
        : 'badge text-bg-secondary';
    });
  }

  function logTo(pre, line) {
    pre.textContent += (pre.textContent && !/^Pilih engine/.test(pre.textContent) ? '\n' : '') + line;
    pre.scrollTop = pre.scrollHeight;
  }

  function jsonFetch(url, opts) {
    return fetch(url, opts).then((r) => r.json().then((d) => ({ ok: r.ok, data: d })));
  }

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
  }

  /* ---------------- step 1: target ---------------- */
  modeUpload.addEventListener('change', () => {
    uploadMode.style.display = 'block';
    packageMode.style.display = 'none';
  });
  modePackage.addEventListener('change', () => {
    uploadMode.style.display = 'none';
    packageMode.style.display = 'block';
    loadPackages();
  });

  function renderPackages(filter) {
    const q = (filter || '').toLowerCase();
    const list = q ? allPackages.filter((p) => p.toLowerCase().includes(q)) : allPackages;
    pkgSelect.innerHTML = '';
    if (!list.length) {
      pkgSelect.innerHTML = '<option value="" disabled>No packages found</option>';
      return;
    }
    list.forEach((p) => {
      const opt = document.createElement('option');
      opt.value = p;
      opt.textContent = p;
      pkgSelect.appendChild(opt);
    });
  }

  function loadPackages() {
    pkgSelect.innerHTML = '<option value="" disabled>Loading packages...</option>';
    jsonFetch('/rasp/packages').then(({ data }) => {
      allPackages = data.packages || [];
      renderPackages(pkgSearch.value);
      if (!data.success) showFeedback(data.error || 'No packages found.', 'warning');
      else clearFeedback();
    }).catch((err) => {
      pkgSelect.innerHTML = '<option value="" disabled>Error loading packages</option>';
      showFeedback('Error loading packages: ' + err.message, 'danger');
    });
  }
  pkgSearch.addEventListener('input', () => renderPackages(pkgSearch.value));
  refreshPkgs.addEventListener('click', loadPackages);

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const body = new FormData();
    if (modePackage.checked) {
      if (!pkgSelect.value) { showFeedback('Pilih package dulu.', 'danger'); return; }
      body.append('package_name', pkgSelect.value);
    } else {
      const fileInput = $('raspApkFile');
      if (!fileInput.files.length) { showFeedback('Pilih file APK dulu.', 'danger'); return; }
      body.append('apkFile', fileInput.files[0]);
    }
    if ($('raspVerbose').checked) body.append('verbose', 'true');
    body.append('abi', $('raspAbi').value);

    analyzeBtn.disabled = true;
    analyzeBtn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Scanning...';
    showFeedback('Mengambil APK dan memindai layer RASP...', 'info');
    setStep(2);

    jsonFetch('/rasp/analyze', { method: 'POST', body })
      .then(({ data }) => {
        if (!data.success) {
          showFeedback(data.error || 'Scan failed.', 'danger');
          setStep(1);
          return;
        }
        clearFeedback();
        state = {
          analysisId: data.analysis_id,
          target: data.target,
          layers: data.detected_layers || [],
          findings: data.findings || {},
          scripts: {},
          selected: [],
          coverage: [],
          ai: null,
          gap: null,
        };
        renderScan(data);
        resetDownstream();
        autoPickScripts();
      })
      .catch((err) => { showFeedback('Request failed: ' + err.message, 'danger'); setStep(1); })
      .finally(() => {
        analyzeBtn.disabled = false;
        analyzeBtn.innerHTML = '<i class="bi bi-shield-check"></i> Scan Layer RASP';
      });
  });

  /* ---------------- step 2: findings ---------------- */
  function renderScan(data) {
    empty.classList.add('d-none');
    results.classList.remove('d-none');
    targetBadge.textContent = data.target;
    targetBadge.className = 'badge text-bg-primary';
    layerBadges.innerHTML = '';
    findingsEl.innerHTML = '';

    const layers = data.detected_layers || [];
    if (!layers.length) {
      layerBadges.innerHTML = '<span class="badge text-bg-success">Tidak ada indikator RASP</span>';
    }
    layers.forEach((layer) => {
      const b = document.createElement('span');
      b.className = 'badge text-bg-warning';
      b.textContent = layer;
      layerBadges.appendChild(b);
    });
    scanMeta.textContent =
      `${data.decoded_classes || 0} smali classes · ${(data.native_libs || []).length} native lib(s) (${$('raspAbi').value})`;

    Object.entries(data.findings || {}).forEach(([layer, info]) => {
      const card = document.createElement('div');
      card.className = 'border rounded p-2 small';
      const ev = (info.evidence || []).slice(0, 8).map((e) =>
        `<div class="mt-1"><span class="badge text-bg-dark font-monospace fw-normal">${esc(e.indicator)}</span>
         <code class="ms-1">${esc(e.class)}:${esc(e.line)}</code>
         <div class="text-muted font-monospace" style="word-break:break-all;">${esc(e.snippet)}</div></div>`
      ).join('');
      card.innerHTML = `
        <div class="d-flex justify-content-between">
          <strong>${esc(layer)}</strong>
          <span class="badge text-bg-secondary">${info.count} hit</span>
        </div>
        <div class="text-muted mt-1">${esc((info.indicators || []).join(', '))}</div>
        ${ev}
      `;
      findingsEl.appendChild(card);
    });
  }

  $('raspCopyReport').addEventListener('click', () => {
    if (!state.analysisId) return;
    const lines = [`RASP report: ${state.target}`];
    Object.entries(state.findings).forEach(([layer, info]) => {
      lines.push(`${layer}: ${info.count} hit [${(info.indicators || []).join(', ')}]`);
      (info.evidence || []).slice(0, 5).forEach((e) => lines.push(`  - ${e.class}:${e.line} (${e.indicator})`));
    });
    navigator.clipboard.writeText(lines.join('\n'));
  });

  /* ---------------- step 3: native analysis ---------------- */
  document.querySelectorAll('.rasp-engine-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!state.analysisId) { showFeedback('Scan aplikasi dulu.', 'warning'); return; }
      const engine = btn.dataset.engine;
      engineOutput.textContent = `Running ${engine} analysis...`;
      engineLayers.innerHTML = '';
      jsonFetch(`/rasp/analyze/${state.analysisId}/native`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ engine, abi: $('raspAbi').value }),
      }).then(({ data }) => {
        if (!data.success) {
          logTo(engineOutput, '[error] ' + (data.error || 'analysis failed'));
          return;
        }
        renderEngine(data, engine);
        setStep(4);
      }).catch((err) => logTo(engineOutput, '[error] ' + err.message));
    });
  });

  function renderEngine(data, engine) {
    engineOutput.textContent = '';
    logTo(engineOutput, `$ engine: ${engine} (${data.abi || '-'})`);
    logTo(engineOutput, `libraries: ${(data.libraries || []).join(', ') || '(none)'}`);
    if (data.available === false) logTo(engineOutput, '[warn] engine not available on this host');
    (data.notes || []).forEach((n) => logTo(engineOutput, '[note] ' + n));

    const libs = data.libraries || [];
    (data.rea && data.rea.libraries ? data.rea.libraries : []).forEach((l) => {
      logTo(engineOutput, `[rea] ${l.library}: ${(l.strings || []).length} RASP strings${l.error ? ' | ' + l.error : ''}`);
    });
    (data.ghidra && data.ghidra.functions ? data.ghidra.functions : []).forEach((f) => {
      logTo(engineOutput, '[ghidra] fn ' + f);
    });
    (data.ghidra && data.ghidra.strings ? data.ghidra.strings : []).slice(0, 25).forEach((s) => {
      logTo(engineOutput, '[ghidra] str ' + s);
    });

    engineLayers.innerHTML = '';
    const layers = data.layers || {};
    const keys = Object.keys(layers);
    if (!keys.length) {
      engineLayers.innerHTML = '<span class="badge text-bg-success">Tidak ada indikator native yang cocok</span>';
      return;
    }
    keys.forEach((layer) => {
      const b = document.createElement('span');
      b.className = 'badge text-bg-info';
      b.textContent = `${layer} (${(layers[layer].indicators || []).length})`;
      b.title = (layers[layer].indicators || []).join(', ');
      engineLayers.appendChild(b);
      logTo(engineOutput, `[layer] ${layer}: ${(layers[layer].indicators || []).join(', ')}`);
    });
  }

  /* ---------------- step 4: bypass build ---------------- */
  function selectedScripts() {
    return Array.from(document.querySelectorAll('.rasp-script-check:checked')).map((c) => c.value);
  }

  function autoPickScripts() {
    const layers = state.layers || [];
    const rec = new Set();
    layers.forEach((layer) => {
      (state.scripts[layer] || []).forEach((s) => rec.add(s));
    });
    // fall back to universal script
    if (!rec.size) rec.add('rasp-bypass.js');
    document.querySelectorAll('.rasp-script-check').forEach((c) => { c.checked = rec.has(c.value); });
    // reflect layers -> recommended mapping
    document.querySelectorAll('.rasp-script-check').forEach((c) => {
      const label = c.closest('label');
      if (!label) return;
      const hit = layers.includes(c.dataset.layer);
      label.classList.toggle('btn-primary', c.checked);
      label.classList.toggle('btn-outline-secondary', !c.checked);
      if (hit) label.title = 'Layer terdeteksi';
    });
  }

  document.querySelectorAll('.rasp-script-check').forEach((c) => {
    c.addEventListener('change', () => {
      const label = c.closest('label');
      if (label) {
        label.classList.toggle('btn-primary', c.checked);
        label.classList.toggle('btn-outline-secondary', !c.checked);
      }
    });
  });

  autoSelect.addEventListener('click', () => { autoPickScripts(); });

  buildBtn.addEventListener('click', () => {
    if (!state.analysisId) { showFeedback('Scan aplikasi dulu.', 'warning'); return; }
    const scripts = selectedScripts();
    if (!scripts.length) { showFeedback('Pilih minimal satu script.', 'warning'); return; }
    bundleMeta.textContent = 'Building...';
    jsonFetch(`/rasp/analyze/${state.analysisId}/bypass`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scripts }),
    }).then(({ data }) => {
      if (!data.success) { bundleMeta.textContent = data.error || 'Build failed'; return; }
      state.selected = data.scripts || [];
      state.coverage = data.coverage || [];
      bundleMeta.textContent = `${data.bundle_name} · ${(data.size / 1024).toFixed(1)} KB · ${data.scripts.length} script`;
      previewBundle.classList.remove('d-none');
      sendRunner.classList.remove('d-none');
      renderCoverage();
      setStep(5);
    }).catch((err) => { bundleMeta.textContent = 'Error: ' + err.message; });
  });

  function renderCoverage() {
    if (!state.coverage.length) return;
    coverageBox.classList.remove('d-none');
    coverageRows.innerHTML = '';
    state.coverage.forEach((c) => {
      const cls = c.status === 'covered' ? 'text-bg-success' : c.status === 'partial' ? 'text-bg-warning' : 'text-bg-danger';
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="small">${esc(c.layer)}</td>
        <td><span class="badge ${cls}">${esc(c.status)}</span></td>
        <td class="small">${esc((c.scripts || []).join(', ') || '-')}</td>
        <td class="small">${c.hits || 0}</td>`;
      coverageRows.appendChild(tr);
    });
  }

  previewBundle.addEventListener('click', () => openArtifact('bundle'));

  function openArtifact(which) {
    if (!state.analysisId) return;
    jsonFetch(`/rasp/analyze/${state.analysisId}/file?which=${which}`).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Cannot read artifact', 'danger'); return; }
      previewTitle.textContent = data.name;
      previewBody.textContent = data.content;
      bootstrap.Modal.getOrCreateInstance(previewModalEl).show();
    });
  }

  sendRunner.addEventListener('click', () => {
    if (!state.analysisId) return;
    jsonFetch(`/rasp/analyze/${state.analysisId}/file?which=bundle`).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Cannot read artifact', 'danger'); return; }
      try {
        localStorage.setItem('fsr.pendingScript', JSON.stringify({ name: data.name, content: data.content }));
        window.open('/', '_blank');
      } catch (err) { showFeedback('Failed: ' + err.message, 'danger'); }
    });
  });

  /* ---------------- step 5: AI match + run ---------------- */
  matchBtn.addEventListener('click', () => {
    if (!state.analysisId) { showFeedback('Scan aplikasi dulu.', 'warning'); return; }
    const scripts = state.selected.length ? state.selected : selectedScripts();
    if (!scripts.length) { showFeedback('Build bypass dulu.', 'warning'); return; }
    matchBtn.disabled = true;
    matchBtn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
    aiEmpty.textContent = 'AI sedang mencocokkan layer dengan hook...';
    jsonFetch(`/rasp/analyze/${state.analysisId}/match`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scripts }),
    }).then(({ data }) => {
      if (!data.success) {
        aiEmpty.textContent = 'AI match gagal: ' + (data.error || 'unknown');
        if (data.coverage) { state.coverage = data.coverage; renderCoverage(); }
        return;
      }
      state.ai = data.ai;
      state.gap = data.gap_script;
      renderAi(data);
    }).catch((err) => { aiEmpty.textContent = 'Error: ' + err.message; })
      .finally(() => {
        matchBtn.disabled = false;
        matchBtn.innerHTML = '<i class="bi bi-stars"></i> AI Match';
      });
  });

  function renderAi(data) {
    aiEmpty.classList.add('d-none');
    aiResult.classList.remove('d-none');
    const ai = data.ai || {};
    const v = (ai.verdict || 'unknown').toLowerCase();
    verdict.textContent = v;
    verdict.className = 'badge ' + (v === 'complete' ? 'text-bg-success' : v === 'partial' ? 'text-bg-warning' : 'text-bg-danger');
    aiModel.textContent = [ai.provider, ai.model].filter(Boolean).join(' / ');
    aiSummary.textContent = ai.summary || '';

    aiLayers.innerHTML = '';
    (ai.layers || []).forEach((l) => {
      const cls = l.status === 'covered' ? 'text-bg-success' : l.status === 'partial' ? 'text-bg-warning' : 'text-bg-danger';
      const row = document.createElement('div');
      row.className = 'border rounded p-2 small';
      row.innerHTML = `<div class="d-flex justify-content-between">
          <strong>${esc(l.layer)}</strong>
          <span class="badge ${cls}">${esc(l.status)}</span>
        </div>
        <div class="text-muted">${esc(l.why || '')}</div>
        ${l.gap ? `<div class="mt-1 text-warning"><i class="bi bi-exclamation-triangle"></i> ${esc(l.gap)}</div>` : ''}
        <div class="mt-1 text-muted">scripts: ${esc((l.scripts || []).join(', ') || '-')} · hits: ${l.detected_hits || 0}</div>`;
      aiLayers.appendChild(row);
    });

    gapHooks.innerHTML = '';
    const hooks = ai.missing_hooks || [];
    if (hooks.length) {
      const box = document.createElement('div');
      box.className = 'alert alert-warning py-2 px-3 mb-0 small';
      box.innerHTML = `<strong>${hooks.length} gap hook dari AI</strong>`;
      if (data.gap_script) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm btn-outline-dark py-0 px-2 ms-2';
        btn.innerHTML = '<i class="bi bi-eye"></i> Preview gap script';
        btn.addEventListener('click', () => openArtifact('gap'));
        box.appendChild(btn);
      }
      gapHooks.appendChild(box);
      hooks.forEach((h) => {
        const item = document.createElement('div');
        item.className = 'border rounded p-2 small mt-1';
        item.innerHTML = `<code>${esc(h.target)}</code>
          <div class="text-muted">${esc(h.reason || '')}</div>`;
        gapHooks.appendChild(item);
      });
    }
    // refresh deterministic matrix too
    if (data.coverage) { state.coverage = data.coverage; renderCoverage(); }
  }

  runBtn.addEventListener('click', () => {
    if (!state.analysisId) { showFeedback('Scan aplikasi dulu.', 'warning'); return; }
    if (!state.selected.length) { showFeedback('Build bypass dulu.', 'warning'); return; }
    const pkg = state.target || (modePackage.checked ? pkgSelect.value : '');
    if (!pkg) { showFeedback('Target package tidak diketahui.', 'danger'); return; }
    runBtn.disabled = true;
    jsonFetch(`/rasp/analyze/${state.analysisId}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: pkg, include_gaps: true }),
    }).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Run failed', 'danger'); return; }
      showFeedback(`Frida dijalankan pada ${data.package}. Lihat console di Script Runner.`, 'success');
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'))
      .finally(() => { runBtn.disabled = false; });
  });

  /* ---------------- init ---------------- */
  setStep(1);
})();
