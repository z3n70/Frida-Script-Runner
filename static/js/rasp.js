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
  const hookPlanBox = $('raspHookPlan');
  const previewDynamic = $('raspPreviewDynamic');
  const trafficPanel = $('raspTrafficPanel');
  const trafficRows = $('raspTrafficRows');
  const trafficBadge = $('raspTrafficBadge');
  const trafficMeta = $('raspTrafficMeta');
  const trafficInfo = $('raspTrafficInfo');
  const trafficStartBtn = $('raspTrafficStartBtn');
  const trafficStopBtn = $('raspTrafficStopBtn');
  let trafficTimer = null;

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
    package: null,
    layers: [],
    weakLayers: [],
    findings: {},
    scripts: {},
    selected: [],
    coverage: [],
    ai: null,
    gap: null,
    hookPlan: null,
    deep: null,
    step: 1,
  };

  /* ---------------- shared UI helpers ---------------- */
  function showFeedback(msg, kind) {
    feedback.className = `alert py-2 px-3 mb-0 small alert-${kind || 'info'}`;
    feedback.textContent = msg;
    feedback.classList.remove('d-none');
  }
  function clearFeedback() { feedback.classList.add('d-none'); }

  const STEP_HINTS = {
    1: 'Step 1 dari 5 · pilih target',
    2: 'Step 2 dari 5 · deteksi layer RASP & SSL',
    3: 'Step 3 dari 5 · analisis dalam (REA/Craft/MCP)',
    4: 'Step 4 dari 5 · build bypass bundle',
    5: 'Step 5 dari 5 · verifikasi gate + traffic',
  };

  function setStep(n) {
    const step = Math.max(1, Math.min(5, Number(n) || 1));
    state.step = step;
    document.querySelectorAll('#raspStepper [data-step]').forEach((el) => {
      const s = Number(el.dataset.step);
      el.classList.toggle('is-active', s === step);
      el.classList.toggle('is-done', s < step);
      el.setAttribute('aria-selected', s === step ? 'true' : 'false');
    });
    document.querySelectorAll('.rasp-panel[data-step-panel]').forEach((panel) => {
      panel.classList.toggle('is-active', Number(panel.dataset.stepPanel) === step);
    });
    const prevBtn = $('raspPrevBtn');
    const nextBtn = $('raspNextBtn');
    if (prevBtn) prevBtn.disabled = step <= 1;
    if (nextBtn) nextBtn.classList.toggle('d-none', step >= 5);
    const hint = $('raspStepHint');
    if (hint) hint.textContent = STEP_HINTS[step] || '';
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

  function renderDeep(deep) {
    const box = $('raspDeepSummary');
    if (!box) return;
    if (!deep || typeof deep !== 'object') {
      box.classList.add('d-none');
      box.innerHTML = '';
      return;
    }
    state.deep = deep;
    box.classList.remove('d-none');
    const ssl = deep.ssl || {};
    const dex = deep.dex || {};
    const manifest = deep.manifest || {};
    const runtime = deep.runtime || {};
    const targets = deep.targets || [];
    const nsc = deep.network_security_config || {};
    const engines = deep.engines || [];
    const dp = deep.dexprotector || {};
    const escList = (arr, cls) => (arr || []).slice(0, 8).map((x) => `<span class="badge ${cls || 'text-bg-dark'} font-monospace fw-normal">${esc(x)}</span>`).join('') || '<span class="text-muted">-</span>';

    const rt = [];
    if (runtime.flutter) rt.push('<span class="badge text-bg-info">Flutter</span>');
    if (runtime.react_native) rt.push('<span class="badge text-bg-info">React Native</span>');
    if (manifest.package) rt.push(`<span class="text-muted">pkg</span> <code>${esc(manifest.package)}</code>`);
    if (manifest.debuggable) rt.push('<span class="badge text-bg-warning">debuggable</span>');
    if (!rt.length) rt.push('<span class="text-muted">-</span>');

    const sslBits = [];
    sslBits.push(ssl.detected
      ? `<span class="badge text-bg-warning">SSL Pinning terdeteksi</span>`
      : '<span class="badge text-bg-secondary">SSL tidak terdeteksi</span>');
    (ssl.indicators || []).slice(0, 6).forEach((i) => sslBits.push(`<span class="badge text-bg-dark fw-normal">${esc(i)}</span>`));
    if (ssl.pins && ssl.pins.length) sslBits.push(`<div class="small mt-1"><strong>${ssl.pins.length}</strong> pin-set · ${(ssl.pinned_domains || []).slice(0, 4).map(esc).join(', ')}</div>`);
    if (ssl.flutter) sslBits.push('<div class="small mt-1">Flutter native TLS (libflutter.so)</div>');
    if (ssl.okhttp) sslBits.push('<div class="small">OkHttp CertificatePinner</div>');
    if (ssl.trustkit) sslBits.push('<div class="small">TrustKit</div>');
    if (ssl.custom_trustmanager) sslBits.push('<div class="small">Custom TrustManager</div>');
    if (ssl.hostname_verifier) sslBits.push('<div class="small">HostnameVerifier</div>');
    if (ssl.cleartext != null) sslBits.push(`<div class="small">cleartext: <code>${esc(String(ssl.cleartext))}</code></div>`);

    const nscBits = escList(nsc.pinned_domains && nsc.pinned_domains.length ? nsc.pinned_domains : [], 'text-bg-dark')
      + (nsc.files && nsc.files.length ? `<div class="small text-muted mt-1">${esc(nsc.files.join(', '))}</div>` : '');

    const dexBits = `<div class="small">${(dex.files || []).length} DEX · ${esc(String(dex.strings_scanned || 0))} strings · ${esc(String(dex.hits_count || 0))} indikator</div>`
      + ((dex.hits || []).length
        ? `<div class="rasp-deep-list mt-1">${(dex.hits || []).slice(0, 8).map((h) => `<span class="badge text-bg-dark fw-normal" title="${esc((h.examples || []).join(' | '))}">${esc(h.layer)}: ${esc((h.indicators || []).join(', '))}</span>`).join('')}</div>`
        : '');

    const targetHtml = targets.length
      ? `<div class="rasp-deep-targets">${targets.slice(0, 24).map((t) => `<div><code>${esc(t[0])}.${esc(t[1])}()</code> <span class="badge text-bg-secondary fw-normal">${esc(t[2])}</span> <span class="badge text-bg-dark fw-normal">${esc(t[3])}</span></div>`).join('')}</div>`
      : '<div class="small text-muted">Belum ada target method terkonfirmasi (class/method tidak match atau obfuscated).</div>';

    const notes = (deep.notes || []).slice(0, 8)
      .map((n) => `<div class="small text-muted">• ${esc(n)}</div>`).join('');

    const dpHtml = (dp.detected || dp.ran) ? `
      <div class="rasp-deep-card">
        <div class="rasp-deep-card-title"><i class="bi bi-box-seam"></i> DexProtector</div>
        <div class="rasp-deep-list">
          ${dp.detected ? '<span class="badge text-bg-warning">terdeteksi</span>' : '<span class="badge text-bg-secondary">tidak terdeteksi</span>'}
          ${dp.ran ? (dp.ok ? '<span class="badge text-bg-success">unpacked</span>' : '<span class="badge text-bg-danger">unpack gagal</span>')
            : (dp.detected ? '<span class="badge text-bg-secondary">belum di-unpack</span>' : '')}
          ${dp.key_source ? `<span class="small text-muted">key ${esc(dp.key_source)}</span>` : ''}
        </div>
        ${(dp.markers || []).length ? `<div class="small text-muted mt-1">marker: ${esc((dp.markers || []).slice(0, 4).join(', '))}</div>` : ''}
        ${(dp.decrypted_dex || []).length ? `<div class="small mt-1">${dp.decrypted_dex.length} decrypted DEX · ${esc(String(dp.resolved_strings_total || 0))} string</div>` : ''}
        ${(dp.strings_samples || []).length ? `<div class="rasp-deep-list mt-1">${(dp.strings_samples || []).slice(0, 5).map((x) => `<span class="badge text-bg-dark fw-normal">${esc(x)}</span>`).join('')}</div>` : ''}
        ${dp.error ? `<div class="small text-danger mt-1">${esc(dp.error)}</div>` : ''}
      </div>` : '';

    box.innerHTML = `
      <div class="rasp-deep-head">
        <i class="bi bi-diagram-3"></i> Deep analysis
        <span class="badge text-bg-success fw-normal">${esc((engines || []).join(' + ') || 'none')}</span>
        ${deep.elapsed_ms ? `<small class="text-muted">${esc((deep.elapsed_ms / 1000).toFixed(1))}s</small>` : ''}
        ${targets.length ? `<span class="badge text-bg-info fw-normal ms-auto">${targets.length} hook target</span>` : ''}
      </div>
      <div class="rasp-deep-grid">
        <div class="rasp-deep-card">
          <div class="rasp-deep-card-title"><i class="bi bi-cpu"></i> Runtime &amp; manifest</div>
          <div class="rasp-deep-list">${rt.join(' ')}</div>
        </div>
        <div class="rasp-deep-card">
          <div class="rasp-deep-card-title"><i class="bi bi-shield-lock"></i> SSL Pinning</div>
          <div class="rasp-deep-list">${sslBits.join(' ')}</div>
        </div>
        <div class="rasp-deep-card">
          <div class="rasp-deep-card-title"><i class="bi bi-hdd-network"></i> Network security config</div>
          <div class="rasp-deep-list">${nscBits}</div>
        </div>
        <div class="rasp-deep-card">
          <div class="rasp-deep-card-title"><i class="bi bi-file-binary"></i> REA DEX scan</div>
          ${dexBits}
        </div>
        ${dpHtml}
      </div>
      <div class="rasp-deep-card">
        <div class="rasp-deep-card-title"><i class="bi bi-crosshair"></i> Confirmed hook targets</div>
        ${targetHtml}
      </div>
      ${notes ? `<div class="rasp-deep-card"><div class="rasp-deep-card-title"><i class="bi bi-info-circle"></i> Notes</div>${notes}</div>` : ''}`;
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
    if ($('raspUseMcp') && $('raspUseMcp').checked) body.append('use_mcp', 'true');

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
          package: data.package || (modePackage.checked ? pkgSelect.value : data.target),
          layers: data.detected_layers || [],
          weakLayers: data.weak_layers || [],
          findings: data.findings || {},
          scripts: data.recommended_scripts || {},
          hookPlan: data.hook_plan || null,
          selected: [],
          coverage: [],
          ai: null,
          gap: null,
          deep: data.deep || null,
          step: 2,
        };
        renderScan(data);
        resetDownstream();
        renderHookPlan(state.hookPlan);
        autoPickScripts();
        renderPreflight(data.preflight);
        setStep(2);
      })
      .catch((err) => { showFeedback('Request failed: ' + err.message, 'danger'); setStep(1); })
      .finally(() => {
        analyzeBtn.disabled = false;
        analyzeBtn.innerHTML = '<i class="bi bi-shield-check"></i> Scan Layer RASP';
      });
  });

  function renderHookPlan(plan) {
    if (!hookPlanBox) return;
    const modules = plan && Array.isArray(plan.modules) ? plan.modules : (Array.isArray(plan) ? plan : []);
    if (!modules.length) {
      hookPlanBox.classList.add('d-none');
      hookPlanBox.innerHTML = '';
      if (previewDynamic) previewDynamic.classList.add('d-none');
      return;
    }
    hookPlanBox.classList.remove('d-none');
    if (previewDynamic) previewDynamic.classList.remove('d-none');
    const chips = modules.map((m) => {
      const layers = (m.layers || []).join(', ');
      return `<span class="badge text-bg-dark fw-normal me-1 mb-1" title="${esc(m.description || '')}">${esc(m.label || m.id)}${layers ? ' · ' + esc(layers) : ''}</span>`;
    }).join('');
    hookPlanBox.innerHTML = `
      <div class="d-flex justify-content-between align-items-center mb-1">
        <strong><i class="bi bi-cpu me-1"></i>Dynamic hook plan</strong>
        <span class="badge text-bg-info">${esc((plan && plan.mode) || 'default')}</span>
      </div>
      <div class="text-muted mb-1">Layer: ${esc((plan && plan.layers || state.layers || []).join(', ') || '-')}</div>
      <div>${chips}</div>`;
  }

  function useDynamic() {
    const cb = $('raspUseDynamic');
    return !!(cb && cb.checked && state.hookPlan && (state.hookPlan.modules || []).length);
  }

  function resetDownstream() {
    state.selected = [];
    state.coverage = [];
    state.ai = null;
    state.gap = null;
    coverageBox.classList.add('d-none');
    coverageRows.innerHTML = '';
    bundleMeta.textContent = '';
    previewBundle.classList.add('d-none');
    sendRunner.classList.add('d-none');
    aiResult.classList.add('d-none');
    aiEmpty.classList.remove('d-none');
    aiEmpty.textContent = 'Belum ada AI match.';
    gapHooks.innerHTML = '';
    aiLayers.innerHTML = '';
    $('raspRunPanel').classList.add('d-none');
    $('raspRunOutput').textContent = '';
    state.gate = null;
    $('raspGatePanel').classList.add('d-none');
    $('raspGateProceedBtn').disabled = true;
    stopTrafficPolling();
    renderTraffic({ task_id: null, summary: {}, traffic: [] }, 'idle');
  }

  function stopTrafficPolling() {
    if (trafficTimer) { clearInterval(trafficTimer); trafficTimer = null; }
  }

  function renderTraffic(data, stateLabel) {
    if (!trafficPanel) return;
    const summary = data.summary || {};
    const items = data.traffic || [];
    const taskId = data.task_id || null;
    const label = stateLabel || (taskId ? 'capturing' : 'idle');
    trafficBadge.textContent = label;
    trafficBadge.className = 'badge ' + (taskId ? 'bg-success' : 'bg-secondary');
    trafficMeta.textContent = taskId
      ? `task ${taskId} · ${summary.requests || 0} req · ${summary.hosts || 0} host · ${summary.endpoints || 0} endpoint`
      : '';
    if (items.length) {
      trafficRows.innerHTML = items.map((t) => {
        const host = (t.host || '') + (t.path || '');
        const status = t.status || '---';
        const cls = status >= 500 ? 'text-danger' : status >= 400 ? 'text-warning' : status >= 300 ? 'text-info' : 'text-success';
        return `<tr><td class="font-monospace">${esc(t.method || '')}</td>
          <td class="text-truncate" style="max-width:320px" title="${esc((t.scheme || '') + '://' + host)}">${esc(host)}</td>
          <td class="${cls} font-monospace">${esc(String(status))}</td>
          <td class="font-monospace">${esc(String(t.size || 0))} B</td></tr>`;
      }).join('');
    } else {
      trafficRows.innerHTML = `<tr><td colspan="4" class="text-muted">${taskId ? 'Belum ada request terekam (buka app / pancing traffic).' : 'Belum ada session capture.'}</td></tr>`;
    }
    const canStart = !!(state.gate && state.gate.passed) && !taskId;
    trafficStartBtn.disabled = !canStart;
    trafficStartBtn.classList.toggle('d-none', !!taskId);
    trafficStopBtn.classList.toggle('d-none', !taskId);
    if (taskId) {
      const sess = data.session || {};
      const proxy = sess.proxy || {};
      const tr = (state.gate && state.gate.traffic_capture) || {};
      const live = !!(tr.live || sess.traffic_proxy_routed);
      trafficInfo.textContent = live
        ? `Capture live: bypass ${sess.script || '-'} · proxy ${(proxy.host || '-') + ':' + (proxy.port || '-')} · CA ${(tr.ca || sess.ca || {}).installed ? 'terpasang' : 'cek'}.`
        : 'Session capture dibuat tetapi proxy belum aktif; klik Start proxy + capture.';
    } else if (state.gate && state.gate.passed) {
      trafficInfo.textContent = 'Gate lulus. Klik Start proxy + capture untuk memulai proxy MITM + CA + bypass persisten.';
    } else {
      trafficInfo.textContent = 'Traffic muncul setelah gate lulus dan proxy + CA terpasang.';
    }
  }

  function startTrafficPolling() {
    stopTrafficPolling();
    trafficTimer = setInterval(fetchTraffic, 2000);
  }

  function fetchTraffic() {
    if (!state.analysisId) return;
    jsonFetch(`/rasp/analyze/${state.analysisId}/traffic?limit=60`).then(({ data }) => {
      if (!data.success) return;
      renderTraffic(data);
      if (data.task_id) startTrafficPolling();
      else stopTrafficPolling();
    }).catch(() => {});
  }

  function startRaspCapture() {
    if (!state.analysisId) return;
    if (!state.gate || !state.gate.passed) { showFeedback('Gate belum lulus.', 'warning'); return; }
    const btn = trafficStartBtn;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Menyiapkan proxy...';
    const scope = ($('raspGateScope').value || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
    jsonFetch(`/rasp/analyze/${state.analysisId}/capture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: state.package || state.target || '', include_gaps: true, wait_seconds: 4, scope }),
    }).then(({ data }) => {
      if (!data.success) {
        showFeedback('Capture gagal: ' + (data.error || 'unknown'), 'danger');
        return;
      }
      showFeedback('Capture live dimulai (proxy + bypass). Traffic akan muncul di panel Live traffic.', 'success');
      const cap = data.capture || {};
      const s = data.session || {};
      renderCaptureLive(data.task && data.task.id ? data.task.id : '', (data.capture && data.capture.proxy) || s.proxy || {}, (data.capture && data.capture.ca) || s.ca || {});
      fetchTraffic();
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'))
      .finally(() => {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-play-fill"></i> Start proxy + capture';
      });
  }

  function renderCaptureLive(taskId, proxy, ca) {
    const live = $('raspCaptureLive');
    if (!live) return;
    if (!taskId) { live.classList.add('d-none'); return; }
    live.classList.remove('d-none');
    live.innerHTML = `<div class="d-flex flex-wrap align-items-center gap-2">
        <span class="badge text-bg-success">Capture live</span>
        <span>Task <a href="/pentest?task=${encodeURIComponent(taskId)}" class="fw-semibold">${esc(taskId)}</a></span>
        <span>proxy <code>${esc((proxy.host || '-') + ':' + (proxy.port || '-'))}</code> ${esc(proxy.routing || '')}</span>
        <span>CA ${ca.installed ? 'terpasang' : (ca.needed ? 'gagal dipasang' : 'sudah ada')}</span>
        <a class="btn btn-sm btn-outline-primary py-0 px-2 ms-auto" href="/pentest?task=${encodeURIComponent(taskId)}">Buka Mobile Pentest</a>
      </div>`;
  }

  function renderPreflight(pre) {
    const card = $('raspPreflightCard');
    const box = $('raspPreflight');
    if (!pre) { card.classList.add('d-none'); return; }
    card.classList.remove('d-none');
    const ok = (v) => (v ? '<span class="badge text-bg-success">ok</span>' : '<span class="badge text-bg-danger">no</span>');
    box.innerHTML = `
      <span class="fw-semibold">Preflight</span>
      <span>device: <code>${esc(pre.device || '-')}</code> ${ok(!!pre.device)}</span>
      <span>frida-server terpasang ${ok(pre.frida_server_installed)}</span>
      <span>berjalan ${ok(pre.frida_server_running)}</span>
      <span>package ${ok(pre.package_installed)}</span>
      ${pre.ready ? '<span class="badge text-bg-success">siap dijalankan</span>'
        : `<span class="badge text-bg-warning">${esc((pre.errors || []).join('; ') || 'belum siap')}</span>`}
    `;
  }

  /* ---------------- history / resume ---------------- */
  function loadHistory() {
    jsonFetch('/rasp/analyses').then(({ data }) => {
      const box = $('raspHistory');
      const items = data.analyses || [];
      if (!items.length) {
        box.innerHTML = '<span class="text-muted small">Belum ada analisis tersimpan.</span>';
        return;
      }
      box.innerHTML = '';
      items.forEach((it) => {
        const row = document.createElement('div');
        row.className = 'border rounded p-1 px-2 d-flex justify-content-between align-items-center small';
        const when = it.created_at ? new Date(it.created_at * 1000).toLocaleString() : '';
        const verdict = it.verdict
          ? `<span class="badge text-bg-secondary ms-1">${esc(it.verdict)}</span>` : '';
        const steps = (it.steps || []).map(([name, status]) =>
          `<span class="badge ${status === 'ok' ? 'text-bg-success' : status === 'skipped' ? 'text-bg-secondary' : 'text-bg-warning'} ms-1">${esc(name)}:${esc(status)}</span>`
        ).join('');
        row.innerHTML = `
          <div class="text-truncate">
            <strong>${esc(it.target || it.id)}</strong>${verdict}
            ${it.pipeline ? '<span class="badge text-bg-dark ms-1">auto</span>' : ''}
            <div class="text-muted">${esc((it.layers || []).join(', ') || 'no layer')} · ${esc(when)}</div>
            ${steps ? `<div class="mt-1">${steps}</div>` : ''}
          </div>
          <div class="d-flex gap-1">
            <button type="button" class="btn btn-sm btn-outline-primary py-0 px-2" data-resume="${esc(it.id)}">Resume</button>
            <button type="button" class="btn btn-sm btn-outline-danger py-0 px-2" data-delete="${esc(it.id)}" title="Delete">
              <i class="bi bi-trash3"></i>
            </button>
          </div>`;
        box.appendChild(row);
      });
      box.querySelectorAll('[data-resume]').forEach((btn) => {
        btn.addEventListener('click', () => resumeAnalysis(btn.dataset.resume));
      });
      box.querySelectorAll('[data-delete]').forEach((btn) => {
        btn.addEventListener('click', () => deleteAnalysis(btn.dataset.delete));
      });
    }).catch(() => {
      $('raspHistory').innerHTML = '<span class="text-muted small">Gagal memuat riwayat.</span>';
    });
  }

  function resumeAnalysis(id) {
    showFeedback('Memuat analisis ' + id + '...', 'info');
    jsonFetch(`/rasp/analyses/${id}`).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Gagal memuat', 'danger'); return; }
      const a = data.analysis || {};
      state = {
        analysisId: id,
        target: a.target,
        package: a.package || a.target,
        layers: a.layers || [],
        weakLayers: a.weak_layers || [],
        findings: a.findings || {},
        scripts: data.recommended_scripts || {},
        hookPlan: a.dynamic || null,
        selected: (a.bypass || {}).scripts || [],
        coverage: (a.bypass || {}).coverage || [],
        ai: (a.match || {}).ai || null,
        gap: (a.match || {}).gaps || null,
        deep: data.deep || a.deep || null,
      };
      renderScan({
        target: a.target,
        detected_layers: state.layers,
        weak_layers: state.weakLayers,
        findings: state.findings,
        native_libs: a.native_libs || [],
        decoded_classes: null,
      });
      renderHookPlan(state.hookPlan);
      renderPreflight(data.preflight);
      renderDeep(data.deep || a.deep || null);
      clearFeedback();

      // restore checkboxes from the stored selection, otherwise re-derive them
      document.querySelectorAll('.rasp-script-check').forEach((c) => { c.checked = false; });
      if (state.selected.length) {
        document.querySelectorAll('.rasp-script-check').forEach((c) => {
          c.checked = state.selected.includes(c.value);
          const label = c.closest('label');
          if (label) {
            label.classList.toggle('btn-primary', c.checked);
            label.classList.toggle('btn-outline-secondary', !c.checked);
          }
        });
      } else {
        autoPickScripts();
      }

      if ((a.last_run || {}).gate) renderGate((a.last_run || {}).gate);
      else if (a.gate) renderGate(a.gate);
      else $('raspGatePanel').classList.add('d-none');
      const bypass = a.bypass || {};
      if (bypass.bundle_name) {
        bundleMeta.textContent = `${bypass.bundle_name} · ${state.selected.length} script`;
        previewBundle.classList.remove('d-none');
        sendRunner.classList.remove('d-none');
        renderCoverage();
      }
      if (state.ai) {
        renderAi({ ai: state.ai, coverage: state.coverage, degraded: (a.match || {}).degraded });
      }
      if ((a.last_run || {}).output) {
        renderRun(Object.assign({}, a.last_run, { gate: a.gate || (a.last_run || {}).gate }));
      } else if (a.gate) {
        renderGate(a.gate);
      }
      setStep(bypass.bundle_name ? 5 : 2);
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'));
  }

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
    (data.weak_layers || []).forEach((layer) => {
      const b = document.createElement('span');
      b.className = 'badge text-bg-secondary';
      b.title = 'Indikator lemah: hanya sinyal pasif, perlu verifikasi';
      b.innerHTML = `<i class="bi bi-question-circle me-1"></i>${esc(layer)}`;
      layerBadges.appendChild(b);
    });
    scanMeta.textContent =
      `${data.decoded_classes || 0} smali classes · ${(data.native_libs || []).length} native lib(s) (${$('raspAbi').value})`
      + (data.deep ? ` · deep: ${(data.deep.engines || []).join('+') || '-'}` : '');
    if (data.deep) renderDeep(data.deep);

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
        body: JSON.stringify({
          engine,
          abi: $('raspAbi').value,
          use_mcp: $('raspUseMcp') ? $('raspUseMcp').checked : true,
        }),
      }).then(({ data }) => {
        if (!data.success) {
          logTo(engineOutput, '[error] ' + (data.error || 'analysis failed'));
          return;
        }
        renderEngine(data, engine);
        if (data.deep) renderDeep(data.deep);
        // native evidence can promote a layer the smali scan missed
        if (data.new_layers && data.new_layers.length) {
          state.layers = Array.from(new Set([...(state.layers || []), ...data.new_layers]));
          showFeedback(`Layer baru dari analisis native: ${data.new_layers.join(', ')}`, 'info');
        }
        if (!state.layers || !state.layers.length) {
          setStep(3);
        } else {
          setStep(4);
        }
      }).catch((err) => logTo(engineOutput, '[error] ' + err.message));
    });
  });

  function renderEngine(data, engine) {
    engineOutput.textContent = '';
    logTo(engineOutput, `$ engine: ${engine} (${data.abi || '-'})`);
    const libs = (data.libraries || []).map((l) => (typeof l === 'string' ? l : (l.library || l.name || '?')));
    logTo(engineOutput, `libraries: ${libs.join(', ') || '(none - APK-level analysis)'}`);
    if (data.available === false) logTo(engineOutput, '[warn] engine not available on this host');
    (data.notes || []).forEach((n) => logTo(engineOutput, '[note] ' + n));

    if (data.apk_analysis) {
      const a = data.apk_analysis;
      logTo(engineOutput, `[apk] entries=${a.entries || 0} dex=${a.dex_files || 0} abis=${(a.native_abis || []).join(',') || 'none'} manifest=${a.has_manifest ? 'yes' : 'no'}`);
    }
    if (data.rea) {
      (data.rea.apk_analysis ? [data.rea.apk_analysis] : []).forEach((a) => {
        logTo(engineOutput, `[rea] APK entries=${a.entries || 0} dex=${a.dex_files || 0} abis=${(a.native_abis || []).join(',') || 'none'}`);
      });
      (data.rea.libraries || []).forEach((l) => {
        logTo(engineOutput, `[rea] ${l.library}: ${(l.strings || []).length} RASP strings${l.error ? ' | ' + l.error : ''}`);
      });
    }
    (data.ghidra && data.ghidra.functions ? data.ghidra.functions : []).forEach((f) => {
      logTo(engineOutput, '[ghidra] fn ' + f);
    });
    (data.ghidra && data.ghidra.strings ? data.ghidra.strings : []).slice(0, 25).forEach((s) => {
      logTo(engineOutput, '[ghidra] str ' + s);
    });
    if (data.craft_anything) {
      (data.craft_anything.libraries || []).forEach((l) => {
        logTo(engineOutput, `[craft] ${l.library}: ${(l.strings || []).length} RASP strings${l.error ? ' | ' + l.error : ''}`);
      });
      const ca = data.craft_anything.apk_analysis;
      if (ca) {
        logTo(engineOutput, `[craft] APK package=${ca.package || 'unknown'} ok=${ca.ok ? 'yes' : 'no'}${ca.error ? ' | ' + ca.error : ''}`);
        (ca.evidence || []).slice(0, 5).forEach((ev) => logTo(engineOutput, '[craft] evidence ' + String(ev).slice(0, 220)));
      }
      (data.craft_anything.notes || []).forEach((n) => logTo(engineOutput, '[craft] ' + n));
    }
    if (data.mcp) {
      logTo(engineOutput, `[mcp] used=${data.mcp.used ? 'yes' : 'no'} engines=${(data.mcp.engines || []).join(',') || '-'} added=${(data.mcp.added_layers || []).join(',') || '-'}`);
      (data.mcp.notes || []).forEach((n) => logTo(engineOutput, '[mcp] ' + n));
    }

    engineLayers.innerHTML = '';
    const layers = data.layers || {};
    const keys = Object.keys(layers);
    if (!keys.length) {
      engineLayers.innerHTML = '<span class="badge text-bg-success">Tidak ada indikator tambahan dari engine ini</span>';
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
    if (useDynamic()) {
      // Dynamic hook plan covers all detected layers (including SSL Pinning).
    } else {
      layers.forEach((layer) => {
        (state.scripts[layer] || []).forEach((s) => rec.add(s));
      });
      // fall back to universal script
      if (!rec.size) rec.add('rasp-bypass.js');
    }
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
    if (useDynamic()) scripts.unshift('dynamic');
    if (!scripts.length) { showFeedback('Pilih minimal satu script atau aktifkan dynamic hook plan.', 'warning'); return; }
    bundleMeta.textContent = 'Building...';
    jsonFetch(`/rasp/analyze/${state.analysisId}/bypass`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scripts, dynamic: useDynamic() }),
    }).then(({ data }) => {
      if (!data.success) { bundleMeta.textContent = data.error || 'Build failed'; return; }
      state.selected = data.scripts || [];
      state.coverage = data.coverage || [];
      if (data.hook_plan) {
        state.hookPlan = Object.assign({}, state.hookPlan || {}, { modules: data.hook_plan, mode: (data.dynamic || {}).mode || 'default' });
        renderHookPlan(state.hookPlan);
      }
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
  if (previewDynamic) previewDynamic.addEventListener('click', () => openArtifact('dynamic'));
  const useDynamicCb = $('raspUseDynamic');
  if (useDynamicCb) useDynamicCb.addEventListener('change', () => autoPickScripts());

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
    aiModel.textContent = data.degraded
      ? 'mode matriks (AI gagal merespons)'
      : [ai.provider, ai.model].filter(Boolean).join(' / ');
    aiSummary.textContent = ai.summary || '';
    if (data.degraded) {
      showFeedback('AI match gagal: ' + (data.error || 'LLM kosong') + '. Hasil di bawah dari matriks cakupan.', 'warning');
    }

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

  function renderGate(gate) {
    const box = $('raspGatePanel');
    if (!box) return;
    if (!gate || typeof gate !== 'object') { box.classList.add('d-none'); return; }
    box.classList.remove('d-none');
    state.gate = gate;
    const passed = !!gate.passed;
    const status = $('raspGateStatus');
    status.textContent = passed ? 'LULUS' : 'GAGAL';
    status.className = 'badge ' + (passed ? 'text-bg-success' : 'text-bg-danger');
    $('raspGateMeta').textContent = [
      gate.analysis_id ? 'analisis ' + gate.analysis_id : null,
      gate.evidence_level || null,
      'hooks ' + (gate.hooks || 0),
      'hits ' + (gate.hits || 0),
      'skips ' + (gate.skips || 0),
    ].filter(Boolean).join(' · ');
    $('raspGateReason').textContent = gate.reason || '';
    $('raspGateReason').className = 'small mt-1 ' + (passed ? 'text-success' : 'text-danger');
    const chips = $('raspGateChips');
    chips.innerHTML = '';
    const addChip = (label, cls, title) => {
      const span = document.createElement('span');
      span.className = 'badge ' + cls;
      span.textContent = label;
      if (title) span.title = title;
      chips.appendChild(span);
    };
    const expected = gate.layers_expected || [];
    const hooked = new Set(gate.layers_hooked || []);
    const hit = new Set(gate.layers_hit || []);
    expected.forEach((l) => {
      if (hit.has(l)) addChip(l + ' · hit', 'text-bg-success', 'Layer di-hook dan check-nya terpanggil saat runtime');
      else if (hooked.has(l)) addChip(l + ' · hook', 'text-bg-primary', 'Hook terpasang; check belum terpanggil');
      else addChip(l + ' · missing', 'text-bg-danger', 'Tidak ada hook/hit untuk layer ini');
    });
    const post = gate.post_launch || {};
    if (post.checked) {
      addChip(post.alive ? 'process alive' : 'process dead', post.alive ? 'text-bg-success' : 'text-bg-danger');
    }
    const proofBox = $('raspGateProof');
    const proof = gate.proof || [];
    proofBox.classList.toggle('d-none', !proof.length);
    proofBox.textContent = proof.join('\n');
    const btn = $('raspGateProceedBtn');
    btn.disabled = !passed;
    btn.title = passed
      ? 'Buat task Mobile Pentest dan mulai capture traffic'
      : 'Gate belum lulus: perbaiki bypass lalu run ulang';
    if (trafficStartBtn) trafficStartBtn.disabled = !passed;
    if (passed) {
      const tr = gate.traffic_capture || {};
      if (tr.task_id) {
        renderCaptureLive(tr.task_id, tr.proxy || {}, tr.ca || {});
        fetchTraffic();
      }
    }
  }

  function proceedToPentest() {
    if (!state.gate || !state.gate.passed) {
      showFeedback('Gate bypass belum lulus; selesaikan bypass dan run ulang dulu.', 'warning');
      return;
    }
    const btn = $('raspGateProceedBtn');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Menyiapkan...';
    const scope = ($('raspGateScope').value || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
    jsonFetch('/api/pentest/tasks/from-rasp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        analysis_id: state.analysisId,
        package: state.package || state.target || '',
        traffic: true,
        rasp_bypass: true,
        scope,
        approval_mode: $('raspGateApproval').value || 'auto',
        auto_start: true,
      }),
    }).then(({ data }) => {
      if (!data.success) {
        showFeedback(data.error || 'Gagal membuat task Mobile Pentest', 'danger');
        if (data.gate) renderGate(data.gate);
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-broadcast me-1"></i> Lanjut Mobile Pentest + capture traffic';
        return;
      }
      showFeedback('Task Mobile Pentest ' + data.task.id + ' dibuat dan dijalankan; traffic capture aktif setelah gate terverifikasi.', 'success');
      const live = $('raspCaptureLive');
      if (live) {
        const s = data.session || {};
        const proxy = (data.capture && data.capture.proxy) || s.proxy || {};
        const ca = (data.capture && data.capture.ca) || s.ca || {};
        live.classList.remove('d-none');
        live.innerHTML = `<div class="d-flex flex-wrap align-items-center gap-2">
            <span class="badge text-bg-success">Capture live</span>
            <span>Task <a href="/pentest?task=${encodeURIComponent(data.task.id)}" class="fw-semibold">${esc(data.task.id)}</a></span>
            <span>bypass <code>${esc(s.script || '-')}</code> ${s.alive ? 'hidup' : 'mati'}</span>
            <span>proxy <code>${esc((proxy.host || '-') + ':' + (proxy.port || '-'))}</code> ${esc(proxy.routing || '')}</span>
            <span>CA ${ca.installed ? 'terpasang' : (ca.needed ? 'gagal dipasang' : 'sudah ada')}</span>
            <a class="btn btn-sm btn-primary py-0 px-2 ms-auto" href="/pentest?task=${encodeURIComponent(data.task.id)}">Buka Mobile Pentest</a>
          </div>
          <div class="mt-1">Semua request dari aplikasi yang sudah di-bypass direkam ke task ini; halaman Mobile Pentest terbuka otomatis.</div>`;
      }
      const target = '/pentest?task=' + encodeURIComponent(data.task.id);
      setTimeout(() => { window.location.href = target; }, 1800);
    }).catch((err) => {
      showFeedback('Error: ' + err.message, 'danger');
      btn.disabled = false;
      btn.innerHTML = '<i class="bi bi-broadcast me-1"></i> Lanjut Mobile Pentest + capture traffic';
    });
  }

  function handleCaptureResult(data) {
    const cap = data && data.capture;
    if (!cap) return;
    const inner = cap.capture || cap;
    const task = cap.task || {};
    const taskId = task.id || cap.task_id || data.capture_task_id || '';
    const proxy = inner.proxy || cap.proxy || {};
    const ca = inner.ca || cap.ca || {};
    if (cap.success && taskId) {
      state.captureTaskId = taskId;
      $('raspGateProceedBtn').disabled = false;
      renderCaptureLive(taskId, proxy, ca);
      if (state.gate) {
        state.gate.traffic_capture = Object.assign({}, state.gate.traffic_capture || {}, {
          live: true, task_id: taskId, proxy, ca,
        });
      }
      renderTraffic({ task_id: taskId, summary: {}, traffic: [], session: cap.session || {} }, 'capturing');
      fetchTraffic();
      return;
    }
    if (cap.error) showFeedback('Auto capture gagal: ' + cap.error, 'warning');
    if (data.passed) {
      renderTraffic({ task_id: null, summary: {}, traffic: [] }, 'idle');
      if (trafficInfo) trafficInfo.textContent = 'Gate lulus. Klik Start proxy + capture untuk memulai proxy MITM + CA + bypass persisten.';
    }
  }

  function renderRun(data) {
    const panel = $('raspRunPanel');
    const out = $('raspRunOutput');
    panel.classList.remove('d-none');
    if (data.gate) renderGate(data.gate);
    const report = data.report || {};
    const v = report.verdict || 'unknown';
    $('raspRunVerdict').textContent = v;
    $('raspRunVerdict').className = 'badge ' + (
      v === 'ok' ? 'text-bg-success' : (v === 'degraded' || v === 'crashed') ? 'text-bg-warning' : 'text-bg-danger'
    );
    $('raspRunMeta').textContent =
      `${data.package || ''} · ${data.script || ''} · gaps: ${data.included_gaps ? 'ya' : 'tidak'}`;
    const lines = [];
    (data.early_output || []).forEach((l) => { if (!lines.includes(l)) lines.push(l); });
    (data.output || []).forEach((l) => { if (!lines.includes(l)) lines.push(l); });
    out.textContent = lines.length ? lines.join('\n') : '(belum ada output)';
    renderRunSteps(data.steps || []);
    if (report.errors && report.errors.length) {
      showFeedback('Hook gagal dimuat: ' + report.errors.join(' | '), 'danger');
    } else if (v === 'ok') {
      showFeedback('Bundle termuat dan gap hook diterapkan.', 'success');
    }
  }

  function renderRunSteps(steps) {
    const box = $('raspRunSteps');
    if (!box) return;
    box.innerHTML = '';
    steps.forEach((s) => {
      const status = s.status || s.verdict || '?';
      const span = document.createElement('span');
      const cls = status === 'ok' ? 'text-bg-success'
        : (status === 'degraded' || status === 'crashed' || status === 'skipped' || status === 'blocked') ? 'text-bg-warning'
        : 'text-bg-danger';
      span.className = 'badge ' + cls;
      span.textContent = `${s.step || s.remedy || 'step'}: ${status}`;
      span.title = JSON.stringify(s);
      box.appendChild(span);
    });
  }

  function deleteAnalysis(id) {
    jsonFetch(`/rasp/analyses/${id}`, { method: 'DELETE' }).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Gagal menghapus', 'danger'); return; }
      showFeedback(`Analisis ${id} dihapus (${Math.round((data.freed_bytes || 0) / 1048576)} MB).`, 'success');
      if (state.analysisId === id) resetAll();
      loadHistory();
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'));
  }

  function resetAll() {
    state = {
      analysisId: null, target: null, package: null, layers: [], weakLayers: [],
      findings: {}, scripts: {}, selected: [], coverage: [], ai: null, gap: null,
      hookPlan: null, deep: null, step: 1,
    };
    renderDeep(null);
    $('raspEngineOutput').textContent = 'Pilih engine di atas.';
    $('raspEngineLayers').innerHTML = '';
    results.classList.add('d-none');
    empty.classList.remove('d-none');
    resetDownstream();
    setStep(1);
  }

  runBtn.addEventListener('click', () => {
    if (!state.analysisId) { showFeedback('Scan aplikasi dulu.', 'warning'); return; }
    if (!state.selected.length) { showFeedback('Build bypass dulu.', 'warning'); return; }
    const pkg = state.package || state.target || (modePackage.checked ? pkgSelect.value : '');
    if (!pkg) { showFeedback('Target package tidak diketahui.', 'danger'); return; }
    runBtn.disabled = true;
    runBtn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
    jsonFetch(`/rasp/analyze/${state.analysisId}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package: pkg, include_gaps: true, wait_seconds: 6,
        auto_capture: $('raspAutoCapture') ? $('raspAutoCapture').checked : true,
        scope: ($('raspGateScope').value || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
      }),
    }).then(({ data }) => {
      if (!data.success) {
        showFeedback(data.error || 'Run failed', 'danger');
        if (data.preflight) renderPreflight(data.preflight);
        return;
      }
      renderRun(data);
      handleCaptureResult(data);
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'))
      .finally(() => {
        runBtn.disabled = false;
        runBtn.innerHTML = '<i class="bi bi-play-fill"></i> Run on device';
      });
  });

  /* ---------------- one-shot autonomous run ---------------- */
  $('raspAutoBtn').addEventListener('click', () => {
    const mode = modePackage.checked ? 'package' : 'upload';
    const pkg = mode === 'package' ? pkgSelect.value : '';
    if (mode === 'package' && !pkg) { showFeedback('Pilih package dulu.', 'danger'); return; }
    const fileInput = $('raspApkFile');
    if (mode === 'upload' && !fileInput.files.length) {
      showFeedback('Pilih file APK atau pakai mode Installed Package.', 'danger');
      return;
    }
    $('raspAutoBtn').disabled = true;
    $('raspAutoBtn').innerHTML = '<span class="spinner-border spinner-border-sm"></span> Menjalankan pipeline...';
    setStep(5);

    const body = new FormData();
    if (mode === 'package') body.append('package_name', pkg);
    else body.append('apkFile', fileInput.files[0]);
    body.append('engine', 'smart');
    body.append('abi', $('raspAbi').value);
    body.append('do_run', 'true');
    body.append('wait_seconds', '6');
    body.append('include_ssl', $('raspIncludeSsl') ? ($('raspIncludeSsl').checked ? 'true' : 'false') : 'true');
    body.append('use_mcp', $('raspUseMcp') ? ($('raspUseMcp').checked ? 'true' : 'false') : 'true');
    body.append('auto_capture', $('raspAutoCapture') ? ($('raspAutoCapture').checked ? 'true' : 'false') : 'true');
    if ($('raspGateScope') && $('raspGateScope').value.trim()) body.append('scope', $('raspGateScope').value.trim());

    jsonFetch('/rasp/auto', { method: 'POST', body }).then(({ data }) => {
      if (!data.success) {
        showFeedback(data.error || 'Pipeline gagal', 'danger');
        setStep(1);
        return;
      }
      state = {
        analysisId: data.analysis_id,
        target: data.package || data.target,
        package: data.package,
        layers: data.layers || [],
        weakLayers: data.weak_layers || [],
        findings: {},
        scripts: {},
        hookPlan: data.hook_plan || null,
        selected: data.scripts || [],
        coverage: data.coverage || [],
        ai: data.ai || null,
        gap: data.gap_script || null,
        deep: data.deep || null,
        step: 5,
      };
      clearFeedback();
      renderHookPlan(state.hookPlan);
      if (data.deep) renderDeep(data.deep);
      if (data.gate) renderGate(data.gate);
      if (data.ssl_pinning && data.ssl_pinning.detected) {
        showFeedback(
          `SSL Pinning terdeteksi (${(data.ssl_pinning.indicators || []).join(', ') || data.ssl_pinning.count + ' hit'})` +
          ` · bypass: ${(data.ssl_pinning.scripts || []).join(', ') || '-'}` +
          ` · MCP: ${(data.mcp && data.mcp.engines || []).join(', ') || 'off'}`,
          'info'
        );
      }
      if (data.run && data.run.success) renderRun(data.run);
      else if (data.run) showFeedback(data.run.error || 'Pipeline selesai tanpa run.', 'warning');
      handleCaptureResult(data);
      if (data.verdict || data.ai) {
        renderAi({ ai: data.ai, coverage: data.coverage, degraded: data.degraded });
      }
      renderCoverage();
      // refresh history list
      loadHistory();
      setStep(5);
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'))
      .finally(() => {
        $('raspAutoBtn').disabled = false;
        $('raspAutoBtn').innerHTML = '<i class="bi bi-lightning-charge me-1"></i> Auto (full)';
      });
  });

  /* ---------------- init ---------------- */
  document.querySelectorAll('#raspStepper [data-step]').forEach((tab) => {
    tab.addEventListener('click', () => setStep(Number(tab.dataset.step)));
  });
  const prevBtn = $('raspPrevBtn');
  const nextBtn = $('raspNextBtn');
  if (prevBtn) prevBtn.addEventListener('click', () => setStep((state.step || 1) - 1));
  if (nextBtn) nextBtn.addEventListener('click', () => setStep((state.step || 1) + 1));
  setStep(1);
  loadHistory();
  $('raspRefreshHistory').addEventListener('click', loadHistory);
  $('raspPruneBtn').addEventListener('click', () => {
    const btn = $('raspPruneBtn');
    btn.disabled = true;
    jsonFetch('/rasp/analyses/prune', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keep: 3 }),
    }).then(({ data }) => {
      if (!data.success) { showFeedback(data.error || 'Prune gagal', 'danger'); return; }
      showFeedback(`Prune selesai: ${(data.removed || []).length} analisis dihapus, ${Math.round((data.freed_bytes || 0) / 1048576)} MB dibebaskan.`, 'success');
      if ((data.removed || []).includes(state.analysisId)) resetAll();
      loadHistory();
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'))
      .finally(() => { btn.disabled = false; });
  });
  $('raspGateProceedBtn').addEventListener('click', proceedToPentest);
  if (trafficStartBtn) trafficStartBtn.addEventListener('click', startRaspCapture);
  if (trafficStopBtn) trafficStopBtn.addEventListener('click', () => {
    if (!state.analysisId) return;
    jsonFetch('/api/capture/live/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ analysis_id: state.analysisId }),
    }).then(({ data }) => {
      showFeedback(data.success ? 'Capture live dihentikan.' : (data.error || 'Gagal stop capture'), data.success ? 'success' : 'danger');
      stopTrafficPolling();
      fetchTraffic();
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'));
  });
  $('raspStopBtn').addEventListener('click', () => {
    jsonFetch('/rasp/stop', { method: 'POST' }).then(({ data }) => {
      showFeedback(data.was_running ? 'Proses Frida dihentikan.' : 'Tidak ada proses yang berjalan.', 'info');
    }).catch((err) => showFeedback('Error: ' + err.message, 'danger'));
  });
})();
