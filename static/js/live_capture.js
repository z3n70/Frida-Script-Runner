/* Live Capture / MITM page controller (fast local state only; no Frida release probes). */
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const short = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

  const state = {
    analyses: [],
    tasks: [],
    proxy: null,
    bypassRunning: false,
    selected: null,
    activeTaskId: null,
    timer: null,
  };

  async function api(url, opts) {
    const res = await fetch(url, opts ? { headers: { 'Content-Type': 'application/json' }, ...opts } : undefined);
    let data = null;
    try { data = await res.json(); } catch (e) { data = { success: false, error: 'Invalid JSON response' }; }
    if (!res.ok && data && data.error == null) data.error = 'HTTP ' + res.status;
    return data;
  }

  function feedback(msg, kind) {
    const el = $('lcFeedback');
    if (!msg) { el.classList.add('d-none'); return; }
    el.className = 'alert py-2 px-3 mb-3 small alert-' + (kind || 'danger');
    el.textContent = msg;
    el.classList.remove('d-none');
  }

  function gateOf(a) {
    return (a && a.gate) || {};
  }

  function selectedAnalysis() {
    return state.analyses.find((a) => a.id === state.selected) || null;
  }

  function renderSelect() {
    const sel = $('lcAnalysisSelect');
    const prev = state.selected;
    sel.innerHTML = '';
    if (!state.analyses.length) {
      sel.innerHTML = '<option value="">Belum ada analisis RASP</option>';
      state.selected = null;
      return;
    }
    state.analyses.forEach((a) => {
      const g = gateOf(a);
      const opt = document.createElement('option');
      opt.value = a.id;
      const status = g.passed ? 'gate lulus' : 'gate ' + (g.status || 'belum');
      opt.textContent = `${a.package || a.target || a.id} · ${status} · hooks ${g.hooks || 0} / hits ${g.hits || 0}`;
      sel.appendChild(opt);
    });
    if (prev && state.analyses.some((a) => a.id === prev)) sel.value = prev;
    else {
      const ready = state.analyses.find((a) => gateOf(a).passed && !(a.capture && a.capture.capture_live));
      state.selected = (ready || state.analyses[0]).id;
      sel.value = state.selected;
    }
  }

  function renderStartControls() {
    const a = selectedAnalysis();
    const g = gateOf(a);
    const btn = $('lcStartBtn');
    const hint = $('lcStartHint');
    const reason = $('lcGateReason');
    const stopBtn = $('lcStopBtn');
    const openBtn = $('lcOpenTaskBtn');
    $('lcSelected').textContent = a ? (a.package || a.target || a.id) : '-';
    if (!a) {
      btn.disabled = true;
      hint.textContent = 'Belum ada analisis RASP. Jalankan RASP Bypass sampai gate lulus terlebih dahulu.';
      reason.textContent = '';
      stopBtn.classList.add('d-none');
      openBtn.classList.add('d-none');
      return;
    }
    const cap = a.capture || {};
    const live = !!(cap.capture_live && cap.task_id);
    reason.textContent = g.reason || '';
    reason.className = 'small ' + (g.passed ? 'text-success' : 'text-danger');
    if (live) {
      btn.classList.add('d-none');
      stopBtn.classList.remove('d-none');
      openBtn.classList.remove('d-none');
      openBtn.href = '/pentest?task=' + encodeURIComponent(cap.task_id);
      $('lcOpenTaskBtn').querySelector('i');
      hint.innerHTML = `Capture live aktif untuk task <code>${esc(cap.task_id)}</code> · bypass <code>${esc(cap.script || '-')}</code> · proxy <code>${esc((state.proxy && state.proxy.host) || '-')}:${esc((state.proxy && state.proxy.port) || '-')}</code>`;
    } else {
      btn.classList.remove('d-none');
      stopBtn.classList.add('d-none');
      openBtn.classList.add('d-none');
      btn.disabled = !g.passed;
      btn.title = g.passed ? 'Mulai bypass Frida persisten + recording MITM proxy' : 'Gate RASP belum lulus';
      hint.textContent = g.passed
        ? 'Gate lulus (runtime-verified). Klik Start untuk menyalakan bypass Frida + recording proxy dan mulai merekam traffic.'
        : 'Gate RASP belum lulus: selesaikan bypass dan run ulang sampai hooks/hits terverifikasi.';
    }
  }

  function renderAnalyses() {
    const box = $('lcAnalysisList');
    $('lcAnalysisCount').textContent = String(state.analyses.length);
    if (!state.analyses.length) {
      box.innerHTML = '<div class="text-muted small p-2">Belum ada analisis tersimpan. <a href="/rasp">Jalankan RASP Bypass</a> terlebih dahulu.</div>';
      return;
    }
    box.innerHTML = '';
    state.analyses.forEach((a) => {
      const g = gateOf(a);
      const cap = a.capture || {};
      const live = !!(cap.capture_live && cap.task_id);
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'pt-row ' + (a.id === state.selected ? 'is-selected' : '');
      row.innerHTML = `
        <div class="pt-row-top">
          <span class="pt-row-title">${esc(a.package || a.target || a.id)}</span>
          <span class="badge ${g.passed ? 'text-bg-success' : 'text-bg-danger'}">${esc(g.passed ? 'gate lulus' : 'gate ' + (g.status || 'belum'))}</span>
        </div>
        <div class="pt-row-meta">${esc(a.id)} · hooks ${g.hooks || 0} · hits ${g.hits || 0} · layer ${(g.layers_expected || []).length}${live ? ' · capture live → ' + esc(cap.task_id) : (cap.task_id ? ' · terakhir → ' + esc(cap.task_id) : '')}</div>`;
      row.addEventListener('click', () => {
        state.selected = a.id;
        $('lcAnalysisSelect').value = a.id;
        renderAnalyses();
        renderStartControls();
      });
      box.appendChild(row);
    });
  }

  function renderActive() {
    const active = state.analyses.find((a) => a.capture && a.capture.capture_live && a.capture.task_id) || null;
    const badge = $('lcCaptureBadge');
    const info = $('lcCaptureInfo');
    const chips = $('lcCaptureChips');
    const p = state.proxy || {};
    if (active) {
      state.activeTaskId = active.capture.task_id;
      badge.textContent = 'capturing';
      badge.className = 'badge bg-success';
      info.innerHTML = `Task <a href="/pentest?task=${encodeURIComponent(active.capture.task_id)}"><code>${esc(active.capture.task_id)}</code></a> · bypass <code>${esc(active.capture.script || '-')}</code> ${state.bypassRunning ? 'hidup' : 'mati'} · proxy <code>${esc(p.host || '-')}:${esc(p.port || '-')}</code> aktif`;
      const ch = [];
      const g = gateOf(active);
      ch.push(`<span class="badge text-bg-success">gate ${esc(g.status || 'passed')}</span>`);
      ch.push(`<span class="badge text-bg-secondary">hooks ${esc(g.hooks || 0)}</span>`);
      ch.push(`<span class="badge text-bg-secondary">hits ${esc(g.hits || 0)}</span>`);
      const tr = active.capture.traffic || {};
      ch.push(`<span class="badge text-bg-dark">requests ${esc(tr.requests || 0)}</span>`);
      ch.push(`<span class="badge text-bg-dark">hosts ${esc(tr.hosts || 0)}</span>`);
      ch.push(`<span class="badge text-bg-dark">endpoints ${esc(tr.endpoints || 0)}</span>`);
      chips.innerHTML = ch.join('');
    } else {
      state.activeTaskId = null;
      badge.textContent = 'idle';
      badge.className = 'badge bg-secondary';
      info.textContent = 'Belum ada sesi capture live. Pilih analisis dengan gate lulus lalu klik Start Live Capture / MITM.';
      chips.innerHTML = '';
    }
  }

  function renderTasks() {
    const box = $('lcTaskList');
    if (!state.tasks.length) {
      box.innerHTML = '<span class="text-muted small">Belum ada task capture.</span>';
      return;
    }
    box.innerHTML = '';
    state.tasks.forEach((t) => {
      const meta = t.metadata || {};
      const live = typeof t.capture_live === 'boolean' ? t.capture_live : !!meta.capture_live;
      const row = document.createElement('div');
      row.className = 'border rounded p-1 px-2 d-flex justify-content-between align-items-center small gap-2';
      row.innerHTML = `
        <div class="text-truncate">
          <a href="/pentest?task=${encodeURIComponent(t.id)}" class="fw-semibold">${esc(t.name || t.id)}</a>
          <span class="badge ${live ? 'text-bg-success' : 'text-bg-secondary'} ms-1">${live ? 'capturing' : 'ended'}</span>
          <div class="text-muted">${esc(t.id)} · ${esc(t.package || '-')} · ${esc(t.status)} · traffic ${esc(t.traffic_count || 0)}</div>
        </div>
        <button type="button" class="btn btn-sm ${live ? 'btn-outline-danger' : 'btn-outline-secondary'} py-0 px-2" data-open="${esc(t.id)}">${live ? 'Stop' : 'Detail'}</button>`;
      row.querySelector('[data-open]').addEventListener('click', async () => {
        if (live) await stopCapture(meta.rasp_analysis_id, t.id);
        else window.location.href = '/pentest?task=' + encodeURIComponent(t.id);
      });
      box.appendChild(row);
    });
  }

  function renderTrafficList(items, summary) {
    const el = $('lcTrafficList');
    $('lcTrafficSummary').textContent = summary && summary.requests
      ? `${summary.requests} request · ${summary.hosts || 0} host · ${summary.endpoints || 0} endpoint`
      : '0 request';
    if (!items || !items.length) {
      el.innerHTML = '<div class="text-muted small p-3">Belum ada traffic terekam.</div>';
      return;
    }
    el.innerHTML = items.map((t) => {
      const stCls = t.status >= 500 ? 's-5' : t.status >= 400 ? 's-4' : t.status >= 300 ? 's-3' : 's-2';
      return `<div class="pt-row">
        <div class="pt-row-top"><span><span class="pt-method m-${esc(t.method)}">${esc(t.method)}</span> <span class="pt-row-title">${esc(short(t.host + t.path, 80))}</span></span><span class="pt-status-code ${stCls}">${t.status || '---'}</span></div>
        <div class="pt-row-meta">${esc(t.scheme)}://${esc(t.host)}:${t.port}${t.query ? '?' + esc(short(t.query, 60)) : ''} · ${t.size || 0} B · ${t.duration_ms || 0} ms</div>
      </div>`;
    }).join('');
  }

  async function refreshTraffic() {
    if (!state.activeTaskId) { renderTrafficList([], null); return; }
    const data = await api(`/api/pentest/tasks/${encodeURIComponent(state.activeTaskId)}/traffic?limit=80`);
    if (!data || !data.success) return;
    renderTrafficList(data.traffic || [], data.summary || null);
  }

  async function refreshState() {
    const data = await api('/api/capture/live/state');
    if (!data || !data.success) { feedback((data && data.error) || 'Gagal memuat state capture', 'danger'); return; }
    state.analyses = data.analyses || [];
    state.tasks = data.tasks || [];
    state.proxy = data.proxy || {};
    state.bypassRunning = !!data.bypass_running;
    const pill = $('lcProxyPill');
    const running = !!state.proxy.running;
    pill.className = 'badge pt-pill ' + (running ? 'is-on' : 'is-off');
    pill.innerHTML = `<i class="bi bi-broadcast me-1"></i>Proxy: ${running ? esc((state.proxy.host || '') + ':' + (state.proxy.port || '')) : 'off'}`;
    const bp = $('lcBypassPill');
    bp.className = 'badge pt-pill ' + (state.bypassRunning ? 'is-on' : 'is-off');
    bp.innerHTML = `<i class="bi bi-shield-check me-1"></i>Bypass: ${state.bypassRunning ? 'live' : 'idle'}`;
    renderSelect();
    renderAnalyses();
    renderStartControls();
    renderActive();
    renderTasks();
    await refreshTraffic();
  }

  async function startCapture() {
    const a = selectedAnalysis();
    if (!a) return;
    const g = gateOf(a);
    if (!g.passed) { feedback('Gate RASP belum lulus untuk analisis ini: ' + (g.reason || 'jalankan bypass dulu'), 'warning'); return; }
    const btn = $('lcStartBtn');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Menyiapkan bypass + proxy...';
    feedback('', '');
    const scope = ($('lcScopeInput').value || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
    const res = await api('/api/capture/live/start', {
      method: 'POST',
      body: JSON.stringify({
        analysis_id: a.id,
        package: a.package || a.target || '',
        traffic: true,
        rasp_bypass: true,
        scope,
        approval_mode: 'auto',
        auto_start: true,
      }),
    });
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-broadcast me-1"></i>Start Live Capture / MITM';
    if (!res || !res.success) {
      feedback((res && res.error) || 'Gagal memulai capture live', 'danger');
      await refreshState();
      return;
    }
    feedback('', '');
    if (res.task && res.task.id) state.activeTaskId = res.task.id;
    await refreshState();
    startPolling();
  }

  async function stopCapture(analysisId, taskId) {
    const payload = analysisId ? { analysis_id: analysisId } : { task_id: taskId };
    const res = await api('/api/capture/live/stop', { method: 'POST', body: JSON.stringify(payload) });
    if (!res || !res.success) { feedback((res && res.error) || 'Gagal menghentikan capture', 'danger'); return; }
    feedback('Capture live dihentikan; proxy dimatikan dan aplikasi di-force-stop.', 'success');
    await refreshState();
  }

  function startPolling() {
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(async () => {
      if (document.hidden) return;
      await refreshState();
    }, 2500);
  }

  $('lcAnalysisSelect').addEventListener('change', (e) => {
    state.selected = e.target.value || null;
    renderAnalyses();
    renderStartControls();
  });
  $('lcStartBtn').addEventListener('click', startCapture);
  $('lcStopBtn').addEventListener('click', () => {
    const a = selectedAnalysis();
    const cap = (a && a.capture) || {};
    stopCapture(a && a.id, cap.task_id || state.activeTaskId);
  });
  $('lcRefreshBtn').addEventListener('click', () => refreshState());
  $('lcTaskRefresh').addEventListener('click', () => refreshState());

  document.addEventListener('DOMContentLoaded', async () => {
    await refreshState();
    startPolling();
    // follow an active capture task if only task_id was known
    const active = state.analyses.find((a) => a.capture && a.capture.capture_live && a.capture.task_id);
    if (active) { state.selected = state.analyses.length ? state.selected : active.id; renderStartControls(); }
  });
})();
