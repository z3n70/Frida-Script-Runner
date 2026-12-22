/* Live Logcat & App Storage Inspector UI controller */
(function () {
  const socket = io.connect(window.location.protocol + '//' + window.location.hostname + ':' + window.location.port);

  const PKG_CACHE_KEY = 'fsr.cachedPackages';
  const PKG_SELECTED_KEY = 'fsr.selectedPackage';
  const PKG_CACHE_TTL_MS = 120000;

  let followLogcat = true;
  let lastViewerText = '';

  const pkgInput = document.getElementById('inspPackageInput');
  const pkgList = document.getElementById('inspPackageList');
  const refreshPkgsBtn = document.getElementById('inspRefreshPkgsBtn');

  // Logcat elements
  const levelSelect = document.getElementById('logcatLevelSelect');
  const filterInput = document.getElementById('logcatFilterInput');
  const startBtn = document.getElementById('logcatStartBtn');
  const stopBtn = document.getElementById('logcatStopBtn');
  const followBtn = document.getElementById('logcatFollowBtn');
  const copyBtn = document.getElementById('logcatCopyBtn');
  const clearBtn = document.getElementById('logcatClearBtn');
  const statusBadge = document.getElementById('logcatStatusBadge');
  const logcatOut = document.getElementById('logcatOutput');

  // Storage elements
  const storageScanBtn = document.getElementById('storageScanBtn');
  const prefsList = document.getElementById('prefsList');
  const dbList = document.getElementById('dbList');
  const prefsCount = document.getElementById('prefsCount');
  const dbCount = document.getElementById('dbCount');
  const viewerTitle = document.getElementById('storageViewerTitle');
  const viewerBody = document.getElementById('storageViewerBody');
  const storageCopyBtn = document.getElementById('storageCopyBtn');

  // Tab switching
  document.querySelectorAll('[data-insp-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-insp-tab');
      document.querySelectorAll('[data-insp-tab]').forEach((b) => {
        const active = b.getAttribute('data-insp-tab') === target;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      document.querySelectorAll('[data-insp-panel]').forEach((p) => {
        p.classList.toggle('is-active', p.getAttribute('data-insp-panel') === target);
      });
    });
  });

  // Shared package cache
  function renderPackages(packages, save = true) {
    if (!pkgList) return;
    pkgList.innerHTML = '';
    packages.forEach((p) => {
      const parts = p.split(' - ');
      const opt = document.createElement('option');
      opt.value = parts.length >= 2 ? parts[1] : p;
      opt.label = p;
      pkgList.appendChild(opt);
    });
    if (pkgInput && !pkgInput.value) {
      const saved = sessionStorage.getItem(PKG_SELECTED_KEY);
      if (saved) pkgInput.value = saved;
    }
    if (save && packages.length) {
      try { sessionStorage.setItem(PKG_CACHE_KEY, JSON.stringify({ ts: Date.now(), packages })); } catch (e) {}
    }
  }

  function fetchPackages(silent = false) {
    if (!silent && refreshPkgsBtn) refreshPkgsBtn.disabled = true;
    fetch('/get-packages')
      .then((r) => r.json())
      .then((data) => {
        if (data.success && Array.isArray(data.packages)) renderPackages(data.packages, true);
      })
      .catch(() => {})
      .finally(() => { if (!silent && refreshPkgsBtn) refreshPkgsBtn.disabled = false; });
  }

  function initPackages() {
    let restored = false;
    let fresh = false;
    try {
      const raw = sessionStorage.getItem(PKG_CACHE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.packages) && parsed.packages.length) {
          renderPackages(parsed.packages, false);
          restored = true;
          fresh = (Date.now() - (parsed.ts || 0)) < PKG_CACHE_TTL_MS;
        }
      }
    } catch (e) {}
    if (!restored) fetchPackages(false);
    else if (!fresh) fetchPackages(true);
  }

  refreshPkgsBtn.addEventListener('click', () => fetchPackages(false));
  pkgInput.addEventListener('change', () => {
    if (pkgInput.value.trim()) {
      try { sessionStorage.setItem(PKG_SELECTED_KEY, pkgInput.value.trim()); } catch (e) {}
    }
  });
  window.addEventListener('fsr:device-change', () => fetchPackages(false));

  // Logcat live stream
  function applyLogcatFilter() {
    const q = (filterInput.value || '').trim().toLowerCase();
    Array.from(logcatOut.querySelectorAll('.obs-logcat-line')).forEach((el) => {
      el.classList.toggle('obs-log-hidden', q.length > 0 && !el.textContent.toLowerCase().includes(q));
    });
  }

  socket.on('logcat_line', (data) => {
    const line = data.line || '';
    const el = document.createElement('div');
    el.className = 'obs-logcat-line';
    if (/\sE\//.test(line) || line.includes('[FSR-LOGCAT-ERROR]')) el.style.color = 'var(--obs-red)';
    else if (/\sW\//.test(line)) el.style.color = 'var(--obs-amber)';
    else if (/\sI\//.test(line)) el.style.color = 'var(--obs-green)';
    el.textContent = line;

    const q = (filterInput.value || '').trim().toLowerCase();
    if (q && !line.toLowerCase().includes(q)) el.classList.add('obs-log-hidden');

    logcatOut.appendChild(el);
    // Cap DOM lines at 1500 to keep UI snappy
    if (logcatOut.children.length > 1500) {
      logcatOut.removeChild(logcatOut.firstChild);
    }
    if (followLogcat) logcatOut.scrollTop = logcatOut.scrollHeight;
  });

  socket.on('logcat_status', (data) => {
    const running = Boolean(data && data.running);
    startBtn.disabled = running;
    stopBtn.disabled = !running;
    statusBadge.textContent = running ? 'Streaming' : 'Stopped';
    statusBadge.className = 'badge ' + (running ? 'bg-success' : 'bg-secondary');
  });

  startBtn.addEventListener('click', () => {
    logcatOut.innerHTML = '';
    fetch('/api/inspector/logcat/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package: pkgInput.value.trim(),
        level: levelSelect.value,
      }),
    });
  });

  stopBtn.addEventListener('click', () => {
    fetch('/api/inspector/logcat/stop', { method: 'POST' });
  });

  filterInput.addEventListener('input', applyLogcatFilter);
  followBtn.addEventListener('click', () => {
    followLogcat = !followLogcat;
    followBtn.classList.toggle('is-active', followLogcat);
    if (followLogcat) logcatOut.scrollTop = logcatOut.scrollHeight;
  });
  clearBtn.addEventListener('click', () => { logcatOut.innerHTML = ''; });
  copyBtn.addEventListener('click', () => {
    const visible = Array.from(logcatOut.querySelectorAll('.obs-logcat-line:not(.obs-log-hidden)'))
      .map((el) => el.textContent).join('\n');
    navigator.clipboard?.writeText(visible);
  });

  // App Storage Inspector
  function openPrefsFile(pkg, fname) {
    viewerTitle.innerHTML = `<i class="bi bi-file-earmark-code me-1"></i> shared_prefs/${fname}`;
    viewerBody.innerHTML = '<div class="text-muted small">Reading XML...</div>';
    storageCopyBtn.disabled = true;
    fetch(`/api/inspector/storage/prefs?package=${encodeURIComponent(pkg)}&file=${encodeURIComponent(fname)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) {
          viewerBody.innerHTML = `<div class="text-danger small">${data.error || 'Failed to read file'}</div>`;
          return;
        }
        lastViewerText = data.content || '';
        const pre = document.createElement('pre');
        pre.textContent = lastViewerText;
        viewerBody.innerHTML = '';
        viewerBody.appendChild(pre);
        storageCopyBtn.disabled = false;
      });
  }

  function openDbFile(pkg, fname) {
    viewerTitle.innerHTML = `<i class="bi bi-database me-1"></i> databases/${fname}`;
    viewerBody.innerHTML = '<div class="text-muted small">Pulling &amp; reading SQLite database...</div>';
    storageCopyBtn.disabled = true;
    fetch(`/api/inspector/storage/db?package=${encodeURIComponent(pkg)}&file=${encodeURIComponent(fname)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) {
          viewerBody.innerHTML = `<div class="text-danger small">${data.error || 'Failed to read database'}</div>`;
          return;
        }
        lastViewerText = JSON.stringify(data.tables || [], null, 2);
        storageCopyBtn.disabled = false;
        const tables = data.tables || [];
        if (!tables.length) {
          viewerBody.innerHTML = '<div class="text-muted small">No user tables found in this SQLite database.</div>';
          return;
        }
        viewerBody.innerHTML = '';
        tables.forEach((tbl) => {
          const section = document.createElement('div');
          section.className = 'mb-4';
          const h = document.createElement('div');
          h.className = 'fw-semibold small mb-2';
          h.textContent = `Table: ${tbl.name} (${tbl.row_count} rows shown)`;
          section.appendChild(h);

          const wrap = document.createElement('div');
          wrap.className = 'table-responsive';
          const table = document.createElement('table');
          table.className = 'table table-sm table-bordered mb-0';
          const thead = document.createElement('thead');
          const trHead = document.createElement('tr');
          (tbl.columns || []).forEach((col) => {
            const th = document.createElement('th');
            th.textContent = col;
            trHead.appendChild(th);
          });
          thead.appendChild(trHead);
          table.appendChild(thead);

          const tbody = document.createElement('tbody');
          (tbl.rows || []).forEach((row) => {
            const tr = document.createElement('tr');
            row.forEach((cell) => {
              const td = document.createElement('td');
              td.textContent = cell.length > 180 ? cell.slice(0, 180) + '…' : cell;
              tr.appendChild(td);
            });
            tbody.appendChild(tr);
          });
          table.appendChild(tbody);
          wrap.appendChild(table);
          section.appendChild(wrap);
          viewerBody.appendChild(section);
        });
      });
  }

  storageScanBtn.addEventListener('click', () => {
    const pkg = pkgInput.value.trim();
    if (!pkg) {
      alert('Please enter or select a target package first.');
      return;
    }
    storageScanBtn.disabled = true;
    prefsList.innerHTML = '<div class="list-group-item small text-muted">Scanning...</div>';
    dbList.innerHTML = '<div class="list-group-item small text-muted">Scanning...</div>';

    fetch(`/api/inspector/storage/list?package=${encodeURIComponent(pkg)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) {
          prefsList.innerHTML = `<div class="list-group-item small text-danger">${data.error}</div>`;
          dbList.innerHTML = '';
          return;
        }
        const prefs = data.shared_prefs || [];
        const dbs = data.databases || [];
        prefsCount.textContent = String(prefs.length);
        dbCount.textContent = String(dbs.length);

        prefsList.innerHTML = prefs.length ? '' : '<div class="list-group-item small text-muted">No SharedPreferences found.</div>';
        prefs.forEach((fname) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'list-group-item list-group-item-action small text-truncate';
          btn.textContent = fname;
          btn.onclick = () => openPrefsFile(pkg, fname);
          prefsList.appendChild(btn);
        });

        dbList.innerHTML = dbs.length ? '' : '<div class="list-group-item small text-muted">No SQLite databases found.</div>';
        dbs.forEach((fname) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'list-group-item list-group-item-action small text-truncate';
          btn.textContent = fname;
          btn.onclick = () => openDbFile(pkg, fname);
          dbList.appendChild(btn);
        });
      })
      .finally(() => { storageScanBtn.disabled = false; });
  });

  storageCopyBtn.addEventListener('click', () => {
    if (lastViewerText) navigator.clipboard?.writeText(lastViewerText);
  });

  initPackages();
})();
