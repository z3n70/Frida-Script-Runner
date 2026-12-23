/* RE Toolkit UI controller */
(function () {
  const socket = io.connect(window.location.protocol + '//' + window.location.hostname + ':' + window.location.port);

  const toolList = document.getElementById('reToolList');
  const toolCount = document.getElementById('reToolCount');
  const detailTitle = document.getElementById('reDetailTitle');
  const actionBar = document.getElementById('reActionBar');
  const toolMeta = document.getElementById('reToolMeta');
  const prereqsEl = document.getElementById('rePrereqs');
  const runForm = document.getElementById('reRunForm');
  const output = document.getElementById('reOutput');
  const runStatus = document.getElementById('reRunStatus');
  const clearOutput = document.getElementById('reClearOutput');
  const refreshBtn = document.getElementById('reRefreshBtn');
  const refreshArtifacts = document.getElementById('reRefreshArtifacts');
  const artifactRows = document.getElementById('reArtifactRows');

  let tools = [];
  let prereqs = {};
  let activeId = null;
  let activeRunId = null;
  let outputLines = [];

  function setStatus(label, cls) {
    runStatus.textContent = label;
    runStatus.className = `badge bg-${cls || 'secondary'}`;
  }

  function renderOutput() {
    output.textContent = outputLines.length ? outputLines.join('\n') : 'No output yet.';
    output.scrollTop = output.scrollHeight;
  }

  function appendOutput(line) {
    outputLines.push(line);
    if (outputLines.length > 1500) outputLines = outputLines.slice(-1200);
    renderOutput();
  }

  clearOutput.addEventListener('click', () => { outputLines = []; renderOutput(); });

  function activeTool() {
    return tools.find((t) => t.id === activeId);
  }

  function renderToolList() {
    toolCount.textContent = `${tools.length} tools`;
    toolList.innerHTML = '';
    tools.forEach((t) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'obs-preset-card text-start' + (t.id === activeId ? ' is-selected' : '');
      btn.innerHTML = `
        <div class="d-flex justify-content-between align-items-center w-100">
          <span class="fw-semibold"><i class="bi bi-${t.icon || 'box'} text-primary me-1"></i>${t.name}</span>
          <span class="badge bg-${t.cloned ? 'success' : 'secondary'}">${t.cloned ? 'cloned' : 'not cloned'}</span>
        </div>
        <small class="text-muted mt-1">${t.description || ''}</small>
        <span class="badge bg-primary align-self-start mt-1">${t.badge || t.kind}</span>
      `;
      btn.addEventListener('click', () => selectTool(t.id));
      toolList.appendChild(btn);
    });
  }

  function renderPrereqs(id) {
    prereqsEl.innerHTML = '';
    const map = prereqs[id] || {};
    Object.entries(map).forEach(([bin, ok]) => {
      const b = document.createElement('span');
      b.className = `badge ${ok ? 'text-bg-success' : 'text-bg-danger'} font-monospace fw-normal`;
      b.textContent = `${ok ? '✓' : '✗'} ${bin}`;
      prereqsEl.appendChild(b);
    });
  }

  function renderForm(tool) {
    runForm.innerHTML = '';
    const inputs = tool.inputs || [];
    if (!inputs.length && tool.kind === 'native') {
      runForm.classList.add('d-none');
      return;
    }
    runForm.classList.remove('d-none');
    inputs.forEach((inp) => {
      const col = document.createElement('div');
      col.className = inp.type === 'bool' ? 'col-md-4' : 'col-md-6';
      const id = `reInput_${inp.name}`;
      if (inp.type === 'bool') {
        col.innerHTML = `<div class="form-check mt-4"><input class="form-check-input" type="checkbox" id="${id}" data-name="${inp.name}"><label class="form-check-label small" for="${id}">${inp.label}</label></div>`;
      } else if (inp.type === 'select') {
        col.innerHTML = `<label class="form-label small" for="${id}">${inp.label}</label><select class="form-select form-select-sm" id="${id}" data-name="${inp.name}">${(inp.options || []).map((o) => `<option value="${o}"${o === inp.default ? ' selected' : ''}>${o}</option>`).join('')}</select>`;
      } else {
        col.innerHTML = `<label class="form-label small" for="${id}">${inp.label}</label><input type="text" class="form-control form-control-sm" id="${id}" data-name="${inp.name}" placeholder="${inp.placeholder || ''}" value="${inp.default || ''}">`;
      }
      runForm.appendChild(col);
    });
  }

  function collectValues() {
    const values = {};
    runForm.querySelectorAll('[data-name]').forEach((el) => {
      values[el.dataset.name] = el.type === 'checkbox' ? el.checked : el.value.trim();
    });
    return values;
  }

  function renderActions(tool) {
    actionBar.innerHTML = '';
    const add = (action, label, icon, cls) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn btn-sm ${cls || 'btn-outline-secondary'}`;
      b.innerHTML = `<i class="bi bi-${icon}"></i> ${label}`;
      b.addEventListener('click', () => doAction(tool, action));
      actionBar.appendChild(b);
    };
    add('clone', tool.cloned ? 'Pull' : 'Clone', tool.cloned ? 'arrow-down-circle' : 'cloud-download', 'btn-outline-primary');
    if (tool.kind === 'python') {
      add('setup', 'Install deps', 'box-seam');
      if (tool.cloned) add('run', 'Run', 'play-fill', 'btn-primary');
    } else if (tool.cloned) {
      add('build', 'Build', 'hammer', 'btn-primary');
      if (tool.actions.includes('deploy')) add('deploy', 'Deploy', 'phone');
      if (tool.actions.includes('run')) add('run', 'Run', 'play-fill');
    }
  }

  function selectTool(id) {
    activeId = id;
    const tool = activeTool();
    if (!tool) return;
    renderToolList();
    detailTitle.innerHTML = `<i class="bi bi-${tool.icon || 'box'} me-1"></i> ${tool.name}`;
    toolMeta.innerHTML = `
      <div>${tool.description || ''}</div>
      <div class="mt-1"><a href="${tool.repo}" target="_blank" rel="noopener">${tool.repo}</a></div>
      <div class="mt-1">Path: <code>${tool.path || '(not cloned)'}</code></div>
      ${tool.requires ? `<div class="mt-1 text-warning"><i class="bi bi-exclamation-triangle"></i> ${tool.requires}</div>` : ''}
    `;
    renderPrereqs(id);
    renderForm(tool);
    renderActions(tool);
    loadArtifacts();
  }

  function doAction(tool, action) {
    let url;
    let body;
    if (action === 'clone') {
      url = `/api/re-tools/${tool.id}/clone`;
      body = {};
    } else if (action === 'setup') {
      url = `/api/re-tools/${tool.id}/setup`;
      body = {};
    } else {
      url = `/api/re-tools/${tool.id}/run`;
      body = { action, values: collectValues() };
    }
    setStatus('Starting...', 'warning');
    fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) {
          setStatus('Error', 'danger');
          appendOutput('[error] ' + (data.error || 'unknown error'));
          return;
        }
        activeRunId = data.run_id;
        setStatus('Running', 'warning');
        outputLines = [];
        renderOutput();
      })
      .catch((err) => {
        setStatus('Error', 'danger');
        appendOutput('[error] ' + err.message);
      });
  }

  socket.on('re_tool_output', (msg) => {
    if (msg.run_id !== activeRunId) return;
    const prefix = msg.stream === 'command' ? '' : msg.stream === 'error' ? '[stderr] ' : '';
    appendOutput(prefix + msg.line);
  });

  socket.on('re_tool_done', (msg) => {
    if (msg.run_id !== activeRunId) return;
    setStatus(msg.status, msg.status === 'success' ? 'success' : 'danger');
    loadTools();
    loadArtifacts();
  });

  function loadTools() {
    fetch('/api/re-tools')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        tools = data.tools || [];
        prereqs = data.prereqs || {};
        renderToolList();
        if (activeId) {
          const t = activeTool();
          if (t) {
            renderPrereqs(t.id);
            renderActions(t);
          }
        }
      });
  }

  function loadArtifacts() {
    if (!activeId) return;
    artifactRows.innerHTML = '<tr><td colspan="3" class="text-muted small">Loading...</td></tr>';
    fetch(`/api/re-tools/${activeId}/artifacts`)
      .then((r) => r.json())
      .then((data) => {
        const entries = data.entries || [];
        if (!entries.length) {
          artifactRows.innerHTML = '<tr><td colspan="3" class="text-muted small">No artifacts.</td></tr>';
          return;
        }
        artifactRows.innerHTML = '';
        entries.forEach((e) => {
          const tr = document.createElement('tr');
          const size = e.size > 1024 ? `${(e.size / 1024).toFixed(1)} KB` : `${e.size} B`;
          tr.innerHTML = `<td class="small font-monospace">${e.path}</td><td class="small">${size}</td>
            <td><button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1"><i class="bi bi-eye"></i></button></td>`;
          tr.querySelector('button').addEventListener('click', () => openFile(e.path));
          artifactRows.appendChild(tr);
        });
      })
      .catch(() => { artifactRows.innerHTML = '<tr><td colspan="3" class="text-muted small">Failed to load.</td></tr>'; });
  }

  function openFile(path) {
    fetch(`/api/re-tools/${activeId}/file?path=${encodeURIComponent(path)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) { appendOutput('[error] ' + (data.error || 'cannot read file')); return; }
        outputLines = [`===== ${path} =====`, data.content];
        renderOutput();
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm btn-outline-primary mt-2 align-self-start';
        btn.innerHTML = '<i class="bi bi-send"></i> Send to Script Runner';
        btn.addEventListener('click', () => {
          try {
            localStorage.setItem('fsr.pendingScript', JSON.stringify({ name: path, content: data.content }));
            window.open('/', '_blank');
          } catch (err) { appendOutput('[error] ' + err.message); }
        });
        output.parentElement.insertBefore(btn, output.nextSibling);
        const prev = document.getElementById('reSendToRunner');
        if (prev) prev.remove();
        btn.id = 'reSendToRunner';
      });
  }

  refreshBtn.addEventListener('click', loadTools);
  refreshArtifacts.addEventListener('click', loadArtifacts);

  /* ---- Target integration: pull APK, extract libs, send to runner ---- */
  const pullApkBtn = document.getElementById('rePullApkBtn');
  const extractLibsBtn = document.getElementById('reExtractLibsBtn');
  const targetPackageInput = document.getElementById('reTargetPackage');

  pullApkBtn.addEventListener('click', () => {
    const pkg = (targetPackageInput.value || '').trim();
    if (!pkg) { appendOutput('[error] isi target package dulu'); return; }
    pullApkBtn.disabled = true;
    appendOutput(`[pull] ${pkg} ...`);
    fetch('/api/re-tools/pull-apk', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: pkg }),
    })
      .then((r) => r.json())
      .then((data) => {
        pullApkBtn.disabled = false;
        if (!data.success) { appendOutput('[error] ' + (data.error || 'pull failed')); return; }
        appendOutput(`[pull] ${data.apks.length} APK -> ${data.dir}`);
        appendOutput(`[pull] base: ${data.base_apk}`);
        fillTarget(data.base_apk);
      })
      .catch((err) => { pullApkBtn.disabled = false; appendOutput('[error] ' + err.message); });
  });

  extractLibsBtn.addEventListener('click', () => {
    const apkPath = (window.__lastPulledApk || '').trim();
    if (!apkPath) { appendOutput('[error] pull APK dulu'); return; }
    extractLibsBtn.disabled = true;
    fetch('/api/re-tools/extract-libs', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apk_path: apkPath }),
    })
      .then((r) => r.json())
      .then((data) => {
        extractLibsBtn.disabled = false;
        if (!data.success) { appendOutput('[error] ' + (data.error || 'extract failed')); return; }
        appendOutput(`[libs] ${data.files} .so -> ${data.lib_dir}`);
        fillTarget(data.lib_dir);
      })
      .catch((err) => { extractLibsBtn.disabled = false; appendOutput('[error] ' + err.message); });
  });

  function fillTarget(path) {
    window.__lastPulledApk = path;
    const tool = activeTool();
    const targetField = runForm.querySelector('[data-name="target"]') || runForm.querySelector('[data-name="lib_dir"]');
    if (targetField) targetField.value = path;
    if (tool) appendOutput(`[target] ${path}`);
  }

  loadTools();
})();
