/* MCP Servers page controller: configure, probe, enable, import, call tools */
(function () {
  let servers = [];
  let importSources = [];
  let activeId = null;

  const $ = (id) => document.getElementById(id);
  const listEl = $('mcpServerList');
  const countBadge = $('mcpCountBadge');
  const searchInput = $('mcpSearchInput');
  const feedbackEl = $('mcpFeedback');
  const statusHint = $('mcpStatusHint');
  const importBox = $('mcpImportBox');

  const idInput = $('mcpServerId');
  const nameInput = $('mcpNameInput');
  const slugInput = $('mcpIdInput');
  const catInput = $('mcpCategoryInput');
  const descInput = $('mcpDescInput');
  const transportInput = $('mcpTransportInput');
  const timeoutInput = $('mcpTimeoutInput');
  const enabledInput = $('mcpEnabledInput');
  const listToolsInput = $('mcpListToolsInput');
  const stdioFields = $('mcpStdioFields');
  const httpFields = $('mcpHttpFields');
  const commandInput = $('mcpCommandInput');
  const argsInput = $('mcpArgsInput');
  const cwdInput = $('mcpCwdInput');
  const envInput = $('mcpEnvInput');
  const urlInput = $('mcpUrlInput');
  const headersInput = $('mcpHeadersInput');

  const editorTitle = $('mcpEditorTitle');
  const saveBtn = $('mcpSaveBtn');
  const testBtn = $('mcpTestBtn');
  const deleteBtn = $('mcpDeleteBtn');
  const exportBtn = $('mcpExportBtn');
  const newBtn = $('mcpNewBtn');
  const importBtn = $('mcpImportBtn');

  const toolCount = $('mcpToolCount');
  const toolSearch = $('mcpToolSearch');
  const toolList = $('mcpToolList');
  const callToolInput = $('mcpCallToolInput');
  const callArgsInput = $('mcpCallArgsInput');
  const callHint = $('mcpCallHint');
  const callBtn = $('mcpCallBtn');
  const callOutput = $('mcpCallOutput');

  function showFeedback(msg, kind) {
    feedbackEl.style.display = 'block';
    feedbackEl.className = `alert py-2 px-3 mb-0 small alert-${kind || 'info'}`;
    feedbackEl.textContent = msg;
  }

  function clearFeedback() {
    feedbackEl.style.display = 'none';
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function parseArgsLine(text) {
    // shlex-like split: respects single/double quotes
    const out = [];
    let cur = '';
    let quote = null;
    let has = false;
    for (const ch of String(text || '')) {
      if (quote) {
        if (ch === quote) { quote = null; } else { cur += ch; }
        continue;
      }
      if (ch === '"' || ch === "'") { quote = ch; has = true; continue; }
      if (/\s/.test(ch)) {
        if (cur || has) { out.push(cur); cur = ''; has = false; }
        continue;
      }
      cur += ch;
    }
    if (cur || has) out.push(cur);
    return out;
  }

  function formatArgs(args) {
    return (args || []).map((a) => (/[\s"']/.test(a) ? JSON.stringify(a) : a)).join(' ');
  }

  function parseMap(text, sep) {
    const obj = {};
    String(text || '').split('\n').forEach((line) => {
      const idx = line.indexOf(sep);
      if (idx <= 0) return;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + sep.length).trim();
      if (k) obj[k] = v;
    });
    return obj;
  }

  function formatMap(obj, sep) {
    return Object.keys(obj || {}).map((k) => `${k}${sep}${obj[k]}`).join('\n');
  }

  function syncTransportFields() {
    const isHttp = transportInput.value === 'http';
    stdioFields.style.display = isHttp ? 'none' : '';
    httpFields.style.display = isHttp ? '' : 'none';
  }

  transportInput.addEventListener('change', syncTransportFields);

  function updateCallState() {
    const srv = servers.find((s) => s.id === activeId);
    const enabled = !!(srv && srv.enabled);
    callBtn.disabled = !enabled || !callToolInput.value.trim();
    callHint.textContent = enabled
      ? 'Panggilan nyata ke server MCP; hasil ditampilkan di bawah.'
      : 'Server harus Enabled untuk memanggil tool.';
  }

  function renderTools() {
    const srv = servers.find((s) => s.id === activeId);
    const tools = (srv && srv.tools) || [];
    toolCount.textContent = tools.length;
    const q = (toolSearch.value || '').trim().toLowerCase();
    const filtered = tools.filter((t) => !q || (t.name || '').toLowerCase().includes(q) || (t.description || '').toLowerCase().includes(q));
    toolList.innerHTML = '';
    if (!filtered.length) {
      toolList.innerHTML = `<div class="text-muted small p-2">${tools.length ? 'Tidak ada tool yang cocok.' : 'Belum ada tool. Klik Test / Probe untuk memuat daftar tool.'}</div>`;
      return;
    }
    filtered.forEach((t) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'obs-preset-card w-100 text-start';
      btn.innerHTML = `<div class="fw-semibold small">${escapeHtml(t.name)}</div><small class="text-muted">${escapeHtml((t.description || '').slice(0, 140))}</small>`;
      btn.title = t.description || t.name;
      btn.onclick = () => {
        callToolInput.value = t.name;
        updateCallState();
      };
      toolList.appendChild(btn);
    });
  }

  toolSearch.addEventListener('input', renderTools);
  callToolInput.addEventListener('input', updateCallState);

  function formatStatus(srv) {
    if (!srv) return 'Belum diuji.';
    const st = srv.status || {};
    if (!st.at) return srv.enabled ? 'Enabled - belum diuji.' : 'Disabled - belum diuji.';
    const when = new Date(st.at * 1000).toLocaleTimeString();
    if (st.ok) {
      const info = st.server_info || {};
      return `OK ${when} - ${info.name || 'server'} ${info.version || ''} (${st.tool_count || 0} tool)`;
    }
    return `Gagal ${when} - ${st.error || 'unknown error'}`;
  }

  function populateEditor(srv) {
    clearFeedback();
    callOutput.textContent = '// output';
    if (!srv) {
      activeId = null;
      idInput.value = '';
      nameInput.value = '';
      slugInput.value = '';
      catInput.value = 'Custom';
      descInput.value = '';
      transportInput.value = 'stdio';
      timeoutInput.value = 30;
      enabledInput.checked = false;
      listToolsInput.checked = true;
      commandInput.value = '';
      argsInput.value = '';
      cwdInput.value = '';
      envInput.value = '';
      urlInput.value = '';
      headersInput.value = '';
      editorTitle.innerHTML = '<i class="bi bi-plus-circle me-1"></i> New MCP Server';
      statusHint.textContent = 'Isi konfigurasi lalu Save. Test / Probe tersedia setelah server disimpan.';
      testBtn.disabled = true;
      deleteBtn.disabled = true;
      exportBtn.disabled = true;
      callBtn.disabled = true;
      callToolInput.value = '';
      syncTransportFields();
      renderTools();
      updateCallState();
      return;
    }

    activeId = srv.id;
    idInput.value = srv.id;
    nameInput.value = srv.name || '';
    slugInput.value = srv.id;
    catInput.value = srv.category || 'Custom';
    descInput.value = srv.description || '';
    transportInput.value = srv.transport || 'stdio';
    timeoutInput.value = srv.timeout || 30;
    enabledInput.checked = !!srv.enabled;
    listToolsInput.checked = srv.list_tools !== false;
    commandInput.value = srv.command || '';
    argsInput.value = formatArgs(srv.args);
    cwdInput.value = srv.cwd || '';
    envInput.value = formatMap(srv.env, '=');
    urlInput.value = srv.url || '';
    headersInput.value = formatMap(srv.headers, ': ');
    editorTitle.innerHTML = `<i class="bi bi-plug me-1"></i> ${escapeHtml(srv.name)} <small class="text-muted fw-normal">${srv.builtin ? '(builtin)' : ''}</small>`;
    statusHint.textContent = formatStatus(srv);
    testBtn.disabled = false;
    deleteBtn.disabled = false;
    exportBtn.disabled = false;
    callToolInput.value = '';
    syncTransportFields();
    renderTools();
    updateCallState();
  }

  function renderList() {
    const q = (searchInput.value || '').trim().toLowerCase();
    const filtered = servers.filter((s) => {
      if (!q) return true;
      const toolNames = (s.tools || []).map((t) => t.name).join(' ');
      return [s.id, s.name, s.category, s.description, s.command, s.url, toolNames].join(' ').toLowerCase().includes(q);
    });
    const enabledCount = servers.filter((s) => s.enabled).length;
    countBadge.textContent = `${filtered.length} / ${servers.length} (${enabledCount} on)`;
    listEl.innerHTML = '';
    if (!filtered.length) {
      listEl.innerHTML = '<div class="text-muted small p-2">No matching servers.</div>';
      return;
    }
    filtered.forEach((srv) => {
      const st = srv.status || {};
      const dot = !st.at ? 'bg-secondary' : (st.ok ? 'bg-success' : 'bg-danger');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'obs-preset-card w-100' + (srv.id === activeId ? ' is-selected' : '');
      btn.innerHTML = `
        <div class="d-flex justify-content-between align-items-center gap-2 w-100">
          <span class="fw-semibold text-start"><span class="badge rounded-pill ${dot} me-1">&nbsp;</span>${escapeHtml(srv.name)}</span>
          <span class="badge ${srv.enabled ? 'bg-success' : 'bg-secondary'}">${srv.enabled ? 'on' : 'off'}</span>
        </div>
        <div class="d-flex justify-content-between align-items-center gap-2 w-100 mt-1">
          <small class="text-muted text-start">${escapeHtml(srv.category || 'Custom')} &middot; ${escapeHtml(srv.transport)}</small>
          <small class="text-muted">${srv.tool_count || 0} tools</small>
        </div>
        <small class="text-muted text-start mt-1">${escapeHtml((srv.description || '').slice(0, 110))}</small>
      `;
      btn.onclick = () => {
        populateEditor(srv);
        renderList();
      };
      listEl.appendChild(btn);
    });
  }

  function loadServers(selectId) {
    return fetch('/api/mcp/servers')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        servers = data.servers || [];
        importSources = data.import_sources || [];
        const targetId = selectId || activeId || (servers[0] && servers[0].id);
        const found = servers.find((s) => s.id === targetId);
        populateEditor(found || servers[0] || null);
        renderList();
      })
      .catch((e) => showFeedback(e.message, 'danger'));
  }

  function collectPayload() {
    const isHttp = transportInput.value === 'http';
    const payload = {
      id: slugInput.value.trim() || undefined,
      name: nameInput.value.trim(),
      category: catInput.value.trim() || 'Custom',
      description: descInput.value.trim(),
      transport: transportInput.value,
      timeout: parseInt(timeoutInput.value, 10) || 30,
      enabled: enabledInput.checked,
      list_tools: listToolsInput.checked,
    };
    if (isHttp) {
      payload.url = urlInput.value.trim();
      payload.headers = parseMap(headersInput.value, ':');
    } else {
      payload.command = commandInput.value.trim();
      payload.args = parseArgsLine(argsInput.value);
      payload.cwd = cwdInput.value.trim();
      payload.env = parseMap(envInput.value, '=');
    }
    return payload;
  }

  saveBtn.addEventListener('click', () => {
    const payload = collectPayload();
    if (!payload.name) { showFeedback('Name wajib diisi.', 'warning'); return; }
    saveBtn.disabled = true;
    fetch('/api/mcp/servers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success && data.server) {
          showFeedback(`Saved ${data.server.id} (config/mcp_servers.json)`, 'success');
          loadServers(data.server.id);
        } else {
          showFeedback(data.error || 'Failed to save server', 'danger');
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'))
      .finally(() => { saveBtn.disabled = false; });
  });

  testBtn.addEventListener('click', () => {
    if (!activeId) return;
    testBtn.disabled = true;
    showFeedback(`Probing ${activeId}...`, 'info');
    fetch(`/api/mcp/servers/${encodeURIComponent(activeId)}/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          const info = data.server_info || {};
          showFeedback(`Probe OK: ${info.name || activeId} ${info.version || ''} - ${(data.tools || []).length} tools in ${data.elapsed_ms} ms`, 'success');
        } else {
          showFeedback(`Probe gagal: ${data.error || 'unknown error'}`, 'danger');
        }
        return loadServers(activeId);
      })
      .catch((e) => showFeedback(e.message, 'danger'))
      .finally(() => { testBtn.disabled = false; });
  });

  deleteBtn.addEventListener('click', () => {
    const srv = servers.find((s) => s.id === activeId);
    if (!srv) return;
    const msg = srv.builtin ? `Reset builtin server "${srv.id}" to defaults?` : `Delete MCP server "${srv.id}"?`;
    if (!confirm(msg)) return;
    fetch(`/api/mcp/servers/${encodeURIComponent(srv.id)}`, { method: 'DELETE' })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          showFeedback(data.reset ? `Builtin ${srv.id} direset.` : `Deleted ${srv.id}.`, 'success');
          loadServers();
        } else {
          showFeedback(data.error || 'Delete failed', 'danger');
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'));
  });

  exportBtn.addEventListener('click', () => {
    if (!activeId) return;
    fetch(`/api/mcp/servers/${encodeURIComponent(activeId)}/export`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) { showFeedback(data.error || 'Export failed', 'danger'); return; }
        const text = `# OpenCode (~/.config/opencode/opencode.json)\n${JSON.stringify(data.opencode, null, 2)}\n\n# Claude Desktop (claude_desktop_config.json)\n${JSON.stringify(data.claude_desktop, null, 2)}`;
        if (navigator.clipboard) {
          navigator.clipboard.writeText(text).then(
            () => showFeedback('Snippet OpenCode + Claude Desktop disalin ke clipboard.', 'success'),
            () => { window.prompt('Copy snippet:', text); }
          );
        } else {
          window.prompt('Copy snippet:', text);
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'));
  });

  newBtn.addEventListener('click', () => {
    populateEditor(null);
    // keep list selection cleared visually
    activeId = null;
    renderList();
    nameInput.focus();
  });

  function renderImportBox() {
    const lines = importSources.map((s) => {
      const state = s.exists ? `${s.server_count} server` : 'tidak ada file';
      return `<li><code>${escapeHtml(s.label)}</code> - ${escapeHtml(state)} <small class="text-muted">${escapeHtml(s.path)}</small></li>`;
    });
    importBox.style.display = 'block';
    importBox.innerHTML = `<div class="fw-semibold mb-1"><i class="bi bi-box-arrow-in-down me-1"></i>Sumber import lokal</div><ul class="mb-2 ps-3">${lines.join('')}</ul><button type="button" class="btn btn-sm btn-primary" id="mcpDoImportBtn"><i class="bi bi-download me-1"></i> Import sekarang</button><span id="mcpImportResult" class="ms-2"></span>`;
    const btn = $('mcpDoImportBtn');
    if (btn) {
      btn.addEventListener('click', () => {
        btn.disabled = true;
        fetch('/api/mcp/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        })
          .then((r) => r.json())
          .then((data) => {
            const imported = data.imported || [];
            const skipped = data.skipped || [];
            const res = $('mcpImportResult');
            if (res) {
              res.innerHTML = `<span class="text-success">${imported.length} diimpor</span>, <span class="text-muted">${skipped.length} dilewati</span>` +
                (skipped.length ? ` <small class="text-muted">(${escapeHtml(skipped.slice(0, 4).map((x) => `${x.name || x.source}: ${x.reason || x.error}`).join('; '))})</small>` : '');
            }
            loadServers(imported[0] && imported[0].id);
          })
          .catch((e) => showFeedback(e.message, 'danger'))
          .finally(() => { btn.disabled = false; });
      });
    }
  }

  importBtn.addEventListener('click', () => {
    if (importBox.style.display === 'block') {
      importBox.style.display = 'none';
      return;
    }
    fetch('/api/mcp/servers')
      .then((r) => r.json())
      .then((data) => {
        importSources = data.import_sources || [];
        renderImportBox();
      })
      .catch((e) => showFeedback(e.message, 'danger'));
  });

  callBtn.addEventListener('click', () => {
    if (!activeId) return;
    let argsObj;
    try {
      argsObj = JSON.parse(callArgsInput.value || '{}');
    } catch (e) {
      showFeedback(`Arguments bukan JSON valid: ${e.message}`, 'danger');
      return;
    }
    callBtn.disabled = true;
    callOutput.textContent = '// calling...';
    fetch(`/api/mcp/servers/${encodeURIComponent(activeId)}/call`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: callToolInput.value.trim(), arguments: argsObj }),
    })
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) {
          callOutput.textContent = `ERROR: ${data.error || 'call failed'}`;
          return;
        }
        const head = `// ${activeId} / ${callToolInput.value.trim()} (${data.elapsed_ms} ms)${data.is_error ? ' [tool error]' : ''}\n`;
        callOutput.textContent = head + (data.text || JSON.stringify(data.result, null, 2));
      })
      .catch((e) => { callOutput.textContent = `ERROR: ${e.message}`; })
      .finally(() => updateCallState());
  });

  searchInput.addEventListener('input', renderList);
  loadServers();
})();
