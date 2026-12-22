/* Autonomous Pentest Agent UI controller */
(function () {
  const socket = io.connect(window.location.protocol + '//' + window.location.hostname + ':' + window.location.port);

  const BUILTIN_PRESET_IDS = new Set(['ssl_bypass', 'root_jailbreak', 'crypto_tracer', 'app_recon']);

  let presets = [];
  let selectedPresetId = null;
  let activeSessionId = null;
  let availableSkills = [];
  let selectedSkillIds = new Set();
  const urlSkill = new URLSearchParams(window.location.search).get('skill');
  if (urlSkill) selectedSkillIds.add(urlSkill);

  const skillPills = document.getElementById('agentSkillPills');

  const presetGrid = document.getElementById('agentPresetGrid');
  const presetCount = document.getElementById('agentPresetCount');
  const pkgInput = document.getElementById('agentPackageInput');
  const pkgList = document.getElementById('agentPackageList');
  const loadPkgsBtn = document.getElementById('agentLoadPkgsBtn');
  const goalInput = document.getElementById('agentGoalInput');
  const maxStepsInput = document.getElementById('agentMaxSteps');
  const runBtn = document.getElementById('agentRunBtn');
  const stopBtn = document.getElementById('agentStopBtn');
  const clearBtn = document.getElementById('agentClearBtn');
  const exportBtn = document.getElementById('agentExportBtn');
  const historySelect = document.getElementById('agentHistorySelect');
  const statusBadge = document.getElementById('agentStatusBadge');
  const timeline = document.getElementById('agentTimeline');
  const toolsChecklist = document.getElementById('presetToolsChecklist');
  const newPresetBtn = document.getElementById('newPresetBtn');
  const savePresetBtn = document.getElementById('savePresetBtn');
  const presetModalEl = document.getElementById('newPresetModal');
  const presetModalLabel = document.getElementById('newPresetLabel');
  const presetEditId = document.getElementById('presetEditId');

  function setStatus(label, cls) {
    statusBadge.textContent = label;
    statusBadge.className = `badge ${cls}`;
  }

  function openPresetModal(preset) {
    if (preset) {
      presetModalLabel.innerHTML = `<i class="bi bi-pencil-square me-2"></i>Edit Preset: ${preset.name}`;
      presetEditId.value = preset.id;
      document.getElementById('presetNameInput').value = preset.name || '';
      document.getElementById('presetBadgeInput').value = preset.badge || 'Custom';
      document.getElementById('presetStepsInput').value = preset.max_steps || 6;
      document.getElementById('presetDescInput').value = preset.description || '';
      document.getElementById('presetPromptInput').value = preset.system_prompt || '';
      const allowed = new Set(preset.tools || []);
      toolsChecklist.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
        cb.checked = allowed.has(cb.value);
      });
    } else {
      presetModalLabel.innerHTML = '<i class="bi bi-plus-circle me-2"></i>Create Custom Agent Preset';
      presetEditId.value = '';
      document.getElementById('presetNameInput').value = '';
      document.getElementById('presetBadgeInput').value = 'Custom';
      document.getElementById('presetStepsInput').value = 6;
      document.getElementById('presetDescInput').value = '';
      document.getElementById('presetPromptInput').value = '';
      toolsChecklist.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
        cb.checked = true;
      });
    }
    bootstrap.Modal.getOrCreateInstance(presetModalEl).show();
  }

  function deletePreset(presetId, presetName) {
    if (!confirm(`Delete agent preset "${presetName}"?`)) return;
    fetch(`/api/agent/presets/${encodeURIComponent(presetId)}`, { method: 'DELETE' })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          if (selectedPresetId === presetId) selectedPresetId = null;
          loadPresets();
        }
      });
  }

  function renderPresets() {
    presetGrid.innerHTML = '';
    presetCount.textContent = `${presets.length} presets`;
    presets.forEach((p) => {
      const card = document.createElement('div');
      card.className = 'obs-preset-card' + (p.id === selectedPresetId ? ' is-selected' : '');
      card.setAttribute('role', 'button');
      card.tabIndex = 0;

      const topRow = document.createElement('div');
      topRow.className = 'd-flex align-items-center justify-content-between gap-2 w-100';
      topRow.innerHTML = `
        <span class="fw-semibold"><i class="bi bi-${p.icon || 'robot'} text-primary me-1"></i> ${p.name}</span>
        <span class="badge bg-primary">${p.badge || 'Agent'}</span>
      `;
      card.appendChild(topRow);

      const desc = document.createElement('small');
      desc.className = 'text-muted text-start mt-1';
      desc.textContent = p.description || '';
      card.appendChild(desc);

      const actions = document.createElement('div');
      actions.className = 'd-flex gap-1 mt-2 w-100 justify-content-end';

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'obs-mini-btn';
      editBtn.title = 'Edit preset';
      editBtn.innerHTML = '<i class="bi bi-pencil"></i>';
      editBtn.onclick = (e) => {
        e.stopPropagation();
        openPresetModal(p);
      };
      actions.appendChild(editBtn);

      if (!BUILTIN_PRESET_IDS.has(p.id)) {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'obs-mini-btn';
        delBtn.title = 'Delete custom preset';
        delBtn.innerHTML = '<i class="bi bi-trash"></i>';
        delBtn.onclick = (e) => {
          e.stopPropagation();
          deletePreset(p.id, p.name);
        };
        actions.appendChild(delBtn);
      }

      card.appendChild(actions);

      card.onclick = () => {
        selectedPresetId = p.id;
        maxStepsInput.value = p.max_steps || 6;
        renderPresets();
      };
      presetGrid.appendChild(card);
    });
  }

  function renderSkillPills() {
    if (!skillPills) return;
    skillPills.innerHTML = '';
    if (!availableSkills.length) {
      skillPills.innerHTML = '<span class="small text-muted">No skills found.</span>';
      return;
    }
    availableSkills.forEach((sk) => {
      const pill = document.createElement('button');
      pill.type = 'button';
      const active = selectedSkillIds.has(sk.id);
      pill.className = 'obs-mini-btn' + (active ? ' is-active' : '');
      pill.title = sk.description || sk.name;
      pill.innerHTML = `<i class="bi bi-journal-code"></i> ${sk.name}`;
      pill.onclick = () => {
        if (selectedSkillIds.has(sk.id)) selectedSkillIds.delete(sk.id);
        else selectedSkillIds.add(sk.id);
        renderSkillPills();
      };
      skillPills.appendChild(pill);
    });
  }

  function loadSkills() {
    fetch('/api/skills')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        availableSkills = data.skills || [];
        renderSkillPills();
      });
  }

  function loadPresets() {
    fetch('/api/agent/presets')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        presets = data.presets || [];
        if (!selectedPresetId && presets.length) {
          selectedPresetId = presets[0].id;
          maxStepsInput.value = presets[0].max_steps || 6;
        }
        renderPresets();

        if (toolsChecklist && data.tools) {
          toolsChecklist.innerHTML = '';
          Object.keys(data.tools).forEach((toolName) => {
            const label = document.createElement('label');
            label.className = 'form-check form-check-inline small';
            label.innerHTML = `<input class="form-check-input" type="checkbox" value="${toolName}" checked> <span class="form-check-label">${toolName}</span>`;
            toolsChecklist.appendChild(label);
          });
        }
      });
  }

  function loadSessions() {
    fetch('/api/agent/sessions')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        const list = data.sessions || [];
        historySelect.innerHTML = `<option value="">History (${list.length})</option>`;
        list.forEach((s) => {
          const opt = document.createElement('option');
          opt.value = s.id;
          const shortGoal = (s.goal || '').slice(0, 34) + ((s.goal || '').length > 34 ? '…' : '');
          opt.textContent = `[${s.status}] ${s.preset_name || s.preset_id}: ${shortGoal}`;
          if (s.id === activeSessionId) opt.selected = true;
          historySelect.appendChild(opt);
        });
      });
  }

  function clearEmptyState() {
    const empty = timeline.querySelector('.obs-chat-empty');
    if (empty) empty.remove();
  }

  function appendStepCard(title, bodyText, variant, extraEl) {
    clearEmptyState();
    const card = document.createElement('div');
    card.className = `obs-agent-step is-${variant || 'info'}`;

    const head = document.createElement('div');
    head.className = 'obs-agent-step-head';
    head.textContent = title;
    card.appendChild(head);

    if (bodyText) {
      const pre = document.createElement('pre');
      pre.className = 'obs-agent-step-body';
      pre.textContent = bodyText;
      card.appendChild(pre);
    }
    if (extraEl) card.appendChild(extraEl);

    timeline.appendChild(card);
    timeline.scrollTop = timeline.scrollHeight;
  }

  function renderEvent(ev) {
    if (ev.type === 'start') {
      setStatus('Running', 'bg-success');
      const skillNote = ev.skills && ev.skills.length ? ` · Skills: ${ev.skills.join(', ')}` : '';
      appendStepCard(`Started · ${ev.preset} (max ${ev.max_steps} steps)${skillNote}`, ev.goal, 'start');
    } else if (ev.type === 'thinking') {
      setStatus(`Step ${ev.step}/${ev.max_steps}`, 'bg-primary');
    } else if (ev.type === 'thought') {
      appendStepCard(`Step ${ev.step} · Thought`, ev.thought, 'thought');
    } else if (ev.type === 'tool_call') {
      appendStepCard(`Step ${ev.step} · Tool Call: ${ev.tool}`, JSON.stringify(ev.args || {}, null, 2), 'tool');
    } else if (ev.type === 'tool_result') {
      const text = JSON.stringify(ev.result || {}, null, 2);
      const clipped = text.length > 1600 ? text.slice(0, 1600) + '\n... (truncated)' : text;
      appendStepCard(`Step ${ev.step} · Result: ${ev.tool}`, clipped, 'result');
    } else if (ev.type === 'final') {
      setStatus('Completed', 'bg-success');
      runBtn.disabled = false;
      stopBtn.disabled = true;

      let extra = null;
      if (ev.script) {
        extra = document.createElement('div');
        extra.className = 'mt-2 pt-2 border-top d-flex gap-2 flex-wrap';
        const openBtn = document.createElement('button');
        openBtn.type = 'button';
        openBtn.className = 'btn btn-sm btn-primary';
        openBtn.innerHTML = '<i class="bi bi-code-square me-1"></i> Open Script in Editor';
        openBtn.onclick = () => {
          localStorage.setItem('fsr.pendingScript', ev.script);
          window.location.href = '/';
        };
        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn btn-sm btn-outline-secondary';
        copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i> Copy Script';
        copyBtn.onclick = () => navigator.clipboard?.writeText(ev.script);
        extra.appendChild(openBtn);
        extra.appendChild(copyBtn);
      }
      appendStepCard(`Final Summary (Step ${ev.step || '-'})`, ev.answer || 'Done.', 'final', extra);
      loadSessions();
    } else if (ev.type === 'stopped') {
      setStatus('Stopped', 'bg-warning');
      runBtn.disabled = false;
      stopBtn.disabled = true;
      appendStepCard('Stopped', ev.message || 'Agent stopped.', 'error');
      loadSessions();
    } else if (ev.type === 'error') {
      setStatus('Error', 'bg-danger');
      runBtn.disabled = false;
      stopBtn.disabled = true;
      appendStepCard('Error', ev.error || 'Unknown error', 'error');
      loadSessions();
    }
  }

  socket.on('agent_event', (ev) => {
    if (!activeSessionId || ev.session_id !== activeSessionId) return;
    renderEvent(ev);
  });

  historySelect.addEventListener('change', () => {
    const sid = historySelect.value;
    if (!sid) return;
    fetch(`/api/agent/session/${encodeURIComponent(sid)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!data.success || !data.session) return;
        const sess = data.session;
        activeSessionId = sess.id;
        exportBtn.disabled = false;
        timeline.innerHTML = '';
        (sess.events || []).forEach(renderEvent);
        if (sess.status === 'completed') setStatus('Completed', 'bg-success');
        else if (sess.status === 'error') setStatus('Error', 'bg-danger');
        else if (sess.status === 'stopped') setStatus('Stopped', 'bg-warning');
        else setStatus(sess.status || 'Loaded', 'bg-secondary');
      });
  });

  exportBtn.addEventListener('click', () => {
    if (!activeSessionId) return;
    window.location.href = `/api/agent/session/${encodeURIComponent(activeSessionId)}/export`;
  });

  runBtn.addEventListener('click', () => {
    const goal = goalInput.value.trim();
    if (!goal) {
      alert('Please enter an objective for the agent.');
      return;
    }
    runBtn.disabled = true;
    stopBtn.disabled = false;
    setStatus('Starting...', 'bg-primary');

    fetch('/api/agent/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        goal,
        preset_id: selectedPresetId || 'ssl_bypass',
        package: pkgInput.value.trim(),
        max_steps: parseInt(maxStepsInput.value, 10) || 6,
        skill_ids: Array.from(selectedSkillIds),
      }),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          activeSessionId = data.session_id;
          exportBtn.disabled = false;
          loadSessions();
        } else {
          setStatus('Error', 'bg-danger');
          runBtn.disabled = false;
          stopBtn.disabled = true;
          appendStepCard('Failed to start', data.error || 'Unknown error', 'error');
        }
      })
      .catch((e) => {
        setStatus('Error', 'bg-danger');
        runBtn.disabled = false;
        stopBtn.disabled = true;
        appendStepCard('Network Error', e.message, 'error');
      });
  });

  stopBtn.addEventListener('click', () => {
    if (!activeSessionId) return;
    fetch('/api/agent/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: activeSessionId }),
    });
  });

  clearBtn.addEventListener('click', () => {
    timeline.innerHTML = '<div class="obs-chat-empty"><i class="bi bi-robot"></i><p class="mb-0">Timeline cleared.</p></div>';
  });

  const PKG_CACHE_KEY = 'fsr.cachedPackages';
  const PKG_SELECTED_KEY = 'fsr.selectedPackage';
  const PKG_CACHE_TTL_MS = 120000;

  function renderAgentPackageDatalist(packages, saveToCache = true) {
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
      const savedPkg = sessionStorage.getItem(PKG_SELECTED_KEY);
      if (savedPkg) pkgInput.value = savedPkg;
    }
    if (saveToCache && packages.length > 0) {
      try {
        sessionStorage.setItem(PKG_CACHE_KEY, JSON.stringify({ ts: Date.now(), packages }));
      } catch (e) {}
    }
  }

  function fetchAgentPackages(silent = false) {
    if (!silent && loadPkgsBtn) loadPkgsBtn.disabled = true;
    fetch('/get-packages')
      .then((r) => r.json())
      .then((data) => {
        if (data.success && Array.isArray(data.packages)) {
          renderAgentPackageDatalist(data.packages, true);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!silent && loadPkgsBtn) loadPkgsBtn.disabled = false;
      });
  }

  function initAgentPackages() {
    let restored = false;
    let fresh = false;
    try {
      const raw = sessionStorage.getItem(PKG_CACHE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.packages) && parsed.packages.length > 0) {
          renderAgentPackageDatalist(parsed.packages, false);
          restored = true;
          fresh = (Date.now() - (parsed.ts || 0)) < PKG_CACHE_TTL_MS;
        }
      }
    } catch (e) {}

    if (!restored) {
      fetchAgentPackages(false);
    } else if (!fresh) {
      fetchAgentPackages(true);
    }
  }

  loadPkgsBtn.addEventListener('click', () => fetchAgentPackages(false));
  if (pkgInput) {
    pkgInput.addEventListener('change', () => {
      if (pkgInput.value.trim()) {
        try { sessionStorage.setItem(PKG_SELECTED_KEY, pkgInput.value.trim()); } catch (e) {}
      }
    });
  }

  newPresetBtn.addEventListener('click', () => openPresetModal(null));

  savePresetBtn.addEventListener('click', () => {
    const tools = Array.from(toolsChecklist.querySelectorAll('input:checked')).map((i) => i.value);
    const payload = {
      id: presetEditId.value || undefined,
      name: document.getElementById('presetNameInput').value.trim(),
      badge: document.getElementById('presetBadgeInput').value.trim() || 'Custom',
      max_steps: parseInt(document.getElementById('presetStepsInput').value, 10) || 6,
      description: document.getElementById('presetDescInput').value.trim(),
      system_prompt: document.getElementById('presetPromptInput').value.trim(),
      tools,
    };
    fetch('/api/agent/presets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          selectedPresetId = data.preset.id;
          loadPresets();
          bootstrap.Modal.getInstance(presetModalEl)?.hide();
        } else {
          alert(data.error || 'Failed to save preset');
        }
      });
  });

  loadPresets();
  loadSkills();
  loadSessions();
  initAgentPackages();
  window.addEventListener('fsr:device-change', () => fetchAgentPackages(false));
})();
