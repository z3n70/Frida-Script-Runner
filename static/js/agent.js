/* Autonomous Pentest Agent UI controller */
(function () {
  const socket = io.connect(window.location.protocol + '//' + window.location.hostname + ':' + window.location.port);

  let presets = [];
  let selectedPresetId = null;
  let activeSessionId = null;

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
  const statusBadge = document.getElementById('agentStatusBadge');
  const timeline = document.getElementById('agentTimeline');
  const toolsChecklist = document.getElementById('presetToolsChecklist');
  const savePresetBtn = document.getElementById('savePresetBtn');

  function setStatus(label, cls) {
    statusBadge.textContent = label;
    statusBadge.className = `badge ${cls}`;
  }

  function renderPresets() {
    presetGrid.innerHTML = '';
    presetCount.textContent = `${presets.length} presets`;
    presets.forEach((p) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'obs-preset-card' + (p.id === selectedPresetId ? ' is-selected' : '');
      card.innerHTML = `
        <div class="d-flex align-items-center justify-content-between gap-2 w-100">
          <span class="fw-semibold"><i class="bi bi-${p.icon || 'robot'} text-primary me-1"></i> ${p.name}</span>
          <span class="badge bg-primary">${p.badge || 'Agent'}</span>
        </div>
        <small class="text-muted text-start mt-1">${p.description || ''}</small>
      `;
      card.onclick = () => {
        selectedPresetId = p.id;
        maxStepsInput.value = p.max_steps || 6;
        renderPresets();
      };
      presetGrid.appendChild(card);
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

  socket.on('agent_event', (ev) => {
    if (!activeSessionId || ev.session_id !== activeSessionId) return;

    if (ev.type === 'start') {
      setStatus('Running', 'bg-success');
      appendStepCard(`Started · ${ev.preset} (max ${ev.max_steps} steps)`, ev.goal, 'start');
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
    } else if (ev.type === 'stopped') {
      setStatus('Stopped', 'bg-warning');
      runBtn.disabled = false;
      stopBtn.disabled = true;
      appendStepCard('Stopped', ev.message || 'Agent stopped.', 'error');
    } else if (ev.type === 'error') {
      setStatus('Error', 'bg-danger');
      runBtn.disabled = false;
      stopBtn.disabled = true;
      appendStepCard('Error', ev.error || 'Unknown error', 'error');
    }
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
      }),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          activeSessionId = data.session_id;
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

  loadPkgsBtn.addEventListener('click', () => {
    loadPkgsBtn.disabled = true;
    fetch('/get-packages')
      .then((r) => r.json())
      .then((data) => {
        if (data.success && Array.isArray(data.packages)) {
          pkgList.innerHTML = '';
          data.packages.forEach((p) => {
            const parts = p.split(' - ');
            const opt = document.createElement('option');
            opt.value = parts.length >= 2 ? parts[1] : p;
            opt.label = p;
            pkgList.appendChild(opt);
          });
        }
      })
      .finally(() => { loadPkgsBtn.disabled = false; });
  });

  savePresetBtn.addEventListener('click', () => {
    const tools = Array.from(toolsChecklist.querySelectorAll('input:checked')).map((i) => i.value);
    const payload = {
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
          const modalEl = document.getElementById('newPresetModal');
          bootstrap.Modal.getInstance(modalEl)?.hide();
        } else {
          alert(data.error || 'Failed to save preset');
        }
      });
  });

  loadPresets();
})();
