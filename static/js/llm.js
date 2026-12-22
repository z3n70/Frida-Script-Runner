/* LLM Studio UI controller */
(function () {
  let currentConfig = null;
  let chatHistory = [];

  const providerSel = document.getElementById('llmProviderSelect');
  const baseUrlInput = document.getElementById('llmBaseUrl');
  const modelInput = document.getElementById('llmModelInput');
  const modelList = document.getElementById('llmModelList');
  const apiKeyGroup = document.getElementById('llmApiKeyGroup');
  const apiKeyInput = document.getElementById('llmApiKeyInput');
  const keyStatus = document.getElementById('llmKeyStatus');
  const tempInput = document.getElementById('llmTemperature');
  const maxTokensInput = document.getElementById('llmMaxTokens');
  const sysPromptInput = document.getElementById('llmSystemPrompt');
  const fetchOllamaBtn = document.getElementById('llmFetchOllamaBtn');
  const activeBadge = document.getElementById('llmActiveBadge');
  const feedbackEl = document.getElementById('llmConfigFeedback');
  const saveBtn = document.getElementById('llmSaveBtn');
  const testBtn = document.getElementById('llmTestBtn');

  const chatStream = document.getElementById('llmChatStream');
  const chatInput = document.getElementById('llmChatInput');
  const sendBtn = document.getElementById('llmSendBtn');
  const clearChatBtn = document.getElementById('llmClearChatBtn');
  const skillSelect = document.getElementById('llmSkillSelect');

  function loadSkillsForChat() {
    if (!skillSelect) return;
    fetch('/api/skills')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        skillSelect.innerHTML = '<option value="">No skill attached</option>';
        (data.skills || []).forEach((sk) => {
          const opt = document.createElement('option');
          opt.value = sk.id;
          opt.textContent = `Skill: ${sk.name}`;
          skillSelect.appendChild(opt);
        });
      });
  }

  function showFeedback(msg, kind) {
    feedbackEl.style.display = 'block';
    feedbackEl.className = `alert py-2 px-3 mb-0 small alert-${kind || 'info'}`;
    feedbackEl.textContent = msg;
  }

  function populateProviderFields(pid) {
    if (!currentConfig) return;
    const preset = currentConfig.presets[pid] || {};
    const pcfg = currentConfig.providers[pid] || {};

    baseUrlInput.value = pcfg.base_url || preset.base_url || '';
    modelInput.value = pcfg.model || preset.default_model || '';

    modelList.innerHTML = '';
    (preset.models || []).forEach((m) => {
      const opt = document.createElement('option');
      opt.value = m;
      modelList.appendChild(opt);
    });

    apiKeyGroup.style.display = preset.requires_key ? 'block' : 'none';
    apiKeyInput.value = '';
    apiKeyInput.placeholder = pcfg.has_key
      ? `Saved (${pcfg.api_key_masked}) — leave blank to keep`
      : `Enter ${preset.label || pid} API key (or set ${preset.env_key || 'env'})`;
    keyStatus.textContent = pcfg.has_key ? 'Key configured' : 'Not set';
    fetchOllamaBtn.style.display = pid === 'ollama' ? 'inline-block' : 'none';
    activeBadge.textContent = `${preset.label || pid} · ${modelInput.value}`;
  }

  function loadConfig() {
    fetch('/api/llm/config')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        currentConfig = data.config;
        providerSel.innerHTML = '';
        Object.entries(currentConfig.presets).forEach(([pid, meta]) => {
          const opt = document.createElement('option');
          opt.value = pid;
          const hasKey = currentConfig.providers[pid]?.has_key;
          opt.textContent = meta.label + (meta.requires_key ? (hasKey ? ' ✓' : '') : ' (Local)');
          providerSel.appendChild(opt);
        });
        providerSel.value = currentConfig.active_provider || 'openai';
        tempInput.value = currentConfig.temperature ?? 0.2;
        maxTokensInput.value = currentConfig.max_tokens ?? 2048;
        sysPromptInput.value = currentConfig.system_prompt || '';
        populateProviderFields(providerSel.value);
      });
  }

  function buildSavePayload() {
    const pid = providerSel.value;
    const providerUpdate = {
      base_url: baseUrlInput.value.trim(),
      model: modelInput.value.trim(),
    };
    if (apiKeyInput.value.trim()) {
      providerUpdate.api_key = apiKeyInput.value.trim();
    }
    return {
      active_provider: pid,
      temperature: parseFloat(tempInput.value) || 0.2,
      max_tokens: parseInt(maxTokensInput.value, 10) || 2048,
      system_prompt: sysPromptInput.value.trim(),
      providers: { [pid]: providerUpdate },
    };
  }

  providerSel.addEventListener('change', () => populateProviderFields(providerSel.value));

  saveBtn.addEventListener('click', () => {
    saveBtn.disabled = true;
    fetch('/api/llm/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildSavePayload()),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          currentConfig = data.config;
          populateProviderFields(providerSel.value);
          showFeedback('LLM settings saved.', 'success');
        } else {
          showFeedback(data.error || 'Failed to save settings', 'danger');
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'))
      .finally(() => { saveBtn.disabled = false; });
  });

  testBtn.addEventListener('click', () => {
    testBtn.disabled = true;
    showFeedback('Saving & testing connection...', 'info');
    fetch('/api/llm/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildSavePayload()),
    })
      .then(() =>
        fetch('/api/llm/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ provider: providerSel.value, model: modelInput.value.trim() }),
        })
      )
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          showFeedback(`Connected (${data.provider}/${data.model}): ${data.content}`, 'success');
        } else {
          showFeedback(data.error || 'Connection test failed', 'danger');
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'))
      .finally(() => { testBtn.disabled = false; });
  });

  fetchOllamaBtn.addEventListener('click', () => {
    fetch(`/api/llm/ollama-models?base_url=${encodeURIComponent(baseUrlInput.value.trim())}`)
      .then((r) => r.json())
      .then((data) => {
        if (data.success && data.models.length) {
          modelList.innerHTML = '';
          data.models.forEach((m) => {
            const opt = document.createElement('option');
            opt.value = m;
            modelList.appendChild(opt);
          });
          modelInput.value = data.models[0];
          showFeedback(`Loaded ${data.models.length} Ollama models.`, 'success');
        } else {
          showFeedback(data.error || 'No local Ollama models found.', 'warning');
        }
      });
  });

  function extractCodeBlock(text) {
    const m = text.match(/```(?:javascript|js)?\s*([\s\S]*?)```/i);
    return m ? m[1].trim() : null;
  }

  function appendBubble(role, text, meta) {
    const empty = chatStream.querySelector('.obs-chat-empty');
    if (empty) empty.remove();

    const wrap = document.createElement('div');
    wrap.className = `obs-chat-msg is-${role}`;

    const header = document.createElement('div');
    header.className = 'obs-chat-meta';
    header.textContent = role === 'user' ? 'You' : (meta || 'Assistant');
    wrap.appendChild(header);

    const body = document.createElement('pre');
    body.className = 'obs-chat-body';
    body.textContent = text;
    wrap.appendChild(body);

    const code = role === 'assistant' ? extractCodeBlock(text) : null;
    if (code) {
      const actions = document.createElement('div');
      actions.className = 'd-flex gap-2 mt-2';

      const loadBtn = document.createElement('button');
      loadBtn.type = 'button';
      loadBtn.className = 'btn btn-sm btn-primary';
      loadBtn.innerHTML = '<i class="bi bi-code-square me-1"></i> Open in Script Runner';
      loadBtn.onclick = () => {
        localStorage.setItem('fsr.pendingScript', code);
        window.location.href = '/';
      };

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-sm btn-outline-secondary';
      copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i> Copy JS';
      copyBtn.onclick = () => {
        navigator.clipboard?.writeText(code);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i> Copy JS'; }, 1200);
      };

      actions.appendChild(loadBtn);
      actions.appendChild(copyBtn);
      wrap.appendChild(actions);
    }

    chatStream.appendChild(wrap);
    chatStream.scrollTop = chatStream.scrollHeight;
  }

  function sendMessage() {
    const text = chatInput.value.trim();
    if (!text) return;

    chatInput.value = '';
    chatHistory.push({ role: 'user', content: text });
    appendBubble('user', text);

    sendBtn.disabled = true;
    fetch('/api/llm/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        messages: chatHistory,
        provider: providerSel.value,
        model: modelInput.value.trim(),
        system_prompt: sysPromptInput.value.trim(),
        skill_ids: skillSelect && skillSelect.value ? [skillSelect.value] : [],
      }),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          chatHistory.push({ role: 'assistant', content: data.content });
          appendBubble('assistant', data.content, `${data.provider} · ${data.model}`);
        } else {
          appendBubble('error', data.error || 'LLM request failed', 'Error');
        }
      })
      .catch((e) => appendBubble('error', e.message, 'Error'))
      .finally(() => { sendBtn.disabled = false; });
  }

  sendBtn.addEventListener('click', sendMessage);
  chatInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      sendMessage();
    }
  });
  clearChatBtn.addEventListener('click', () => {
    chatHistory = [];
    chatStream.innerHTML = '<div class="obs-chat-empty"><i class="bi bi-cpu"></i><p class="mb-0">Chat cleared.</p></div>';
  });

  loadConfig();
  loadSkillsForChat();
})();
