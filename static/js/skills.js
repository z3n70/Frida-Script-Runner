/* Skills Manager UI controller */
(function () {
  let skills = [];
  let activeSkillId = null;

  const listEl = document.getElementById('skillListContainer');
  const countBadge = document.getElementById('skillCountBadge');
  const searchInput = document.getElementById('skillSearchInput');
  const newSkillBtn = document.getElementById('newSkillBtn');
  const saveSkillBtn = document.getElementById('saveSkillBtn');
  const deleteSkillBtn = document.getElementById('deleteSkillBtn');
  const useInAgentBtn = document.getElementById('useInAgentBtn');
  const feedbackEl = document.getElementById('skillFeedback');
  const editorTitle = document.getElementById('skillEditorTitle');
  const pathHint = document.getElementById('skillPathHint');

  const idInput = document.getElementById('skillIdInput');
  const nameInput = document.getElementById('skillNameInput');
  const catInput = document.getElementById('skillCategoryInput');
  const platInput = document.getElementById('skillPlatformInput');
  const descInput = document.getElementById('skillDescInput');
  const tagsInput = document.getElementById('skillTagsInput');
  const contentInput = document.getElementById('skillContentInput');

  function showFeedback(msg, kind) {
    feedbackEl.style.display = 'block';
    feedbackEl.className = `alert py-2 px-3 mb-0 small alert-${kind || 'info'}`;
    feedbackEl.textContent = msg;
  }

  function clearFeedback() {
    feedbackEl.style.display = 'none';
  }

  function populateEditor(sk) {
    clearFeedback();
    if (!sk) {
      activeSkillId = null;
      idInput.value = '';
      nameInput.value = '';
      catInput.value = 'General';
      platInput.value = 'Android';
      descInput.value = '';
      tagsInput.value = '';
      contentInput.value = '# Custom Pentest Skill\n\n## Objective\nDescribe the workflow and Frida hooking rules here.\n';
      editorTitle.innerHTML = '<i class="bi bi-plus-circle me-1"></i> New Skill';
      pathHint.innerHTML = 'Will be saved to <code>skills/&lt;slug&gt;/SKILL.md</code>';
      deleteSkillBtn.disabled = true;
      useInAgentBtn.disabled = true;
      return;
    }

    activeSkillId = sk.id;
    idInput.value = sk.id;
    nameInput.value = sk.name || '';
    catInput.value = sk.category || 'General';
    platInput.value = sk.platform || 'Cross-Platform';
    descInput.value = sk.description || '';
    tagsInput.value = (sk.tags || []).join(', ');
    contentInput.value = sk.content || '';
    editorTitle.innerHTML = `<i class="bi bi-file-earmark-code me-1"></i> ${sk.name}`;
    pathHint.innerHTML = `File: <code>${sk.path || ('skills/' + sk.id + '/SKILL.md')}</code>`;
    deleteSkillBtn.disabled = false;
    useInAgentBtn.disabled = false;
  }

  function renderList() {
    const q = (searchInput.value || '').trim().toLowerCase();
    const filtered = skills.filter((s) => {
      if (!q) return true;
      const hay = [s.name, s.id, s.category, s.platform, s.description, ...(s.tags || [])].join(' ').toLowerCase();
      return hay.includes(q);
    });

    countBadge.textContent = `${filtered.length} / ${skills.length}`;
    listEl.innerHTML = '';

    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="text-muted small p-2">No matching skills.</div>';
      return;
    }

    filtered.forEach((sk) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'obs-preset-card w-100' + (sk.id === activeSkillId ? ' is-selected' : '');
      btn.innerHTML = `
        <div class="d-flex justify-content-between align-items-center gap-2 w-100">
          <span class="fw-semibold text-start">${sk.name}</span>
          <span class="badge bg-primary">${sk.platform || 'All'}</span>
        </div>
        <small class="text-muted text-start mt-1">${sk.description || ''}</small>
      `;
      btn.onclick = () => {
        populateEditor(sk);
        renderList();
      };
      listEl.appendChild(btn);
    });
  }

  function loadSkills(selectId) {
    fetch('/api/skills')
      .then((r) => r.json())
      .then((data) => {
        if (!data.success) return;
        skills = data.skills || [];
        const targetId = selectId || activeSkillId || (skills[0] && skills[0].id);
        const found = skills.find((s) => s.id === targetId);
        populateEditor(found || null);
        renderList();
      });
  }

  searchInput.addEventListener('input', renderList);
  newSkillBtn.addEventListener('click', () => {
    populateEditor(null);
    renderList();
    nameInput.focus();
  });

  saveSkillBtn.addEventListener('click', () => {
    saveSkillBtn.disabled = true;
    const payload = {
      id: idInput.value || undefined,
      name: nameInput.value.trim(),
      category: catInput.value.trim() || 'General',
      platform: platInput.value,
      description: descInput.value.trim(),
      tags: tagsInput.value.trim(),
      content: contentInput.value,
    };
    fetch('/api/skills', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
      .then((r) => r.json())
      .then((data) => {
        if (data.success && data.skill) {
          showFeedback(`Saved ${data.skill.path}`, 'success');
          loadSkills(data.skill.id);
        } else {
          showFeedback(data.error || 'Failed to save skill', 'danger');
        }
      })
      .catch((e) => showFeedback(e.message, 'danger'))
      .finally(() => { saveSkillBtn.disabled = false; });
  });

  deleteSkillBtn.addEventListener('click', () => {
    if (!activeSkillId) return;
    if (!confirm(`Delete skill "${activeSkillId}"?`)) return;
    fetch(`/api/skills/${encodeURIComponent(activeSkillId)}`, { method: 'DELETE' })
      .then((r) => r.json())
      .then((data) => {
        if (data.success) {
          activeSkillId = null;
          loadSkills();
        }
      });
  });

  useInAgentBtn.addEventListener('click', () => {
    if (!activeSkillId) return;
    window.location.href = `/agent?skill=${encodeURIComponent(activeSkillId)}`;
  });

  loadSkills();
})();
