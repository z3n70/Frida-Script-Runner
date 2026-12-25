/* Shared shell interactions: global device/Frida status bar + Command Palette */
(function () {
  const deviceDot = document.getElementById('globalDeviceDot');
  const deviceSelect = document.getElementById('globalDeviceSelect');
  const fridaDot = document.getElementById('globalFridaDot');
  const fridaText = document.getElementById('globalFridaText');
  const refreshBtn = document.getElementById('globalStatusRefreshBtn');

  let statusTimer = null;

  function setDot(el, state) {
    if (!el) return;
    el.className = 'obs-dot' + (state ? ' ' + state : '');
  }

  function syncActiveDeviceToServer(deviceId) {
    fetch('/api/devices/active', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: deviceId || '' }),
    }).catch(() => {});
  }

  if (deviceSelect) {
    deviceSelect.addEventListener('change', () => {
      const val = deviceSelect.value;
      if (val) {
        sessionStorage.setItem('selectedDevice', val);
      } else {
        sessionStorage.removeItem('selectedDevice');
      }
      // Clear package cache so Script Runner / Agent re-fetches packages for the newly selected device
      sessionStorage.removeItem('fsr.cachedPackages');
      sessionStorage.removeItem('fsr.selectedPackage');
      syncActiveDeviceToServer(val);
      window.dispatchEvent(new CustomEvent('fsr:device-change', { detail: { deviceId: val } }));
    });
  }

  function pollGlobalStatus(force) {
    if (!deviceSelect || !fridaText) return;
    const q = force ? '?refresh=1' : '';

    fetch('/api/devices/list' + q)
      .then((res) => (res.ok ? res.json() : Promise.reject(res.status)))
      .then((data) => {
        const devices = (data && data.success && Array.isArray(data.devices)) ? data.devices : [];
        if (devices.length > 0) {
          setDot(deviceDot, 'is-ok');
          const saved = sessionStorage.getItem('selectedDevice') || '';
          const prevVal = deviceSelect.value || saved;
          deviceSelect.innerHTML = '';
          devices.forEach((dev) => {
            const id = dev.identifier || dev.device_id || dev.udid || '';
            const opt = document.createElement('option');
            opt.value = id;
            opt.textContent = dev.display_name || dev.model || id || 'USB Device';
            deviceSelect.appendChild(opt);
          });
          const hasMatch = Array.from(deviceSelect.options).some((o) => o.value === prevVal);
          if (hasMatch && prevVal) {
            deviceSelect.value = prevVal;
          } else {
            const firstId = deviceSelect.options[0].value;
            deviceSelect.value = firstId;
            sessionStorage.setItem('selectedDevice', firstId);
            syncActiveDeviceToServer(firstId);
          }
        } else {
          setDot(deviceDot, 'is-err');
          deviceSelect.innerHTML = '<option value="">No USB device</option>';
        }
      })
      .catch(() => {
        setDot(deviceDot, 'is-warn');
        deviceSelect.innerHTML = '<option value="">Device check unavailable</option>';
      });

    fetch('/frida-server-status' + q)
      .then((res) => (res.ok ? res.json() : Promise.reject(res.status)))
      .then((data) => {
        if (!data || data.error) {
          setDot(fridaDot, 'is-warn');
          fridaText.textContent = 'Frida: unavailable';
          return;
        }
        const entries = Object.values(data);
        if (entries.length === 0) {
          setDot(fridaDot, '');
          fridaText.textContent = 'Frida: idle';
          return;
        }
        const anyRunning = entries.some((s) => s && s.running);
        const anyIos = entries.some((s) => s && s.device_info && !('device_id' in s.device_info));
        if (anyRunning) {
          setDot(fridaDot, 'is-ok');
          fridaText.textContent = 'Frida: Running';
        } else if (anyIos) {
          setDot(fridaDot, 'is-ok');
          fridaText.textContent = 'Frida: iOS Ready';
        } else {
          setDot(fridaDot, 'is-err');
          fridaText.textContent = 'Frida: Stopped';
        }
      })
      .catch(() => {
        setDot(fridaDot, '');
        fridaText.textContent = 'Frida: --';
      });
  }

  function pollingDisabled() {
    return document.body && document.body.dataset.shellPoll === 'off';
  }

  function startPolling() {
    if (statusTimer) clearInterval(statusTimer);
    statusTimer = null;
    if (pollingDisabled()) return;
    pollGlobalStatus();
    // Server-side caches absorb this poll; 30 s keeps the status bar fresh without hammering adb.
    statusTimer = setInterval(() => { if (!document.hidden) pollGlobalStatus(); }, 30000);
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      pollGlobalStatus(true);
      if (typeof window.manualRefreshStatus === 'function') {
        window.manualRefreshStatus();
      }
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (statusTimer) clearInterval(statusTimer);
      statusTimer = null;
    } else if (!pollingDisabled()) {
      startPolling();
    }
  });

  // Theme Toggle (Light / Dark)
  const themeBtn = document.getElementById('obsThemeToggle');
  const themeIcon = document.getElementById('obsThemeIcon');
  const themeLabel = document.getElementById('obsThemeLabel');

  function applyTheme(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    document.documentElement.setAttribute('data-bs-theme', t);
    try { localStorage.setItem('fsr.theme', t); } catch { /* Storage may be disabled. */ }
    if (themeIcon) themeIcon.className = t === 'light' ? 'bi bi-moon' : 'bi bi-sun';
    if (themeLabel) themeLabel.textContent = t === 'light' ? 'Dark' : 'Light';
    window.dispatchEvent(new CustomEvent('fsr:theme-change', { detail: { theme: t } }));
  }

  if (themeBtn) {
    const initial = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(initial);
    themeBtn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme') || 'dark';
      applyTheme(current === 'light' ? 'dark' : 'light');
    });
  }

  // Command Palette (Ctrl/Cmd + K)
  const backdrop = document.getElementById('obsPaletteBackdrop');
  const input = document.getElementById('obsPaletteInput');
  const list = document.getElementById('obsPaletteList');
  const triggers = [
    document.getElementById('obsCmdTrigger'),
    document.getElementById('obsTopbarCmdBtn'),
  ].filter(Boolean);

  let selectedIdx = 0;
  let previousFocus;
  const summary = document.getElementById('obsPaletteSummary');
  const menu = list ? Array.from(list.querySelectorAll('.obs-palette-item')) : [];
  const recentKey = 'fsr.recentPages';

  // Only retain labels from the current navigation, scoped to this tab.
  function orderRecentPages() {
    const current = menu.find(a => a.pathname === location.pathname);
    const others = menu.filter(a => a !== current);
    let saved = [];
    try {
      const labels = JSON.parse(sessionStorage.getItem(recentKey) || '[]');
      if (Array.isArray(labels)) saved = [...new Set(labels)];
    } catch { /* Use the original order. */ }
    const recent = saved.map(label => others.find(a => a.dataset.label === label))
      .filter(Boolean).slice(0, 3);
    if (current) {
      try {
        sessionStorage.setItem(recentKey, JSON.stringify(
          [current, ...recent].map(a => a.dataset.label)
        ));
      } catch { /* Keep navigation usable without storage. */ }
    }
    for (const a of menu) {
      const group = a.querySelector('.obs-palette-group');
      if (group) group.textContent = recent.includes(a) ? 'Recent' : a.dataset.group;
    }
    for (const a of [...recent, ...menu.filter(item => !recent.includes(item))]) {
      list.append(a.closest('li'));
    }
  }
  orderRecentPages();
  window.addEventListener('pageshow', e => { if (e.persisted) orderRecentPages(); });

  function visibleItems() {
    if (!list) return [];
    return Array.from(list.querySelectorAll('.obs-palette-item')).filter(
      (a) => !a.closest('li').hidden
    );
  }

  function syncSelection() {
    const items = visibleItems();
    if (summary) summary.textContent = items.length ? '' : 'No matching pages. Try another name.';
    if (items.length === 0) return;
    selectedIdx = Math.max(0, Math.min(selectedIdx, items.length - 1));
    items.forEach((el, idx) => el.classList.toggle('is-selected', idx === selectedIdx));
    items[selectedIdx].scrollIntoView({ block: 'nearest' });
  }

  function openPalette() {
    if (!backdrop || !input) return;
    previousFocus = document.activeElement;
    backdrop.hidden = false;
    input.value = '';
    filterPalette('');
    input.focus();
  }

  function closePalette() {
    if (!backdrop) return;
    backdrop.hidden = true;
    if (previousFocus && previousFocus.isConnected) previousFocus.focus({ preventScroll: true });
  }

  function filterPalette(q) {
    if (!list) return;
    const query = q.trim().toLowerCase();
    list.querySelectorAll('li').forEach((li) => {
      const a = li.querySelector('.obs-palette-item');
      const hay = ((a.dataset.label || '') + ' ' + (a.dataset.group || '')).toLowerCase();
      li.hidden = query.length > 0 && !hay.includes(query);
    });
    selectedIdx = 0;
    syncSelection();
  }

  triggers.forEach((btn) => btn.addEventListener('click', openPalette));

  if (backdrop) {
    backdrop.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closePalette();
      } else if (e.key === 'Tab') {
        const targets = [input, ...visibleItems()];
        const index = targets.indexOf(document.activeElement);
        e.preventDefault();
        targets[(index + (e.shiftKey ? -1 : 1) + targets.length) % targets.length].focus();
      }
    });
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closePalette();
    });
  }

  if (input) {
    input.addEventListener('input', () => filterPalette(input.value));
    input.addEventListener('keydown', (e) => {
      const items = visibleItems();
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % Math.max(items.length, 1);
        syncSelection();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + Math.max(items.length, 1)) % Math.max(items.length, 1);
        syncSelection();
      } else if (e.key === 'Enter' && items[selectedIdx]) {
        e.preventDefault();
        window.location.href = items[selectedIdx].getAttribute('href');
      }
    });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (backdrop && backdrop.hidden) {
        openPalette();
      } else {
        closePalette();
      }
    }
  });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startPolling);
  else startPolling();
})();
