/* Shared shell interactions: global device/Frida status bar + Command Palette */
(function () {
  const deviceDot = document.getElementById('globalDeviceDot');
  const deviceText = document.getElementById('globalDeviceText');
  const fridaDot = document.getElementById('globalFridaDot');
  const fridaText = document.getElementById('globalFridaText');
  const refreshBtn = document.getElementById('globalStatusRefreshBtn');

  let statusTimer = null;

  function setDot(el, state) {
    if (!el) return;
    el.className = 'obs-dot' + (state ? ' ' + state : '');
  }

  function pollGlobalStatus() {
    if (!deviceText || !fridaText) return;

    fetch('/check-device-status')
      .then((res) => (res.ok ? res.json() : Promise.reject(res.status)))
      .then((data) => {
        if (data && data.connected && data.device_count > 0 && Array.isArray(data.devices) && data.devices.length) {
          const first = data.devices[0];
          const label = first.model || first.type || 'Device';
          const extra = data.device_count > 1 ? ` (+${data.device_count - 1})` : '';
          setDot(deviceDot, 'is-ok');
          deviceText.textContent = `${label}${extra}`;
        } else {
          setDot(deviceDot, 'is-err');
          deviceText.textContent = 'No USB device';
        }
      })
      .catch(() => {
        setDot(deviceDot, 'is-warn');
        deviceText.textContent = 'Device check unavailable';
      });

    fetch('/frida-server-status')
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

  function startPolling() {
    if (statusTimer) clearInterval(statusTimer);
    pollGlobalStatus();
    statusTimer = setInterval(pollGlobalStatus, 10000);
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      pollGlobalStatus();
      if (typeof window.manualRefreshStatus === 'function') {
        window.manualRefreshStatus();
      }
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (statusTimer) clearInterval(statusTimer);
      statusTimer = null;
    } else {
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
    localStorage.setItem('fsr.theme', t);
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

  function visibleItems() {
    if (!list) return [];
    return Array.from(list.querySelectorAll('.obs-palette-item')).filter(
      (a) => !a.closest('li').hidden
    );
  }

  function syncSelection() {
    const items = visibleItems();
    if (items.length === 0) return;
    selectedIdx = Math.max(0, Math.min(selectedIdx, items.length - 1));
    items.forEach((el, idx) => el.classList.toggle('is-selected', idx === selectedIdx));
  }

  function openPalette() {
    if (!backdrop || !input) return;
    backdrop.hidden = false;
    input.value = '';
    filterPalette('');
    selectedIdx = 0;
    syncSelection();
    setTimeout(() => input.focus(), 10);
  }

  function closePalette() {
    if (!backdrop) return;
    backdrop.hidden = true;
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
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closePalette();
    });
  }

  if (input) {
    input.addEventListener('input', () => filterPalette(input.value));
    input.addEventListener('keydown', (e) => {
      const items = visibleItems();
      if (e.key === 'Escape') {
        e.preventDefault();
        closePalette();
      } else if (e.key === 'ArrowDown') {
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

  document.addEventListener('DOMContentLoaded', startPolling);
})();
