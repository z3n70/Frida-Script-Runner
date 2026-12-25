// var socket = io.connect("http://" + document.domain + ":" + location.port);
var socket = io.connect(window.location.protocol + '//' + window.location.hostname + ':' + window.location.port);

var logOutput = document.getElementById("outputFrida");
var runButton = document.getElementById("runBtn");
var stopButton = document.getElementById("stopBtn");
var fixButton = document.getElementById("fixBtn");

runButton.disabled = false;
stopButton.disabled = true;
fixButton.style.display = "none";

window.monacoEditor = null;
var autoScrollConsole = true;
var activeConsoleTab = "frida";
var unreadCounts = { frida: 0, fsr: 0 };

function switchWorkbenchTab(tabName) {
  document.querySelectorAll('[data-workbench-tab]').forEach(function (btn) {
    var active = btn.getAttribute('data-workbench-tab') === tabName;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('[data-workbench-panel]').forEach(function (panel) {
    panel.classList.toggle('is-active', panel.getAttribute('data-workbench-panel') === tabName);
  });
  if (tabName === 'editor' && window.monacoEditor) {
    setTimeout(function () { window.monacoEditor.layout(); }, 30);
  }
}

function switchConsoleTab(tabName) {
  activeConsoleTab = tabName;
  unreadCounts[tabName] = 0;
  updateConsoleBadge(tabName);
  document.querySelectorAll('[data-console-tab]').forEach(function (btn) {
    var active = btn.getAttribute('data-console-tab') === tabName;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('[data-console-panel]').forEach(function (panel) {
    panel.classList.toggle('is-active', panel.getAttribute('data-console-panel') === tabName);
  });
  applyConsoleFilter();
  scrollActiveConsole();
}

function updateConsoleBadge(tabName) {
  var badge = document.getElementById(tabName === 'frida' ? 'fridaLogBadge' : 'fsrLogBadge');
  if (!badge) return;
  if (unreadCounts[tabName] > 0 && activeConsoleTab !== tabName) {
    badge.textContent = unreadCounts[tabName] > 99 ? '99+' : String(unreadCounts[tabName]);
    badge.hidden = false;
  } else {
    badge.hidden = true;
  }
}

function scrollActiveConsole() {
  if (!autoScrollConsole) return;
  var el = activeConsoleTab === 'frida'
    ? document.getElementById('clearOutput')
    : document.getElementById('outputContainer');
  if (el) el.scrollTop = el.scrollHeight;
}

function applyConsoleFilter() {
  var filterInput = document.getElementById('consoleFilterInput');
  var query = filterInput ? filterInput.value.trim().toLowerCase() : '';
  var outputList = document.getElementById('output-list');
  if (outputList) {
    Array.from(outputList.children).forEach(function (node) {
      var text = (node.textContent || '').toLowerCase();
      node.classList.toggle('obs-log-hidden', query.length > 0 && !text.includes(query));
    });
  }
  var fsrContainer = document.getElementById('outputContainer');
  if (fsrContainer) {
    Array.from(fsrContainer.querySelectorAll('.obs-fsr-line')).forEach(function (node) {
      var text = (node.textContent || '').toLowerCase();
      node.classList.toggle('obs-log-hidden', query.length > 0 && !text.includes(query));
    });
  }
}

// Initialize Monaco Editor with matching Light / Dark workbench themes
if (typeof require !== 'undefined') {
  require.config({ paths: { 'vs': 'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.34.1/min/vs' }});
  require(['vs/editor/editor.main'], function() {
    var container = document.getElementById('monacoEditorContainer');
    if (container) {
      monaco.editor.defineTheme('fsr-dark', {
        base: 'vs-dark',
        inherit: true,
        rules: [
          { token: 'comment', foreground: '6b7280', fontStyle: 'italic' },
          { token: 'keyword', foreground: '93c5fd' },
          { token: 'string', foreground: '6ee7b7' },
          { token: 'number', foreground: 'fcd34d' },
          { token: 'identifier', foreground: 'e6e9ef' }
        ],
        colors: {
          'editor.background': '#0b0d10',
          'editor.foreground': '#e6e9ef',
          'editorLineNumber.foreground': '#4b5563',
          'editorLineNumber.activeForeground': '#93c5fd',
          'editor.lineHighlightBackground': '#141820',
          'editor.selectionBackground': '#1e3a5f',
          'editorCursor.foreground': '#3b82f6',
          'editorGutter.background': '#0b0d10',
          'editorWidget.background': '#14171c',
          'editorWidget.border': '#262b36'
        }
      });
      monaco.editor.defineTheme('fsr-light', {
        base: 'vs',
        inherit: true,
        rules: [
          { token: 'comment', foreground: '6b7280', fontStyle: 'italic' },
          { token: 'keyword', foreground: '1d4ed8' },
          { token: 'string', foreground: '15803d' },
          { token: 'number', foreground: 'b45309' },
          { token: 'identifier', foreground: '111827' }
        ],
        colors: {
          'editor.background': '#fafbfc',
          'editor.foreground': '#111827',
          'editorLineNumber.foreground': '#9ca3af',
          'editorLineNumber.activeForeground': '#2563eb',
          'editor.lineHighlightBackground': '#f1f5f9',
          'editor.selectionBackground': '#dbeafe',
          'editorCursor.foreground': '#2563eb',
          'editorGutter.background': '#fafbfc',
          'editorWidget.background': '#ffffff',
          'editorWidget.border': '#d1d5db'
        }
      });
      var initialTheme = document.documentElement.getAttribute('data-theme') === 'light' ? 'fsr-light' : 'fsr-dark';
      window.monacoEditor = monaco.editor.create(container, {
        value: document.getElementById('scriptContent').value || "",
        language: 'javascript',
        theme: initialTheme,
        automaticLayout: true,
        minimap: { enabled: false },
        fontSize: 13,
        lineHeight: 20,
        padding: { top: 10, bottom: 10 },
        scrollBeyondLastLine: false,
        smoothScrolling: true
      });
      window.addEventListener('fsr:theme-change', function (e) {
        var next = (e.detail && e.detail.theme === 'light') ? 'fsr-light' : 'fsr-dark';
        monaco.editor.setTheme(next);
      });
      window.monacoEditor.onDidChangeModelContent(() => {
        document.getElementById("scriptContent").value = window.monacoEditor.getValue();
      });
      window.monacoEditor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, function () {
        if (runButton && !runButton.disabled) runButton.click();
      });
      var pendingScript = localStorage.getItem('fsr.pendingScript');
      if (pendingScript) {
        localStorage.removeItem('fsr.pendingScript');
        setScriptContent(pendingScript);
        var customCb = document.getElementById('customScriptCheckbox');
        if (customCb) {
          customCb.checked = true;
          customCb.value = '1';
        }
        appendContent('Loaded script from LLM Studio / Pentest Agent into editor.');
      }
    }
  });
}

function getScriptContent() {
  if (window.monacoEditor) {
    return window.monacoEditor.getValue();
  }
  return document.getElementById("scriptContent").value;
}

function setScriptContent(value) {
  if (window.monacoEditor) {
    window.monacoEditor.setValue(value);
  }
  document.getElementById("scriptContent").value = value;
}

socket.on('connected', function(data){
  console.log(data)
})
socket.on("output", function (data) {
  var outputList = document.getElementById("output-list");
  var listItem = document.createElement("pre");
  listItem.appendChild(document.createTextNode(`${data.data}`));
  outputList.appendChild(listItem);
  if (activeConsoleTab !== 'frida') {
    unreadCounts.frida += 1;
    updateConsoleBadge('frida');
  }
  applyConsoleFilter();
  scrollActiveConsole();
});

socket.on("fsr_log", function (data) {
  var outputContainer = document.getElementById("outputContainer");
  var line = document.createElement("div");
  line.className = "obs-fsr-line";
  line.innerHTML = `<span class="text-info">~</span> ${data.data}`;
  outputContainer.appendChild(line);
  if (activeConsoleTab !== 'fsr') {
    unreadCounts.fsr += 1;
    updateConsoleBadge('fsr');
  }
  applyConsoleFilter();
  if (autoScrollConsole) outputContainer.scrollTop = outputContainer.scrollHeight;
});

function sendFridaInput() {
  const inputEl = document.getElementById('fridaCommandInput');
  if (!inputEl) return;
  const value = inputEl.value.trim();
  if (value.length === 0) return;

  fetch('/send-frida-input', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ input: value })
  })
  .then(res => res.json())
  .then(data => {
    if (!data.success) {
      appendContent(`Failed to send to Frida: ${data.error || 'Unknown error'}`);
    }
  })
  .catch(err => {
    appendContent(`Failed to send to Frida: ${err.message}`);
  })
  .finally(() => {
    inputEl.value = '';
  });
}

function clearFSRLogs() {
  var outputContainer = document.getElementById("outputContainer");
  outputContainer.innerHTML = "";
}

const PKG_CACHE_KEY = 'fsr.cachedPackages';
const PKG_SELECTED_KEY = 'fsr.selectedPackage';
const PKG_CACHE_TTL_MS = 120000;

function renderPackageOptions(packages, saveToCache = true) {
  const packageSelect = document.getElementById("packageSelect");
  if (!packageSelect) return;

  const previousValue = packageSelect.value || sessionStorage.getItem(PKG_SELECTED_KEY) || '';
  packageSelect.innerHTML = '';

  packages.forEach(pkg => {
    const option = document.createElement('option');
    const packageParts = pkg.split(' - ');
    option.value = packageParts.length >= 2 ? packageParts[1] : pkg;
    option.textContent = pkg;
    packageSelect.appendChild(option);
  });

  if (previousValue) {
    const match = Array.from(packageSelect.options).find(opt => opt.value === previousValue);
    if (match) {
      packageSelect.value = previousValue;
    }
  }

  if (saveToCache && packages.length > 0) {
    try {
      sessionStorage.setItem(PKG_CACHE_KEY, JSON.stringify({ ts: Date.now(), packages: packages }));
    } catch (e) {}
  }
}

function loadPackages(silent = false) {
  const packageSelect = document.getElementById("packageSelect");
  const refreshButton = document.querySelector('button[onclick="loadPackages()"]');
  if (!packageSelect) return;

  if (!silent) {
    packageSelect.innerHTML = '<option disabled>Loading packages...</option>';
  }
  if (refreshButton) {
    refreshButton.disabled = true;
    refreshButton.innerHTML = '<i class="bi bi-hourglass-split"></i>';
  }

  fetch('/get-packages')
    .then(response => response.json())
    .then(data => {
      if (data.success) {
        if (data.packages && data.packages.length > 0) {
          renderPackageOptions(data.packages, true);
          if (!silent) {
            appendContent(`Successfully loaded ${data.packages.length} packages`);
          }
        } else if (!silent) {
          packageSelect.innerHTML = '<option disabled>No packages found</option>';
          appendContent('No packages found on device');
        }
      } else if (!silent) {
        packageSelect.innerHTML = '<option disabled>Error loading packages</option>';
        appendContent(`Error: ${data.error}`);
      }
    })
    .catch(error => {
      console.error('Error:', error);
      if (!silent) {
        packageSelect.innerHTML = '<option disabled>Error loading packages</option>';
        appendContent(`Error loading packages: ${error.message}`);
      }
    })
    .finally(() => {
      if (refreshButton) {
        refreshButton.disabled = false;
        refreshButton.innerHTML = '<i class="bi bi-arrow-clockwise"></i>';
      }
    });
}

function initPackagesOnLoad() {
  const packageSelect = document.getElementById("packageSelect");
  if (!packageSelect) return;

  let restoredFromCache = false;
  let cacheFresh = false;
  try {
    const raw = sessionStorage.getItem(PKG_CACHE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.packages) && parsed.packages.length > 0) {
        renderPackageOptions(parsed.packages, false);
        restoredFromCache = true;
        cacheFresh = (Date.now() - (parsed.ts || 0)) < PKG_CACHE_TTL_MS;
      }
    }
  } catch (e) {}

  if (!restoredFromCache) {
    loadPackages(false);
  } else if (!cacheFresh) {
    loadPackages(true);
  }
}

function loadPackagesWithRetry(maxRetries = 3, delay = 2000) {
  let retryCount = 0;
  
  function attemptLoad() {
    const packageSelect = document.getElementById("packageSelect");
    
    fetch('/get-packages')
      .then(response => response.json())
      .then(data => {
        if (data.success && data.packages && data.packages.length > 0) {
          renderPackageOptions(data.packages, true);
          appendContent(`Successfully loaded ${data.packages.length} packages`);
        } else if (retryCount < maxRetries) {
          retryCount++;
          appendContent(`Attempt ${retryCount}/${maxRetries}: Frida server may still be starting, retrying in ${delay/1000}s...`);
          setTimeout(attemptLoad, delay);
        } else {
          packageSelect.innerHTML = '<option disabled>No packages found after retries</option>';
          appendContent(`Failed to load packages after ${maxRetries} attempts. Please check Frida server status.`);
        }
      })
      .catch(error => {
        if (retryCount < maxRetries) {
          retryCount++;
          appendContent(`Attempt ${retryCount}/${maxRetries}: Error loading packages, retrying in ${delay/1000}s...`);
          setTimeout(attemptLoad, delay);
        } else {
          packageSelect.innerHTML = '<option disabled>Error loading packages</option>';
          appendContent(`Failed to load packages after ${maxRetries} attempts: ${error.message}`);
        }
      });
  }
  
  attemptLoad();
}

function restartFridaServer() {
  const fridaStatusCards = document.querySelectorAll('.card-body');
  let deviceId = null;
  
  for (const card of fridaStatusCards) {
    const button = card.querySelector('button');
    if (button && button.getAttribute('data-device-id')) {
      deviceId = button.getAttribute('data-device-id');
      break;
    }
  }
  
  if (!deviceId) {
    appendContent('No device found to restart Frida server');
    return;
  }
  
  const restartButton = document.querySelector('button[onclick="restartFridaServer()"]');
  restartButton.disabled = true;
  restartButton.innerHTML = '<i class="bi bi-hourglass-split"></i>';
  
  fetch('/restart-frida-server', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      device_id: deviceId
    })
  })
  .then(response => response.json())
  .then(data => {
    if (data.success) {
      appendContent(`Frida server restarted successfully: ${data.message}`);
      
      const statusCard = document.querySelector(`[data-device-id="${deviceId}"]`);
      if (statusCard) {
        const cardBody = statusCard.closest('.card-body');
        const statusBadges = cardBody.querySelectorAll('.badge');
        statusBadges[1].className = 'badge bg-success';
        statusBadges[1].innerHTML = '<i class="bi bi-play-circle"></i> Running';
        
        const button = cardBody.querySelector('button');
        if (button) {
          button.className = 'btn btn-sm btn-danger stop-frida-server';
          button.innerHTML = '<i class="bi bi-stop-fill"></i> Stop';
          button.setAttribute('data-device-id', deviceId);
        }
      }
      setTimeout(() => {
        loadPackagesWithRetry();
      }, 3000);
    } else {
      throw new Error(data.error || 'Failed to restart Frida server');
    }
  })
  .catch(error => {
    console.error('Error:', error);
    appendContent(`Error restarting Frida server: ${error.message}`);
  })
  .finally(() => {
    restartButton.disabled = false;
    restartButton.innerHTML = '<i class="bi bi-bootstrap-reboot"></i>';
  });
}

function toggleCustomScript() {
  var customScriptCheckbox = document.getElementById("customScriptCheckbox");
  var useCustomScriptInput = document.getElementById("useCustomScript");

  if (customScriptCheckbox.checked) {
    customScriptCheckbox.value = "1";
  } else {
    customScriptCheckbox.value = "0";
  }
}

function filterOptions() {
  var input, filter, select, option, i, txtValue;
  input = document.getElementById("searchInput");
  filter = input.value.toUpperCase();
  select = document.getElementById("packageSelect");
  options = select.getElementsByTagName("option");

  for (i = 0; i < options.length; i++) {
    txtValue = options[i].textContent || options[i].innerText;
    if (txtValue.toUpperCase().indexOf(filter) > -1) {
      options[i].style.display = "";
    } else {
      options[i].style.display = "none";
    }
  }
}

var bypassScript = document.getElementById("selectedScript");
bypassScript.addEventListener("change", function () {
  updateTextArea();
});

function updateTextArea() {
  var select = document.getElementById("selectedScript");
  var selectedScript = select.options[select.selectedIndex].value;

  fetch(`/get-script-content?script=${selectedScript}`)
    .then((response) => {
      if (!response.ok) {
        throw new Error("Script content not found");
      }
      return response.text();
    })
    .then((data) => setScriptContent(data))
    .catch((error) => {
      setScriptContent(`Error loading script content: ${error.message}`);
      console.error(error);
    });
}

stopButton.addEventListener("click", function (event) {
  event.preventDefault();
  stopButton.disabled = true;
  runButton.disabled = false;
  fixButton.style.display = "none";
  var outputFridaEl = document.getElementById("outputFrida");
  var outputListEl = document.getElementById("output-list");
  if (outputFridaEl) outputFridaEl.innerHTML = "";
  if (outputListEl) outputListEl.innerHTML = "";
  logOutput.innerHTML = '';
  fetch("/stop-frida")
    .then((response) => response.text())
    .then((data) => {
      document.getElementById(
        "outputContainer"
      ).innerHTML += `</br><pre class="wraptext"> ${data}</pre>`;
    })
    .catch((error) => console.error(error));
});

fixButton.addEventListener("click", function (event) {
  event.preventDefault();
  fixButton.disabled = true;
  fixButton.innerHTML = '<i class="bi bi-hourglass-split"></i> Fixing...';
  
  fetch("/fix-script", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    }
  })
  .then(response => response.json())
  .then(data => {
    if (data.success) {
      if (data.fixed_script) {
        setScriptContent(data.fixed_script);
        console.log("Updated script content with fixed script");
        const useCustomScript = document.getElementById("customScriptCheckbox");
        if (useCustomScript) {
          useCustomScript.checked = true;
          console.log("Enabled custom script checkbox");
        } else {
          console.log("Custom script checkbox not found (ID: customScriptCheckbox)");
        }
      } else {
        console.log("No fixed_script in response");
      }
      
      document.getElementById("outputContainer").innerHTML += 
        `</br><pre class="wraptext text-success"> ✅ ${data.message}</pre>`;
    } else {
      document.getElementById("outputContainer").innerHTML += 
        `</br><pre class="wraptext text-danger"> ❌ Fix failed: ${data.error}</pre>`;
    }
  })
  .catch(error => {
    console.error(error);
    document.getElementById("outputContainer").innerHTML += 
      `</br><pre class="wraptext text-danger"> ❌ Fix request failed: ${error.message}</pre>`;
  })
  .finally(() => {
    fixButton.disabled = false;
    fixButton.innerHTML = '<i class="bi bi-tools"></i> Fix Script';
  });
});

runButton.addEventListener("click", function (event) {
  event.preventDefault();
  runButton.disabled = true;
  stopButton.disabled = false;
  fixButton.style.display = "inline-block";
  var outputFridaEl = document.getElementById("outputFrida");
  var outputListEl = document.getElementById("output-list");
  if (outputFridaEl) outputFridaEl.innerHTML = "";
  if (outputListEl) outputListEl.innerHTML = "";
  runFrida();
});

function runFrida() {
  const form = document.querySelector("form");
  const outputContainer = document.getElementById("outputContainer");
  logOutput.innerHTML = '</br><pre class="wraptext"></pre>';

  const formData = new FormData(form);
  const packageValue = formData.get('package');
  
  console.log('Selected package:', packageValue);
  appendContent(`Selected package: ${packageValue}`);
  
  if (!packageValue || packageValue.includes('----') || packageValue === 'undefined'){
    alert('Please select a valid package');
    runButton.disabled = false;
    stopButton.disabled = true;
    fixButton.style.display = "none";
    return
  }
  fetch("/run-frida", {
    method: "POST",
    body: formData,
  })
    .then((response) => response.json())
    .then((data) => {
      const content = data.result || data.error || "Unknown error occurred";
      appendContent(content);
    })
    .catch((error) => {
      console.error(error);
      runButton.disabled = false;
      stopButton.disabled = true;
      fixButton.style.display = "none";
      appendContent(
        `</br><span class="text-success">~</span><pre class="wraptext">Error: ${error.message}</pre>`
      );
    });
}
function appendContent(content) {
  const outputContainer = document.getElementById("outputContainer");
  const line = document.createElement("div");
  line.className = "obs-fsr-line";
  line.innerHTML = `<span class="text-success">~</span> ${content}`;
  outputContainer.appendChild(line);
  if (activeConsoleTab !== 'fsr') {
    unreadCounts.fsr += 1;
    updateConsoleBadge('fsr');
  }
  applyConsoleFilter();
  if (autoScrollConsole) outputContainer.scrollTop = outputContainer.scrollHeight;
}
document.addEventListener("DOMContentLoaded", function () {
  const mainInput = document.getElementById("codeshareSearchInput");
  const modalInput = document.getElementById("modalSearchInput");
  const modalResultsDiv = document.getElementById("modalResults");
  const modalEl = document.getElementById("codeshareResultsModal");
  const bsModal = new bootstrap.Modal(modalEl);

  function performSearch(keyword) {
    if (!keyword) {
      modalResultsDiv.innerHTML = "<p>No search keyword.</p>";
      return;
    }

    fetch(`/codeshare/search?keyword=${encodeURIComponent(keyword)}`)
      .then(res => res.json())
      .then(data => {
        modalResultsDiv.innerHTML = "";

        if (data.length === 0) {
          modalResultsDiv.innerHTML = "<p>No results found.</p>";
          return;
        }

        const list = document.createElement("ul");
        list.className = "list-group";

        data.forEach(item => {
          const li = document.createElement("li");
          li.className = "list-group-item";
          li.style.cursor = "pointer";
          li.innerHTML = `<h5>${item.title}</h5><a href="${item.source}" target="_blank" class="text-decoration-none d-block small text-muted">${item.source}</a><p>${item.preview}</p>`;
          li.onclick = () => {
            setScriptContent(item.script);
            switchWorkbenchTab('editor');
            bsModal.hide();
            setTimeout(() => {
              document.querySelectorAll(".modal-backdrop").forEach(el => el.remove());
              document.body.classList.remove("modal-open");
            }, 300); 
          };
          list.appendChild(li);
        });
        modalResultsDiv.appendChild(list);
      });
  }

  mainInput.addEventListener("input", function () {
    const keyword = mainInput.value.trim();
    if (keyword.length === 0) return;

    bsModal.show();
    modalInput.value = keyword;
    performSearch(keyword);
  });

  modalInput.addEventListener("input", function () {
    const keyword = modalInput.value.trim();
    performSearch(keyword);
  });

  document.addEventListener('click', function(e) {
    if (e.target.classList.contains('start-frida-server') || e.target.closest('.start-frida-server')) {
      const button = e.target.classList.contains('start-frida-server') ? e.target : e.target.closest('.start-frida-server');
      const deviceId = button.getAttribute('data-device-id');
      startFridaServer(deviceId, button);
    }
    
    if (e.target.classList.contains('stop-frida-server') || e.target.closest('.stop-frida-server')) {
      const button = e.target.classList.contains('stop-frida-server') ? e.target : e.target.closest('.stop-frida-server');
      const deviceId = button.getAttribute('data-device-id');
      stopFridaServer(deviceId, button);
    }
  });

  function startFridaServer(deviceId, button) {
    button.disabled = true;
    button.innerHTML = '<i class="bi bi-hourglass-split"></i> Starting...';
    const forceDownloadCheckbox = document.getElementById(`force-download-${deviceId}`);
    const forceDownload = forceDownloadCheckbox ? forceDownloadCheckbox.checked : false;
    
    fetch('/start-frida-server', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        device_id: deviceId,
        force_download: forceDownload
      })
    })
    .then(response => response.json())
    .then(data => {
      if (data.success) {
        const cardBody = button.closest('.card-body');
        const statusBadges = cardBody.querySelectorAll('.badge');
        statusBadges[1].className = 'badge bg-success';
        statusBadges[1].innerHTML = '<i class="bi bi-play-circle"></i> Running';
        
        if (data.frida_server_name) {
          statusBadges[0].innerHTML = `<i class="bi bi-check-circle"></i> ${data.frida_server_name}`;
        }
        
        button.className = 'btn btn-sm btn-danger stop-frida-server';
        button.innerHTML = '<i class="bi bi-stop-fill"></i> Stop';
        button.setAttribute('data-device-id', deviceId);
        
        appendContent(`Frida server started successfully: ${data.message}`);
        
        setTimeout(() => {
          loadPackagesWithRetry();
        }, 2000);
      } else {
        throw new Error(data.error || 'Failed to start Frida server');
      }
    })
    .catch(error => {
      console.error('Error:', error);
      button.disabled = false;
      button.innerHTML = '<i class="bi bi-play-fill"></i> Start';
      appendContent(`Error starting Frida server: ${error.message}`);
    });
  }

  function stopFridaServer(deviceId, button) {
    button.disabled = true;
    button.innerHTML = '<i class="bi bi-hourglass-split"></i> Stopping...';
    
    fetch('/stop-frida-server', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        device_id: deviceId
      })
    })
    .then(response => response.json())
    .then(data => {
      if (data.success) {
        const cardBody = button.closest('.card-body');
        const statusBadges = cardBody.querySelectorAll('.badge');
        
        statusBadges[1].className = 'badge bg-danger';
        statusBadges[1].innerHTML = '<i class="bi bi-stop-circle"></i> Stopped';
        
        button.className = 'btn btn-sm btn-success start-frida-server';
        button.innerHTML = '<i class="bi bi-play-fill"></i> Start';
        button.setAttribute('data-device-id', deviceId);
        
        appendContent(`Frida server stopped successfully: ${data.message}`);
        
        console.log('Status updated: Frida server stopped');
      } else {
        throw new Error(data.error || 'Failed to stop Frida server');
      }
    })
    .catch(error => {
      console.error('Error:', error);
      button.disabled = false;
      button.innerHTML = '<i class="bi bi-stop-fill"></i> Stop';
      appendContent(`Error stopping Frida server: ${error.message}`);
    });
  }

  function refreshFridaStatus() {
    fetch('/frida-server-status')
      .then(response => response.json())
      .then(data => {
        if (data.error) {
          console.error('Error refreshing Frida status:', data.error);
          return;
        }
        
        Object.keys(data).forEach(deviceId => {
          const status = data[deviceId];
          const statusCard = document.querySelector(`[data-device-id="${deviceId}"]`);
          if (statusCard) {
            const cardBody = statusCard.querySelector('.card-body');
            const statusBadges = cardBody.querySelectorAll('.badge');
            
            statusBadges[0].className = status.installed ? 'badge bg-success me-2' : 'badge bg-warning me-2';
            statusBadges[0].innerHTML = status.installed ? 
              `<i class="bi bi-check-circle"></i> ${status.frida_server_name || 'Installed'}` : 
              '<i class="bi bi-exclamation-triangle"></i> Not Installed';
            
            statusBadges[1].className = status.running ? 'badge bg-success' : 'badge bg-danger';
            statusBadges[1].innerHTML = status.running ? 
              '<i class="bi bi-play-circle"></i> Running' : 
              '<i class="bi bi-stop-circle"></i> Stopped';
            
            const button = cardBody.querySelector('button');
            if (button) {
              if (status.running) {
                button.className = 'btn btn-sm btn-danger stop-frida-server';
                button.innerHTML = '<i class="bi bi-stop-fill"></i> Stop';
              } else {
                button.className = 'btn btn-sm btn-success start-frida-server';
                button.innerHTML = '<i class="bi bi-play-fill"></i> Start';
              }
              button.disabled = false;
            }
            
            console.log(`Status refresh for ${deviceId}: Running=${status.running}, Installed=${status.installed}`);
          } else {
            console.warn(`Status card not found for device: ${deviceId}`);
          }
        });
      })
      .catch(error => {
        console.error('Error refreshing Frida status:', error);
      });
  }

  setInterval(() => { if (!document.hidden) refreshFridaStatus(); }, 30000);
  
  window.manualRefreshStatus = function() {
    console.log('Manual status refresh triggered');
    
    fetch('/force-refresh-status', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      }
    })
    .then(response => response.json())
    .then(data => {
      if (data.error) {
        console.error('Error refreshing Frida status:', data.error);
        return;
      }
      
      Object.keys(data).forEach(deviceId => {
        const status = data[deviceId];
        const statusCard = document.querySelector(`[data-device-id="${deviceId}"]`);
        if (statusCard) {
          const cardBody = statusCard.querySelector('.card-body');
          const statusBadges = cardBody.querySelectorAll('.badge');
          
          statusBadges[0].className = status.installed ? 'badge bg-success me-2' : 'badge bg-warning me-2';
          statusBadges[0].innerHTML = status.installed ? 
            `<i class="bi bi-check-circle"></i> ${status.frida_server_name || 'Installed'}` : 
            '<i class="bi bi-exclamation-triangle"></i> Not Installed';
          
          statusBadges[1].className = status.running ? 'badge bg-success' : 'badge bg-danger';
          statusBadges[1].innerHTML = status.running ? 
            '<i class="bi bi-play-circle"></i> Running' : 
            '<i class="bi bi-stop-circle"></i> Stopped';
          
          const button = cardBody.querySelector('button');
          if (button) {
            if (status.running) {
              button.className = 'btn btn-sm btn-danger stop-frida-server';
              button.innerHTML = '<i class="bi bi-stop-fill"></i> Stop';
            } else {
              button.className = 'btn btn-sm btn-success start-frida-server';
              button.innerHTML = '<i class="bi bi-play-fill"></i> Start';
            }
            button.disabled = false;
          }
          
          console.log(`Manual refresh for ${deviceId}: Running=${status.running}, Installed=${status.installed}`);
        } else {
          console.warn(`Status card not found for device: ${deviceId}`);
        }
      });
      
      appendContent('Status refreshed manually');
    })
    .catch(error => {
      console.error('Error refreshing Frida status:', error);
      appendContent(`Error refreshing status: ${error.message}`);
    });
  };
  
  refreshFridaStatus();
});

let deviceRefreshInterval = null;
const DEVICE_REFRESH_INTERVAL = 10000;

function loadConnectedDevices(silent = false) {
  const devicesContainer = document.getElementById('devicesContainer');
  if (!devicesContainer) return;
  
  if (!silent) {
    devicesContainer.innerHTML = '<div class="text-muted small">Loading devices...</div>';
  }
  
  fetch('/check-device-status')
    .then(res => res.json())
    .then(data => {
      if (data.error) {
        devicesContainer.innerHTML = '<p class="text-danger mb-0">Failed to load devices</p>';
        if (!silent) {
          console.error('Failed to load devices:', data.error);
        }
        return;
      }
      
      if (!data.connected || data.device_count === 0) {
        devicesContainer.innerHTML = '<p class="text-danger mb-0">No device connected</p><small class="text-muted">Make sure your device is connected via USB and USB debugging is enabled.</small>';
        return;
      }
      
      let html = '';
      
      data.devices.forEach(device => {
        if (device.type === 'Android') {
          const deviceName = device.model || 'Android Device';
          html += `<div class="mb-2">`;
          html += `<p class="mb-1"><i class="bi bi-android text-success"></i> <strong>${deviceName}</strong></p>`;
          html += `<p class="mb-1 small text-muted">Serial: ${device.serial_number || device.device_id || 'N/A'}</p>`;
          if (device.android_version && device.android_version !== 'N/A') {
            html += `<p class="mb-1 small text-muted">Android: ${device.android_version}</p>`;
          }
          html += `<span class="badge bg-success"><i class="bi bi-check-circle"></i> Connected</span>`;
          html += `</div>`;
        } else if (device.type === 'iOS') {
          const deviceName = device.model || 'iOS Device';
          html += `<div class="mb-2">`;
          html += `<p class="mb-1"><i class="bi bi-apple"></i> <strong>${deviceName}</strong></p>`;
          html += `<p class="mb-1 small text-muted">UDID: ${device.udid || 'N/A'}</p>`;
          html += `<span class="badge bg-success"><i class="bi bi-check-circle"></i> Connected</span>`;
          html += `</div>`;
        }
      });
      
      devicesContainer.innerHTML = html;
    })
    .catch(err => {
      fetch('/adb-gui/devices')
        .then(res => res.json())
        .then(data => {
          if (!data.success || data.devices.length === 0) {
            devicesContainer.innerHTML = '<p class="text-danger mb-0">No device connected</p><small class="text-muted">Make sure your device is connected via USB and USB debugging is enabled.</small>';
            return;
          }
          
          const connectedDevices = data.devices.filter(d => d.state === 'device');
          let html = '';
          
          if (connectedDevices.length > 0) {
            connectedDevices.forEach(device => {
              const deviceName = device.product || device.model || device.serial || 'Device';
              html += `<p class="mb-1"><i class="bi bi-android text-success"></i> <strong>${deviceName}</strong></p>`;
              html += `<p class="mb-1 small text-muted">Serial: ${device.serial}</p>`;
              html += `<span class="badge bg-success"><i class="bi bi-check-circle"></i> Connected</span>`;
              html += `</div>`;
            });
          } else {
            data.devices.forEach(device => {
              const deviceName = device.product || device.model || device.serial || 'Device';
              let stateBadge = '';
              let stateText = '';
              
              if (device.state === 'offline') {
                stateBadge = 'bg-warning';
                stateText = 'Offline';
              } else if (device.state === 'unauthorized') {
                stateBadge = 'bg-danger';
                stateText = 'Unauthorized';
              } else {
                stateBadge = 'bg-secondary';
                stateText = device.state;
              }
              
              html += `<p class="mb-1"><i class="bi bi-android text-muted"></i> <strong>${deviceName}</strong></p>`;
              html += `<p class="mb-1 small text-muted">Serial: ${device.serial}</p>`;
              html += `<span class="badge ${stateBadge}"><i class="bi bi-exclamation-triangle"></i> ${stateText}</span>`;
              html += `</div>`;
            });
          }
          
          devicesContainer.innerHTML = html;
        })
        .catch(err2 => {
          devicesContainer.innerHTML = '<p class="text-danger mb-0">Error loading devices</p>';
          if (!silent) {
            console.error('Error loading devices:', err2);
          }
        });
    });
}

function startDeviceAutoRefresh() {
  stopDeviceAutoRefresh();
  
  deviceRefreshInterval = setInterval(() => {
    loadConnectedDevices(true);
  }, DEVICE_REFRESH_INTERVAL);
}

function stopDeviceAutoRefresh() {
  if (deviceRefreshInterval) {
    clearInterval(deviceRefreshInterval);
    deviceRefreshInterval = null;
  }
}

document.addEventListener('DOMContentLoaded', function() {
  const devicesContainer = document.getElementById('devicesContainer');
  if (devicesContainer) {
    loadConnectedDevices();
    startDeviceAutoRefresh();
  }
});

document.addEventListener('visibilitychange', function() {
  if (document.hidden) {
    stopDeviceAutoRefresh();
  } else {
    const devicesContainer = document.getElementById('devicesContainer');
    if (devicesContainer) {
      startDeviceAutoRefresh();
    }
  }
});

document.addEventListener('DOMContentLoaded', function() {
  const sendBtn = document.getElementById('sendFridaInputBtn');
  const inputEl = document.getElementById('fridaCommandInput');
  if (sendBtn) {
    sendBtn.addEventListener('click', function() {
      sendFridaInput();
    });
  }
  if (inputEl) {
    inputEl.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        sendFridaInput();
      }
    });
  }

  const packageSelect = document.getElementById('packageSelect');
  if (packageSelect) {
    packageSelect.addEventListener('change', function () {
      if (this.value) {
        try { sessionStorage.setItem(PKG_SELECTED_KEY, this.value); } catch (e) {}
      }
      triggerMCPAnalysis();
    });
    initPackagesOnLoad();
    window.addEventListener('fsr:device-change', function () {
      loadPackages(false);
    });
  }
});

function triggerMCPAnalysis() {
  const packageSelect = document.getElementById('packageSelect');
  const selectedPackage = packageSelect ? packageSelect.value : null;
  const selectedScript = document.getElementById('selectedScript') ? document.getElementById('selectedScript').value : null;

  if (selectedScript === 'auto_generate' && selectedPackage && !selectedPackage.includes('----') && selectedPackage !== 'Loading packages...' && selectedPackage !== 'No packages found') {
    if (confirm("Apakah aplikasi ini akan dilanjutkan ke proses analysis?")) {
      appendContent("Starting MCP/Ghidra analysis for package: " + selectedPackage);
      
      const promptTextArea = document.getElementById('autoGeneratePrompt');
      if (promptTextArea) {
        promptTextArea.value = "Analyzing package... Please wait...";
        promptTextArea.disabled = true;
      }

      fetch('/get-ghidra-context')
        .then(response => {
          if (!response.ok) {
            if (response.status === 404) {
              throw new Error("Endpoint /get-ghidra-context not found. Please restart the Frida Script Runner Python server.");
            }
            throw new Error("HTTP error! Status: " + response.status);
          }
          const contentType = response.headers.get("content-type");
          if (!contentType || !contentType.includes("application/json")) {
            throw new Error("Invalid response content type. Please restart the Frida Script Runner Python server.");
          }
          return response.json();
        })
        .then(data => {
          if (data.success) {
            if (promptTextArea) {
              promptTextArea.value = data.context + "\n\nDescribe what you want to do with this context:\n";
            }
            appendContent("✅ MCP/Ghidra analysis completed successfully");
          } else {
            if (promptTextArea) {
              promptTextArea.value = "";
            }
            appendContent("❌ MCP/Ghidra analysis failed: " + data.error);
          }
        })
        .catch(error => {
          if (promptTextArea) {
            promptTextArea.value = "";
          }
          appendContent("❌ MCP/Ghidra analysis network error: " + error.message);
        })
        .finally(() => {
          if (promptTextArea) {
            promptTextArea.disabled = false;
            promptTextArea.focus();
          }
        });
    }
  }
}

function toggleAutoGenerateInput() {
  const selectedScript = document.getElementById('selectedScript');
  if (selectedScript && selectedScript.value === 'auto_generate') {
    switchWorkbenchTab('ai');
    triggerMCPAnalysis();
  } else {
    switchWorkbenchTab('editor');
  }
}

function generateFridaScript() {
  const promptText = document.getElementById('autoGeneratePrompt').value.trim();
  const generateButton = document.querySelector('button[onclick="generateFridaScript()"]');
  
  if (!promptText) {
    alert('Please enter a description of what you want to hook or bypass.');
    return;
  }
  
  generateButton.disabled = true;
  generateButton.innerHTML = '<i class="bi bi-hourglass-split"></i> Generating...';
  setScriptContent('Generating Frida script, please wait...');
  
  fetch('/generate-frida-script', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      prompt: promptText
    })
  })
  .then(response => response.json())
  .then(data => {
    const promptTextArea = document.getElementById('autoGeneratePrompt');
    if (promptTextArea) {
      promptTextArea.value = "";
    }
    
    if (data.success) {
      setScriptContent(data.script);
      switchWorkbenchTab('editor');
      appendContent('✨ AI Script Generation Successful!');
    } else {
      setScriptContent('// Error generating script\n// ' + (data.error || 'Unknown error occurred') + '\n\n' + (data.script || ''));
      appendContent('❌ AI Script Generation Error: ' + (data.error || 'Unknown error occurred'));
    }
  })
  .catch(error => {
    const promptTextArea = document.getElementById('autoGeneratePrompt');
    if (promptTextArea) {
      promptTextArea.value = "";
    }
    setScriptContent('// Error generating script\n// Network error or server unavailable');
    appendContent('❌ MCP/Ghidra analysis network error: ' + error.message);
  })
  .finally(() => {
    generateButton.disabled = false;
    generateButton.innerHTML = '<i class="bi bi-cpu"></i> Generate Script';
  });
}

// Workbench Tabs, Console Controls, and Resizable Split Pane
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('[data-workbench-tab]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      switchWorkbenchTab(btn.getAttribute('data-workbench-tab'));
    });
  });

  document.querySelectorAll('[data-console-tab]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      switchConsoleTab(btn.getAttribute('data-console-tab'));
    });
  });

  var filterInput = document.getElementById('consoleFilterInput');
  if (filterInput) {
    filterInput.addEventListener('input', applyConsoleFilter);
  }

  var followBtn = document.getElementById('consoleAutoScrollBtn');
  if (followBtn) {
    followBtn.addEventListener('click', function () {
      autoScrollConsole = !autoScrollConsole;
      followBtn.classList.toggle('is-active', autoScrollConsole);
      if (autoScrollConsole) scrollActiveConsole();
    });
  }

  var copyBtn = document.getElementById('consoleCopyBtn');
  if (copyBtn) {
    copyBtn.addEventListener('click', function () {
      var target = activeConsoleTab === 'frida'
        ? document.getElementById('clearOutput')
        : document.getElementById('outputContainer');
      if (!target) return;
      var text = target.innerText || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          copyBtn.innerHTML = '<i class="bi bi-check2"></i>';
          setTimeout(function () { copyBtn.innerHTML = '<i class="bi bi-clipboard"></i>'; }, 1200);
        });
      }
    });
  }

  var clearBtn = document.getElementById('consoleClearBtn');
  if (clearBtn) {
    clearBtn.addEventListener('click', function () {
      if (activeConsoleTab === 'frida') {
        var outFrida = document.getElementById('outputFrida');
        var outList = document.getElementById('output-list');
        if (outFrida) outFrida.innerHTML = '';
        if (outList) outList.innerHTML = '';
      } else {
        clearFSRLogs();
      }
    });
  }

  // Resizable Split Pane (desktop)
  var split = document.getElementById('obsSplit');
  var leftPane = document.getElementById('obsLeftPane');
  var rightPane = document.getElementById('obsRightPane');
  var splitter = document.getElementById('obsSplitter');

  if (split && leftPane && rightPane && splitter) {
    var savedRatio = parseFloat(localStorage.getItem('fsr.splitRatio') || '');
    if (!isNaN(savedRatio) && savedRatio >= 28 && savedRatio <= 75) {
      leftPane.style.flex = '1 1 ' + savedRatio + '%';
      rightPane.style.flex = '1 1 ' + (100 - savedRatio) + '%';
    }

    var dragging = false;
    splitter.addEventListener('mousedown', function (e) {
      if (window.innerWidth < 992) return;
      dragging = true;
      splitter.classList.add('is-dragging');
      document.body.style.userSelect = 'none';
      e.preventDefault();
    });

    document.addEventListener('mousemove', function (e) {
      if (!dragging) return;
      var rect = split.getBoundingClientRect();
      var pct = ((e.clientX - rect.left) / rect.width) * 100;
      pct = Math.max(28, Math.min(75, pct));
      leftPane.style.flex = '1 1 ' + pct.toFixed(1) + '%';
      rightPane.style.flex = '1 1 ' + (100 - pct).toFixed(1) + '%';
      localStorage.setItem('fsr.splitRatio', pct.toFixed(1));
      if (window.monacoEditor) window.monacoEditor.layout();
    });

    document.addEventListener('mouseup', function () {
      if (!dragging) return;
      dragging = false;
      splitter.classList.remove('is-dragging');
      document.body.style.userSelect = '';
    });
  }
});

/* ---- Inline RE Tools (Script Runner tab) ---- */
(function () {
  var pullBtn = document.getElementById('reInlinePullBtn');
  var runBtn = document.getElementById('reInlineRunBtn');
  if (!pullBtn || !runBtn) return;

  var pkgInput = document.getElementById('reInlinePackage');
  var toolSel = document.getElementById('reInlineTool');
  var targetInput = document.getElementById('reInlineTarget');
  var jadxChk = document.getElementById('reInlineJadx');
  var out = document.getElementById('reInlineOutput');
  var activeRun = null;

  function log(line) {
    out.textContent += (out.textContent && out.textContent !== 'Ready.' ? '\n' : '') + line;
    out.scrollTop = out.scrollHeight;
  }

  socket.on('re_tool_output', function (msg) {
    if (msg.run_id !== activeRun) return;
    log(msg.line);
  });
  socket.on('re_tool_done', function (msg) {
    if (msg.run_id !== activeRun) return;
    log('[done] ' + msg.status);
    runBtn.disabled = false;
    pullBtn.disabled = false;
    activeRun = null;
  });

  pullBtn.addEventListener('click', function () {
    var pkg = (pkgInput.value || '').trim();
    if (!pkg) return;
    pullBtn.disabled = true;
    out.textContent = 'Pulling ' + pkg + '...';
    fetch('/api/re-tools/pull-apk', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: pkg }),
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        pullBtn.disabled = false;
        if (!data.success) { log('[error] ' + (data.error || 'pull failed')); return; }
        log('Pulled ' + data.apks.length + ' APK -> ' + data.dir);
        targetInput.value = data.base_apk;
      })
      .catch(function (err) { pullBtn.disabled = false; log('[error] ' + err.message); });
  });

  runBtn.addEventListener('click', function () {
    var tool = toolSel.value;
    var target = (targetInput.value || '').trim();
    if (!target) { log('[error] set a target first'); return; }
    var values = {};
    if (tool === 'dexunprotector') {
      values = { target: target, out_dir: 'tmp/re_out', jadx: jadxChk.checked };
    } else if (tool === 'rea') {
      values = { command: 'decode-android-resources', target: target, extra: '--json' };
    } else {
      values = { lib_dir: target, out_dir: 'tmp/blutter_out' };
    }
    out.textContent = '';
    runBtn.disabled = true;
    fetch('/api/re-tools/' + tool + '/run', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'run', values: values }),
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data.success) { runBtn.disabled = false; log('[error] ' + (data.error || 'run failed')); return; }
        activeRun = data.run_id;
        log('$ ' + data.command);
      })
      .catch(function (err) { runBtn.disabled = false; log('[error] ' + err.message); });
  });
})();

/* ---- Receive a script sent from RE Toolkit ---- */
(function () {
  var pending = localStorage.getItem('fsr.pendingScript');
  if (!pending) return;
  localStorage.removeItem('fsr.pendingScript');
  try {
    var item = JSON.parse(pending);
    if (window.setScriptContent) {
      window.setScriptContent(item.content || '');
      var cb = document.getElementById('customScriptCheckbox');
      if (cb) { cb.checked = true; cb.value = '1'; }
      var logContainer = document.getElementById('outputContainer');
      if (logContainer) logContainer.innerHTML += '<div class="alert alert-info py-2 small">Loaded from RE Toolkit: <code>' + (item.name || 'artifact') + '</code></div>';
    }
  } catch (e) { /* ignore malformed payload */ }
})();
