/**
 * ROCKED v2.0 - Main Application JavaScript
 */

// WebSocket connection
const socket = io();

// State
let scanCount = 0;
let findingsCount = 0;
let vulnsCount = 0;
let targets = [];

// ============== INITIALIZATION ==============

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initSocket();
    initCheatsheets();
    initResponseTabs();
    loadWorkspace();
});

function initNavigation() {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', () => {
            const tab = item.dataset.tab;
            switchTab(tab);
        });
    });

    // Add target button
    document.getElementById('addTarget').addEventListener('click', addTarget);
    document.getElementById('globalTarget').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') addTarget();
    });

    // Export report button
    document.getElementById('exportReport').addEventListener('click', exportReport);
}

function initSocket() {
    socket.on('connect', () => {
        updateStatus('Connected', 'success');
    });

    socket.on('disconnect', () => {
        updateStatus('Disconnected', 'error');
    });

    socket.on('log', (data) => {
        appendToTerminal(data.message, data.level, data.timestamp);
    });

    socket.on('scan_complete', (data) => {
        updateStatus('Ready', 'success');
        scanCount++;
        updateStats();

        if (data.results && data.results.vulnerable) {
            findingsCount++;
            updateStats();
        }
    });
}

function initCheatsheets() {
    document.querySelectorAll('.cheat-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.cheat-tab').forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            loadCheatsheet(tab.dataset.cheat);
        });
    });

    // Load first cheatsheet
    loadCheatsheet('sqli');
}

function initResponseTabs() {
    document.querySelectorAll('.resp-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.resp-tab').forEach(t => t.classList.remove('active'));
            tab.classList.add('active');

            const target = tab.dataset.target;
            document.getElementById('respBody').classList.toggle('hidden', target !== 'respBody');
            document.getElementById('respHeaders').classList.toggle('hidden', target !== 'respHeaders');
        });
    });
}

// ============== TAB NAVIGATION ==============

function switchTab(tabName) {
    // Update nav items
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.toggle('active', item.dataset.tab === tabName);
    });

    // Update tab contents
    document.querySelectorAll('.tab-content').forEach(content => {
        content.classList.toggle('active', content.id === `tab-${tabName}`);
    });
}

// ============== TARGET MANAGEMENT ==============

function addTarget() {
    const input = document.getElementById('globalTarget');
    const target = input.value.trim();

    if (target && !targets.includes(target)) {
        targets.push(target);
        updateTargetsList();
        updateStats();

        // Save to workspace
        fetch('/api/workspace/target', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target })
        });

        input.value = '';
    }
}

function updateTargetsList() {
    const list = document.getElementById('targetsList');
    const workspaceList = document.getElementById('workspaceTargets');

    if (targets.length === 0) {
        list.innerHTML = '<li class="empty-state">No targets added yet</li>';
        workspaceList.innerHTML = '<li class="empty-state">No targets</li>';
    } else {
        list.innerHTML = targets.map(t => `
            <li>
                <span>${t}</span>
                <button onclick="removeTarget('${t}')" class="btn-clear" style="padding: 4px 8px;">
                    <i class="fas fa-times"></i>
                </button>
            </li>
        `).join('');

        workspaceList.innerHTML = targets.map(t => `<li>${t}</li>`).join('');
    }
}

function removeTarget(target) {
    targets = targets.filter(t => t !== target);
    updateTargetsList();
    updateStats();
}

// ============== SCANNING FUNCTIONS ==============

function startSqliScan() {
    const url = document.getElementById('sqliUrl').value.trim();
    if (!url) {
        alert('Please enter a target URL');
        return;
    }

    const methods = {
        error: document.getElementById('sqliError').checked,
        boolean: document.getElementById('sqliBoolean').checked,
        time: document.getElementById('sqliTime').checked,
        union: document.getElementById('sqliUnion').checked
    };

    updateStatus('Scanning...', 'warning');
    clearOutput('sqli');

    fetch('/api/scan/sqli', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, methods })
    });
}

function startEnumScan() {
    const target = document.getElementById('enumTarget').value.trim();
    if (!target) {
        alert('Please enter a target');
        return;
    }

    const options = {
        dirs: document.getElementById('enumDirs').checked,
        ports: document.getElementById('enumPorts').checked,
        subdomains: document.getElementById('enumSubs').checked,
        headers: document.getElementById('enumHeaders').checked,
        robots: document.getElementById('enumRobots').checked
    };

    const threads = parseInt(document.getElementById('enumThreads').value);

    updateStatus('Enumerating...', 'warning');
    clearOutput('enum');

    fetch('/api/scan/enumerate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, options, threads })
    });
}

function startFingerprintScan() {
    const url = document.getElementById('fpUrl').value.trim();
    if (!url) {
        alert('Please enter a target URL');
        return;
    }

    const options = {
        cms: document.getElementById('fpCms').checked,
        framework: document.getElementById('fpFramework').checked,
        server: document.getElementById('fpServer').checked,
        waf: document.getElementById('fpWaf').checked,
        os: document.getElementById('fpOs').checked,
        js: document.getElementById('fpJs').checked
    };

    updateStatus('Fingerprinting...', 'warning');
    clearOutput('fp');

    fetch('/api/scan/fingerprint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, options })
    });
}

function searchVuln() {
    const query = document.getElementById('vulnQuery').value.trim();
    if (!query) {
        alert('Please enter a search query');
        return;
    }

    const type = document.querySelector('input[name="vulnType"]:checked').value;

    updateStatus('Searching...', 'warning');
    clearOutput('vuln');

    fetch('/api/scan/vuln', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, type })
    });
}

function stopScan() {
    fetch('/api/scan/stop', { method: 'POST' });
    updateStatus('Stopped', 'warning');
}

function quickScan(type) {
    const target = document.getElementById('globalTarget').value.trim();
    if (!target) {
        alert('Please enter a target in the top bar');
        return;
    }

    switch (type) {
        case 'full':
            document.getElementById('fpUrl').value = target;
            switchTab('fingerprint');
            startFingerprintScan();
            break;
        case 'web':
            document.getElementById('enumTarget').value = target;
            switchTab('enum');
            startEnumScan();
            break;
        case 'vuln':
            document.getElementById('vulnQuery').value = target;
            switchTab('vuln');
            searchVuln();
            break;
    }
}

// ============== PAYLOAD TOOLKIT ==============

async function encodePayload() {
    const text = document.getElementById('payloadInput').value;
    const encoding = document.getElementById('encodingType').value;

    const response = await fetch('/api/payload/encode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, encoding })
    });

    const data = await response.json();
    document.getElementById('payloadOutput').value = data.result;
}

async function decodePayload() {
    const text = document.getElementById('payloadInput').value;
    const encoding = document.getElementById('encodingType').value;

    const response = await fetch('/api/payload/decode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, encoding })
    });

    const data = await response.json();
    document.getElementById('payloadOutput').value = data.result;
}

async function generatePayloads() {
    const attackType = document.getElementById('attackType').value;

    const response = await fetch('/api/payload/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: attackType })
    });

    const data = await response.json();
    const container = document.getElementById('generatedPayloads');

    container.innerHTML = data.payloads.map(p => `
        <div class="payload-item" onclick="copyText('${escapeHtml(p)}')">${escapeHtml(p)}</div>
    `).join('');
}

// ============== HASH TOOLKIT ==============

async function identifyHash() {
    const hash = document.getElementById('hashInput').value.trim();
    if (!hash) return;

    const response = await fetch('/api/hash/identify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hash })
    });

    const data = await response.json();
    const container = document.getElementById('hashResults');

    container.innerHTML = data.results.map(r => `
        <div class="hash-result-item">
            <span class="hash-type">${r.type}</span>
            <span class="hash-confidence">${r.confidence}% confidence</span>
        </div>
    `).join('');
}

async function generateHash() {
    const text = document.getElementById('hashGenInput').value;
    const algorithm = document.getElementById('hashAlgorithm').value;

    const response = await fetch('/api/hash/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, algorithm })
    });

    const data = await response.json();
    document.getElementById('hashGenOutput').value = data.result;
}

// ============== JWT ANALYZER ==============

async function decodeJwt() {
    const token = document.getElementById('jwtInput').value.trim();
    if (!token) return;

    const response = await fetch('/api/jwt/decode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token })
    });

    const data = await response.json();

    document.getElementById('jwtHeader').textContent = JSON.stringify(data.header, null, 2);
    document.getElementById('jwtPayload').textContent = JSON.stringify(data.payload, null, 2);
}

async function analyzeJwt() {
    const token = document.getElementById('jwtInput').value.trim();
    if (!token) return;

    const response = await fetch('/api/jwt/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token })
    });

    const data = await response.json();
    const container = document.getElementById('jwtAnalysis');

    container.innerHTML = data.vulnerabilities.map(v => `
        <div class="hash-result-item" style="border-left: 3px solid ${v.severity === 'high' ? 'var(--error)' : 'var(--warning)'}">
            <span class="hash-type">${v.name}</span>
            <span class="hash-confidence">${v.description}</span>
        </div>
    `).join('');
}

// ============== REQUEST BUILDER ==============

async function sendRequest() {
    const url = document.getElementById('reqUrl').value.trim();
    if (!url) {
        alert('Please enter a URL');
        return;
    }

    const method = document.getElementById('reqMethod').value;
    let headers = {};

    try {
        const headersText = document.getElementById('reqHeaders').value.trim();
        if (headersText) {
            headers = JSON.parse(headersText);
        }
    } catch (e) {
        alert('Invalid JSON in headers');
        return;
    }

    const body = document.getElementById('reqBody').value;
    const followRedirects = document.getElementById('reqRedirects').checked;

    updateStatus('Sending request...', 'warning');

    const response = await fetch('/api/request/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, method, headers, body, followRedirects })
    });

    const data = await response.json();

    // Update response meta
    const statusClass = `status-${Math.floor(data.status / 100)}00`;
    document.getElementById('responseMeta').innerHTML = `
        <span class="${statusClass}">${data.status}</span> | ${data.time}ms | ${data.size} bytes
    `;

    // Update response body
    document.getElementById('respBody').textContent = data.body;

    // Update response headers
    document.getElementById('respHeaders').textContent = JSON.stringify(data.headers, null, 2);

    updateStatus('Ready', 'success');
}

function clearRequest() {
    document.getElementById('reqUrl').value = '';
    document.getElementById('reqHeaders').value = '';
    document.getElementById('reqBody').value = '';
    document.getElementById('respBody').textContent = '';
    document.getElementById('respHeaders').textContent = '';
    document.getElementById('responseMeta').innerHTML = '';
}

// ============== CHEATSHEETS ==============

async function loadCheatsheet(category) {
    const response = await fetch(`/api/cheatsheet/${category}`);
    const data = await response.json();
    const container = document.getElementById('cheatsheetContent');

    container.innerHTML = `
        <h3>${data.title}</h3>
        ${data.sections.map(section => `
            <div class="cheat-section">
                <h4>${section.name}</h4>
                ${section.items.map(item => `
                    <div class="cheat-item" onclick="copyText(\`${escapeHtml(item)}\`)">
                        <code>${escapeHtml(item)}</code>
                        <i class="fas fa-copy copy-icon"></i>
                    </div>
                `).join('')}
            </div>
        `).join('')}
    `;
}

// ============== WORKSPACE ==============

async function loadWorkspace() {
    const response = await fetch('/api/workspace');
    const data = await response.json();

    targets = data.targets || [];
    updateTargetsList();

    document.getElementById('workspaceNotes').value = data.notes || '';
}

async function saveNotes() {
    const notes = document.getElementById('workspaceNotes').value;

    await fetch('/api/workspace', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes })
    });

    alert('Notes saved!');
}

async function exportReport() {
    window.open('/api/report/download/html', '_blank');
}

// ============== TERMINAL ==============

function appendToTerminal(message, level = 'info', timestamp = '') {
    const terminal = document.getElementById('terminalBody');
    const line = document.createElement('div');
    line.className = 'log-line';
    line.innerHTML = `<span class="log-time">[${timestamp}]</span> <span class="log-${level}">${escapeHtml(message)}</span>`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
}

function clearGlobalTerminal() {
    document.getElementById('terminalBody').innerHTML = '';
}

function toggleTerminal() {
    document.getElementById('globalTerminal').classList.toggle('collapsed');
}

function clearOutput(type) {
    const outputIds = {
        sqli: 'sqliOutput',
        enum: 'enumOutput',
        fp: 'fpOutput',
        vuln: 'vulnOutput'
    };
    document.getElementById(outputIds[type]).innerHTML = '';
}

// ============== UTILITIES ==============

function updateStatus(text, type) {
    const statusText = document.getElementById('statusText');
    const statusDot = document.querySelector('.status-dot');

    statusText.textContent = text;

    statusDot.style.background =
        type === 'success' ? 'var(--success)' :
        type === 'warning' ? 'var(--warning)' :
        type === 'error' ? 'var(--error)' : 'var(--info)';
}

function updateStats() {
    document.getElementById('targetsCount').textContent = targets.length;
    document.getElementById('scansCount').textContent = scanCount;
    document.getElementById('findingsCount').textContent = findingsCount;
    document.getElementById('vulnsCount').textContent = vulnsCount;
}

function copyText(text) {
    navigator.clipboard.writeText(text).then(() => {
        // Show brief feedback
        const notification = document.createElement('div');
        notification.textContent = 'Copied!';
        notification.style.cssText = `
            position: fixed;
            bottom: 220px;
            right: 20px;
            background: var(--accent-primary);
            color: var(--bg-primary);
            padding: 10px 20px;
            border-radius: 5px;
            z-index: 1000;
            animation: fadeIn 0.3s ease;
        `;
        document.body.appendChild(notification);
        setTimeout(() => notification.remove(), 1500);
    });
}

function copyOutput(elementId) {
    const element = document.getElementById(elementId);
    const text = element.value || element.textContent;
    copyText(text);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
