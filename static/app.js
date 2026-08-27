let riskChart = null;
let attackChart = null;

// Initialize Chart.js instances with WAF Theme Colors
function initCharts() {
    const riskCtx = document.getElementById('riskChart').getContext('2d');
    riskChart = new Chart(riskCtx, {
        type: 'doughnut',
        data: {
            labels: ['Low', 'Medium', 'High', 'Critical'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: [
                    '#10B981', // emerald-500
                    '#F59E0B', // amber-500
                    '#F97316', // orange-500
                    '#EF4444'  // red-500
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'right',
                    labels: {
                        color: '#94a3b8',
                        font: { family: 'Inter', size: 11 }
                    }
                }
            }
        }
    });

    const attackCtx = document.getElementById('attackChart').getContext('2d');
    attackChart = new Chart(attackCtx, {
        type: 'bar',
        data: {
            labels: ['SQL Injection', 'XSS', 'Command Injection'],
            datasets: [{
                label: 'Detections',
                data: [0, 0, 0],
                backgroundColor: [
                    '#818cf8', // indigo-400
                    '#a78bfa', // violet-400
                    '#60a5fa'  // blue-400
                ],
                borderWidth: 0,
                borderRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { color: '#1e293b' },
                    ticks: {
                        color: '#94a3b8',
                        font: { family: 'Inter', size: 10 }
                    }
                },
                y: {
                    grid: { color: '#1e293b' },
                    ticks: {
                        color: '#94a3b8',
                        font: { family: 'Inter', size: 10 },
                        precision: 0
                    }
                }
            }
        }
    });
}

// Update charts dataset dynamically
function updateCharts(stats) {
    if (riskChart && stats.risk_distribution) {
        riskChart.data.datasets[0].data = [
            stats.risk_distribution.Low || 0,
            stats.risk_distribution.Medium || 0,
            stats.risk_distribution.High || 0,
            stats.risk_distribution.Critical || 0
        ];
        riskChart.update();
    }
    
    if (attackChart && stats.attack_distribution) {
        attackChart.data.datasets[0].data = [
            stats.attack_distribution['SQL Injection'] || 0,
            stats.attack_distribution['XSS'] || 0,
            stats.attack_distribution['Command Injection'] || 0
        ];
        attackChart.update();
    }
}

// Set predefined test presets in the textarea
function setPreset(type) {
    const input = document.getElementById('tester-input');
    if (type === 'sqli') {
        // Base64 encoding of "%5C%27%20OR%201%3D1" -> decodes to: \' OR 1=1
        input.value = "JTVDJTI3JTIwT1IlMjAxJTNEMQ==";
    } else if (type === 'xss') {
        // Base64 encoding of "<script>alert(document.cookie)</script>"
        input.value = "PHNjcmlwdD5hbGVydChkb2N1bWVudC5jb29raWUpPC9zY3JpcHQ+";
    } else if (type === 'cmd') {
        // Base64 encoding of "; cat /etc/passwd"
        input.value = "OyBjYXQgL2V0Yy9wYXNzd2Q=";
    } else if (type === 'pipe') {
        // Base64 encoding of "id | uname -a"
        input.value = "aWQgfCB1bmFtZSAtYQ==";
    } else if (type === 'powershell') {
        // Base64 encoding of "powershell -Command Get-Process"
        input.value = "cG93ZXJzaGVsbCAtQ29tbWFuZCBHZXQtUHJvY2Vzcw==";
    }
}

// Escape HTML utility to prevent injection inside WAF reports
function escapeHtml(str) {
    if (!str) return '';
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Analyze payload via API
async function analyzePayload() {
    const inputField = document.getElementById('tester-input');
    const payload = inputField.value.trim();
    if (!payload) return;

    const btn = document.getElementById('btn-test');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span> Analyzing...';

    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ payload: payload })
        });
        const result = await response.json();
        
        if (result.status === 'success') {
            displayResults(result.data);
            // Refresh counts and charts
            fetchStats();
            fetchLogs();
        } else {
            alert('Analysis failed: ' + (result.message || 'Unknown error'));
        }
    } catch (err) {
        console.error(err);
        alert('Error sending analysis request to server.');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fa-solid fa-play me-1"></i> Analyze Payload';
    }
}

// Display results of ThreatDetector.inspect in the tester UI
function displayResults(data) {
    const resultsDiv = document.getElementById('tester-results');
    resultsDiv.classList.remove('d-none');

    // Update risk score
    document.getElementById('res-score').innerText = data.risk_score;
    
    // Update risk level badge styling
    const levelBadge = document.getElementById('res-level');
    levelBadge.innerText = data.risk_level.toUpperCase();
    levelBadge.className = 'badge px-3 py-2';
    if (data.risk_level === 'Critical') {
        levelBadge.classList.add('bg-danger');
    } else if (data.risk_level === 'High') {
        levelBadge.classList.add('bg-warning', 'text-dark');
    } else if (data.risk_level === 'Medium') {
        levelBadge.classList.add('bg-info', 'text-dark');
    } else {
        levelBadge.classList.add('bg-success');
    }

    // Update classification type & Action Taken
    document.getElementById('res-type').innerText = data.attack_type;
    
    const actionEl = document.getElementById('res-action');
    actionEl.innerText = data.action_taken.toUpperCase();
    actionEl.className = 'fw-bold';
    if (data.action_taken === 'Blocked') {
        actionEl.classList.add('text-rose-500');
        actionEl.classList.remove('text-emerald-500');
    } else {
        actionEl.classList.add('text-emerald-500');
        actionEl.classList.remove('text-rose-500');
    }

    // Update de-obfuscated content
    document.getElementById('res-cleaned').innerText = data.decoded_payload || '[Empty Payload]';

    // Populate de-obfuscation steps accordion
    const accordion = document.getElementById('stepsAccordion');
    accordion.innerHTML = '';
    
    data.deobfuscation_steps.forEach((step, index) => {
        const item = document.createElement('div');
        item.className = 'accordion-item';
        
        const headerId = `headingStep${index}`;
        const collapseId = `collapseStep${index}`;
        const showClass = index === data.deobfuscation_steps.length - 1 ? 'show' : '';
        const collapsedClass = index === data.deobfuscation_steps.length - 1 ? '' : 'collapsed';
        
        item.innerHTML = `
            <h2 class="accordion-header" id="${headerId}">
                <button class="accordion-button ${collapsedClass} py-2 px-3 code-font" type="button" data-bs-toggle="collapse" data-bs-target="#${collapseId}" aria-expanded="${showClass === 'show'}" aria-controls="${collapseId}">
                    <span class="badge bg-slate-800 me-2 text-emerald-400">${index + 1}</span> ${step.type}
                </button>
            </h2>
            <div id="${collapseId}" class="accordion-collapse collapse ${showClass}" aria-labelledby="${headerId}" data-bs-parent="#stepsAccordion">
                <div class="accordion-body bg-slate-950 text-slate-100 code-font text-break">
                    ${escapeHtml(step.result)}
                </div>
            </div>
        `;
        accordion.appendChild(item);
    });

    // Populate AST intent detections list
    const findingsList = document.getElementById('res-findings');
    findingsList.innerHTML = '';
    
    if (data.findings && data.findings.length > 0) {
        data.findings.forEach(finding => {
            const li = document.createElement('li');
            li.className = 'list-group-item bg-slate-950 text-slate-200 small py-2 d-flex align-items-center';
            li.innerHTML = `<i class="fa-solid fa-circle-exclamation text-rose-500 me-2"></i> <span>${escapeHtml(finding)}</span>`;
            findingsList.appendChild(li);
        });
    } else {
        const li = document.createElement('li');
        li.className = 'list-group-item bg-slate-950 text-slate-400 small py-2 italic';
        li.innerText = 'No threat indicators detected in the parsed structure.';
        findingsList.appendChild(li);
    }
}

// Fetch stats and update dashboard counters
async function fetchStats() {
    try {
        const response = await fetch('/api/stats');
        const result = await response.json();
        if (result.status === 'success') {
            const stats = result.data;
            document.getElementById('stat-total').innerText = stats.total_requests;
            document.getElementById('stat-blocked').innerText = stats.total_blocked;
            document.getElementById('stat-critical').innerText = stats.critical_threats;
            document.getElementById('stat-allowed').innerText = stats.total_allowed;
            
            updateCharts(stats);
        }
    } catch (err) {
        console.error('Error fetching WAF stats:', err);
    }
}

// Fetch and display security log rows in table
async function fetchLogs() {
    try {
        const response = await fetch('/api/logs');
        const result = await response.json();
        if (result.status === 'success') {
            const logs = result.data;
            const tbody = document.getElementById('logs-tbody');
            tbody.innerHTML = '';
            
            if (logs.length === 0) {
                tbody.innerHTML = `
                    <tr>
                        <td colspan="7" class="text-center text-slate-500 py-4 italic">
                            No request logs captured yet. Try testing a payload above or send requests to /api/protected.
                        </td>
                    </tr>
                `;
                return;
            }
            
            logs.forEach(log => {
                const tr = document.createElement('tr');
                tr.className = 'border-bottom border-slate-800';
                
                let riskBadgeClass = 'bg-success-subtle text-success border border-success-subtle';
                if (log.risk_level === 'Critical') {
                    riskBadgeClass = 'bg-danger-subtle text-danger border border-danger-subtle';
                } else if (log.risk_level === 'High') {
                    riskBadgeClass = 'bg-warning-subtle text-warning border border-warning-subtle';
                } else if (log.risk_level === 'Medium') {
                    riskBadgeClass = 'bg-info-subtle text-info border border-info-subtle';
                }
                
                const actionClass = log.action_taken === 'Blocked' ? 'text-rose-500 fw-bold' : 'text-emerald-500 fw-semibold';
                
                tr.innerHTML = `
                    <td class="code-font text-slate-400 small">${log.timestamp}</td>
                    <td class="code-font text-slate-300 small">${log.ip_address}</td>
                    <td class="code-font text-slate-100 text-break text-truncate" style="max-width: 250px;" title="${escapeHtml(log.payload)}">${escapeHtml(log.payload)}</td>
                    <td class="code-font text-slate-400 text-break text-truncate" style="max-width: 250px;" title="${escapeHtml(log.decoded_payload)}">${escapeHtml(log.decoded_payload)}</td>
                    <td><span class="badge bg-slate-800 border border-slate-700 text-slate-300">${log.attack_type}</span></td>
                    <td><span class="badge ${riskBadgeClass}">${log.risk_level}</span></td>
                    <td class="${actionClass}">${log.action_taken}</td>
                `;
                tbody.appendChild(tr);
            });
        }
    } catch (err) {
        console.error('Error fetching WAF logs:', err);
    }
}

// Wire up events on startup
document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    fetchStats();
    fetchLogs();
    
    document.getElementById('btn-test').addEventListener('click', analyzePayload);
});
