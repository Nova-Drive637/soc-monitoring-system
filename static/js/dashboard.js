async function get(url) {
  const r = await fetch(url);
  return r.json();
}

async function loadKPIs() {
  const d = await get('/api/kpis');
  document.getElementById('kpi-events').textContent = d.total_events.toLocaleString();
  document.getElementById('kpi-alerts').textContent = d.security_alerts;
  document.getElementById('kpi-blocked').textContent = d.threats_blocked;
  document.getElementById('kpi-users').textContent = d.active_users.toLocaleString();
  document.getElementById('alert-badge').textContent = d.security_alerts;
}

async function loadRecentAlerts() {
  const alerts = await get('/api/recent-alerts');
  const ul = document.getElementById('recent-alerts');
  ul.innerHTML = '';
  alerts.forEach(a => {
    const li = document.createElement('li');
    li.innerHTML = `<span class="sev-${a.severity}">●</span>
      <strong>${a.rule_name}</strong>
      <div style="color:#8fa3c7">${a.description || ''}</div>
      <small>${a.source_ip || ''} • ${new Date(a.alert_time).toLocaleString()}</small>`;
    li.style.cursor = 'pointer';
    li.onclick = () => window.location.href = `/incident/${a.id}`;
    ul.appendChild(li);
  });
}

async function loadTopIPs() {
  const ips = await get('/api/top-ips');
  const ul = document.getElementById('top-ips');
  const max = Math.max(...ips.map(i => i.attempts), 1);
  ul.innerHTML = '';
  ips.forEach((ip, idx) => {
    const li = document.createElement('li');
    li.innerHTML = `<strong>${idx + 1}. ${ip.ip}</strong>
      <span style="float:right">${ip.attempts}</span>
      <div class="bar"><div style="width:${(ip.attempts / max) * 100}%"></div></div>`;
    ul.appendChild(li);
  });
}

async function loadLogs() {
  const logs = await get('/api/logs');
  const tbody = document.querySelector('#logs-table tbody');
  tbody.innerHTML = '';
  logs.forEach(l => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${new Date(l.event_time).toLocaleTimeString()}</td>
      <td>${l.event_type}</td>
      <td>${l.source_ip || '-'}</td>
      <td><span class="sev-${l.severity}">${l.status}</span></td>`;
    tbody.appendChild(tr);
  });
}

async function loadHealth() {
  const h = await get('/api/health');
  const g = document.getElementById('gauges');
  g.innerHTML = `
    <div class="gauge"><p>${h.security_score}%</p><small>Security Score</small></div>
    <div class="gauge"><p>${h.database_score}%</p><small>Database Health</small></div>
    <div class="gauge"><p>${h.detection_score}%</p><small>Detection Engine</small></div>
    <div class="gauge"><p>${h.network_score}%</p><small>Network Health</small></div>`;
}

let donutChart = null;
let weeklyChart = null;

async function loadCharts() {
  const stats = await get('/api/threat-stats');
  const pretty = {
    failed_login: 'Failed Login',
    successful_login: 'Successful Login',
    malware_detected: 'Malware',
    port_scan: 'Port Scan',
    suspicious_activity: 'Suspicious Activity'
  };
  const labels = stats.map(s => pretty[s.label] || s.label);
  const data = stats.map(s => s.value);

  if (donutChart) donutChart.destroy();
  donutChart = new Chart(document.getElementById('donut'), {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data,
        backgroundColor: ['#4da3ff','#ff5c7a','#ffb020','#a78bfa','#22c55e','#f472b6']
      }]
    },
    options: {
      plugins: {
        legend: { labels: { color: '#c7d6ef' } }
      }
    }
  });

  const weekly = await get('/api/weekly');
  if (weeklyChart) weeklyChart.destroy();
  weeklyChart = new Chart(document.getElementById('weekly'), {
    type: 'line',
    data: {
      labels: weekly.map(w => w.day),
      datasets: [{
        label: 'Events',
        data: weekly.map(w => w.value),
        borderColor: '#4da3ff',
        backgroundColor: 'rgba(77, 163, 255, 0.15)',
        fill: true,
        tension: 0.4
      }]
    },
    options: {
      plugins: { legend: { labels: { color: '#c7d6ef' } } },
      scales: {
        x: { ticks: { color: '#7a8bb0' } },
        y: { ticks: { color: '#7a8bb0' } }
      }
    }
  });
}

let mapInstance = null;

async function loadMap() {
  const points = await get('/api/map');

  if (!mapInstance) {
    mapInstance = L.map('map', {
      zoomControl: false,
      attributionControl: false,
      scrollWheelZoom: false
    }).setView([20, 0], 2);

    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 5
    }).addTo(mapInstance);
  }

  mapInstance.eachLayer(layer => {
    if (layer instanceof L.Marker) {
      mapInstance.removeLayer(layer);
    }
  });

  points.forEach(p => {
    if (!p.lat || !p.lng) return;
    const color = {
      critical: '#ff3b5c',
      high: '#ff8a3d',
      medium: '#ffd166',
      low: '#22c55e'
    }[p.severity || 'low'];

    const icon = L.divIcon({
      className: '',
      html: `<div class="pulse-dot" style="background:${color}"></div>`,
      iconSize: [10, 10]
    });

    L.marker([p.lat, p.lng], { icon })
      .addTo(mapInstance)
      .bindPopup(`<b>${p.country}</b><br>${p.ip}<br>${p.attempts} attempts`);
  });
}

function refreshTimestamp() {
  document.getElementById('last-updated').textContent = new Date().toLocaleString();
}

let _autoRefreshStarted = false;

async function init() {
  await loadKPIs();
  await loadRecentAlerts();
  await loadTopIPs();
  await loadLogs();
  await loadHealth();
  await loadCharts();
  await loadMap();
  refreshTimestamp();

  if (!_autoRefreshStarted) {
    _autoRefreshStarted = true;
    setInterval(async () => {
      await loadKPIs();
      await loadRecentAlerts();
      await loadTopIPs();
      await loadLogs();
      await loadHealth();
      await loadCharts();
      await loadMap();
      refreshTimestamp();
    }, 15000);
  }
}

async function simulateAttack() {
  const btn = document.getElementById('simulate-btn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Simulating...';
  }
  try {
    const r = await fetch('/api/simulate', { method: 'POST' });
    const d = await r.json();
    alert(`Simulated ${d.created} events (${d.alerts} new alerts) from ${d.attacker_ip}`);
    await init();
  } catch (e) {
    alert('Simulation failed: ' + e.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = '⚡ Simulate Attack';
    }
  }
}

document.addEventListener('DOMContentLoaded', init);