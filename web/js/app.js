/**
 * app.js - SSH Proxy Management Console SPA Shell
 *
 * Handles tab navigation, API communication, and page initialization.
 */

/* ================================================================
 * Global state
 * ================================================================ */

const AppState = {
    activeSessions: 0,
    totalSessions: 0,
    commandsProcessed: 0,
    commandsBlocked: 0,
};

/* ================================================================
 * API helper
 * ================================================================ */

async function apiGet(path) {
    try {
        const resp = await fetch(path);
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return await resp.json();
    } catch (err) {
        console.error('API GET ' + path + ' failed:', err);
        return null;
    }
}

async function apiPost(path) {
    try {
        const resp = await fetch(path, { method: 'POST' });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return await resp.json();
    } catch (err) {
        console.error('API POST ' + path + ' failed:', err);
        return null;
    }
}

/* ================================================================
 * Tab navigation
 * ================================================================ */

function initTabs() {
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => {
            const tabName = tab.dataset.tab;

            // Update active tab button
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            tab.classList.add('active');

            // Show corresponding content
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            document.getElementById('tab-' + tabName).classList.add('active');

            // Load data for the selected tab
            switch (tabName) {
            case 'dashboard':
                loadDashboard();
                break;
            case 'sessions':
                loadSessions();
                break;
            case 'filters':
                loadFilters();
                break;
            case 'audit':
                loadAuditLog();
                break;
            }
        });
    });
}

/* ================================================================
 * Dashboard
 * ================================================================ */

async function loadDashboard() {
    const data = await apiGet('/api/status');
    if (!data) return;

    document.getElementById('stat-active-sessions').textContent = data.active_sessions || 0;
    document.getElementById('stat-total-sessions').textContent = data.total_sessions || 0;
    document.getElementById('stat-cmds-processed').textContent = data.commands_processed || 0;
    document.getElementById('stat-cmds-blocked').textContent = data.commands_blocked || 0;
    document.getElementById('info-version').textContent = data.version || '-';
    document.getElementById('info-listen').textContent = data.listen || '-';
    document.getElementById('info-webport').textContent = data.web_port || '-';
    document.getElementById('info-rules').textContent = data.rules_count || '0';
}

/* ================================================================
 * Session management
 * ================================================================ */

async function killSession(sessionId) {
    if (!confirm('确认要强制终止会话 ' + sessionId + ' 吗？')) return;

    const resp = await apiPost('/api/sessions/' + sessionId + '/kill');
    if (resp) {
        loadSessions();
    }
}

/* ================================================================
 * Filter rules
 * ================================================================ */

async function reloadFilters() {
    const resp = await apiPost('/api/filters/reload');
    if (resp) {
        alert('过滤规则已重新加载（共 ' + (resp.rules_count || '?') + ' 条规则）');
        loadFilters();
    }
}

/* ================================================================
 * Periodic refresh
 * ================================================================ */

let refreshTimer = null;

function startAutoRefresh() {
    if (refreshTimer) clearInterval(refreshTimer);
    refreshTimer = setInterval(() => {
        const activeTab = document.querySelector('.tab.active');
        if (!activeTab) return;
        switch (activeTab.dataset.tab) {
        case 'dashboard':
            loadDashboard();
            break;
        case 'sessions':
            loadSessions();
            break;
        }
    }, 5000); // Refresh every 5 seconds
}

/* ================================================================
 * Initialize
 * ================================================================ */

document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    loadDashboard();
    startAutoRefresh();
});
