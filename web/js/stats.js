/**
 * stats.js - Statistics and audit log display
 */

async function loadAuditLog() {
    const data = await apiGet('/api/audit-log?count=100');
    const tbody = document.getElementById('audit-tbody');

    if (!data || !Array.isArray(data)) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#8599a9;">无法加载审计日志</td></tr>';
        return;
    }

    if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#8599a9;">暂无审计记录</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(entry => {
        let actionClass = 'badge-allow';
        switch (entry.action) {
        case 'DENY':  actionClass = 'badge-deny'; break;
        case 'WARN':  actionClass = 'badge-warn'; break;
        case 'LOG':   actionClass = 'badge-log'; break;
        default:      actionClass = 'badge-allow'; break;
        }

        let cmdDisplay = (entry.cmd || '').length > 60
            ? (entry.cmd || '').substring(0, 57) + '...'
            : (entry.cmd || '');

        return '<tr>' +
            '<td>' + (entry.time || '-') + '</td>' +
            '<td>' + ((entry.session || '').substring(0, 8) || '-') + '</td>' +
            '<td>' + (entry.user || '-') + '</td>' +
            '<td>' + (entry.backend || '-') + '</td>' +
            '<td title="' + (entry.cmd || '') + '">' + cmdDisplay + '</td>' +
            '<td><span class="badge ' + actionClass + '">' + (entry.action || 'ALLOW') + '</span></td>' +
            '</tr>';
    }).join('');
}
