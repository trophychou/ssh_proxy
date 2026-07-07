/**
 * filters.js - Filter rules management
 */

async function loadFilters() {
    const data = await apiGet('/api/filters');
    const tbody = document.getElementById('filters-tbody');
    const countEl = document.getElementById('filters-count');

    if (!data || !Array.isArray(data)) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#8599a9;">无法加载过滤规则</td></tr>';
        countEl.textContent = '0 条规则';
        return;
    }

    countEl.textContent = data.length + ' 条规则';

    if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#8599a9;">暂无过滤规则</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(r => {
        let actionClass = 'badge-allow';
        let actionLabel = '允许';
        switch (r.action) {
        case 'deny':  actionClass = 'badge-deny'; actionLabel = '禁止'; break;
        case 'warn':  actionClass = 'badge-warn'; actionLabel = '警告'; break;
        case 'log':   actionClass = 'badge-log';  actionLabel = '记录'; break;
        default:      actionClass = 'badge-allow'; actionLabel = '允许'; break;
        }

        let typeLabel = {
            'regex': '正则表达式',
            'exact': '精确匹配',
            'glob':  '通配符',
        }[r.match_type] || r.match_type;

        let enabledLabel = r.enabled !== false ?
            '<span class="badge badge-active">启用</span>' :
            '<span class="badge badge-closed">禁用</span>';

        return '<tr>' +
            '<td>' + (r.id || '-') + '</td>' +
            '<td>' + (r.name || '-') + '</td>' +
            '<td><code>' + (r.pattern_raw || r.pattern || '-') + '</code></td>' +
            '<td>' + typeLabel + '</td>' +
            '<td><span class="badge ' + actionClass + '">' + actionLabel + '</span></td>' +
            '<td>' + (r.priority || 0) + '</td>' +
            '<td>' + enabledLabel + '</td>' +
            '</tr>';
    }).join('');
}

/* Initialize event handlers when DOM is ready */
document.addEventListener('DOMContentLoaded', () => {
    const reloadBtn = document.getElementById('btn-reload-filters');
    if (reloadBtn) {
        reloadBtn.addEventListener('click', reloadFilters);
    }

    const refreshSessionsBtn = document.getElementById('btn-refresh-sessions');
    if (refreshSessionsBtn) {
        refreshSessionsBtn.addEventListener('click', loadSessions);
    }

    const refreshAuditBtn = document.getElementById('btn-refresh-audit');
    if (refreshAuditBtn) {
        refreshAuditBtn.addEventListener('click', loadAuditLog);
    }
});
