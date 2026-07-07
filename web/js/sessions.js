/**
 * sessions.js - Session list and management
 */

async function loadSessions() {
    const data = await apiGet('/api/sessions');
    const tbody = document.getElementById('sessions-tbody');
    const countEl = document.getElementById('sessions-count');

    if (!data || !Array.isArray(data)) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:#8599a9;">无法加载会话数据</td></tr>';
        return;
    }

    countEl.textContent = data.length + ' 个会话';

    if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:#8599a9;">暂无活跃会话</td></tr>';
        return;
    }

    tbody.innerHTML = data.map(s => {
        let stateClass = s.state === 'ACTIVE' ? 'badge-active' : 'badge-closed';
        let stateLabel = {
            'NEW': '新建',
            'KEY_EXCHANGE': '密钥交换',
            'AUTHENTICATING': '认证中',
            'CONNECTING': '连接中',
            'ACTIVE': '活跃',
            'CLOSING': '关闭中',
            'CLOSED': '已关闭',
        }[s.state] || s.state;

        let connectedAt = s.connected_at ? new Date(s.connected_at * 1000).toLocaleString('zh-CN') : '-';

        return '<tr>' +
            '<td title="' + s.session_id + '">' + s.session_id.substring(0, 8) + '...</td>' +
            '<td><span class="badge ' + stateClass + '">' + stateLabel + '</span></td>' +
            '<td>' + (s.client_ip || '-') + '</td>' +
            '<td>' + (s.client_username || '-') + '</td>' +
            '<td>' + (s.backend_name || s.backend_host || '-') + '</td>' +
            '<td>' + (s.num_channels || 0) + '</td>' +
            '<td>' + connectedAt + '</td>' +
            '<td><button class="btn-kill" onclick="killSession(\'' + s.session_id + '\')">终止</button></td>' +
            '</tr>';
    }).join('');
}
