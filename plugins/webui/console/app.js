(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = { view: 'overview', marketTab: 'official', peerId: '', mounted: new Map(), settings: null, app: null, grantId: '', grantCaps: [] };
  const TITLES = { overview: '总览与入网', plugins: '插件与应用', market: '市场与更新', network: '网络与运维', settings: '系统设置', app: '应用工作区' };
  const ROLE_MAP = { leaf: '普通节点 (leaf)', edge_relay: '中继节点 (edge_relay)', core_seed: '引导节点 (core_seed)' };
  const TIER_MAP = { 1: ['推荐', 'b-ok'], 2: ['社区', 'b-warn'], 3: ['已撤销', 'b-err'] };
  const RT_MAP = { 1: '内置', 2: 'WASM 沙箱', 3: '原生 IPC' };
  const ACT_MAP = { enable: '已启用', disable: '已停用', start: '已启动', stop: '已停止', remove: '已卸载' };

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'class') el.className = v;
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      el.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    }
    return el;
  }

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  let toastTimer;
  function notify(msg, isErr) {
    const t = $('toast');
    t.textContent = msg;
    t.className = 'toast' + (isErr ? ' err' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add('hidden'), isErr ? 4500 : 2600);
  }

  async function api(url, opts) {
    const res = await fetch(url, opts);
    const txt = await res.text();
    if (!res.ok) throw new Error(txt.trim() || `HTTP ${res.status}`);
    try { return JSON.parse(txt); } catch { return txt; }
  }

  async function consoleSettings() {
    state.settings = await api('/api/settings', { headers: { 'X-Salp-Console': '1' }, cache: 'no-store' });
    return state.settings;
  }

  async function postJSON(url, body) {
    if (!state.settings) await consoleSettings().catch(() => {});
    const headers = { 'Content-Type': 'application/json' };
    if (state.settings?.csrf) headers['X-Salp-CSRF'] = state.settings.csrf;
    return api(url, { method: 'POST', headers, body: JSON.stringify(body) });
  }

  function fmtBytes(n) {
    if (!n) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0, v = Number(n);
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
  }

  function fmtBps(n) { return n ? `${fmtBytes(n)}/s` : '0 B/s'; }

  function fmtUptime(sec) {
    const s = Number(sec || 0);
    if (s < 60) return `${s} 秒`;
    if (s < 3600) return `${Math.floor(s / 60)} 分钟`;
    return `${Math.floor(s / 3600)} 小时 ${Math.floor((s % 3600) / 60)} 分`;
  }

  function renderKV(container, rows) {
    clear(container);
    for (const [k, v, cls] of rows) {
      container.appendChild(h('div', { class: 'kv' },
        h('div', { class: 'kv-k' }, k),
        h('div', { class: 'kv-v' + (cls ? ' ' + cls : '') }, v ?? '—')
      ));
    }
  }

  // --- Navigation ---
  function syncNavActive() {
    document.querySelectorAll('#nav-list .nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === state.view));
    document.querySelectorAll('#nav-plugins .nav-btn').forEach((b) => b.classList.toggle('active', state.view === 'app' && b.dataset.app === state.app));
  }

  function switchView(v) {
    if (v !== 'app' && state.view === 'app') {
      $('plugin-frame').removeAttribute('src');
      $('app-loading').classList.add('hidden');
      state.app = null;
      history.replaceState(null, '', location.pathname + location.search);
    }
    state.view = v;
    $('view-title').textContent = TITLES[v] || v;
    syncNavActive();
    document.querySelectorAll('.view').forEach((s) => s.classList.toggle('hidden', s.id !== 'view-' + v));
    loadCurrent();
  }

  function switchMarketTab(tab) {
    state.marketTab = tab;
    document.querySelectorAll('#market-tabs .tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    ['official', 'community', 'revocations'].forEach((t) => $('tab-' + t).classList.toggle('hidden', t !== tab));
    loadMarket();
  }

  // --- Loaders ---
  async function loadOverview() {
    const [st, mounted] = await Promise.all([
      api('/api/status'),
      api('/api/mounted-plugins').catch(() => ({ plugins: [] }))
    ]);
    state.peerId = st.peer_id || '';
    $('hdr-dot').className = st.network_start_failed ? 'dot err' : (st.joined ? 'dot ok' : 'dot');
    $('hdr-role').textContent = ROLE_MAP[st.role] || st.role || '在线';
    $('hdr-peer').textContent = state.peerId || '—';

    if (st.network_start_failed) {
      $('overview-headline').textContent = '网络未正常启动';
      $('overview-sub').textContent = st.network_start_failure || '请检查私网配置';
    } else if (st.joined) {
      $('overview-headline').textContent = `已连接到网络：${st.network || '默认网络'}`;
      $('overview-sub').textContent = `已挂载 ${(mounted.plugins || []).length} 个应用`;
    } else {
      $('overview-headline').textContent = '节点已就绪，尚未入网';
      $('overview-sub').textContent = '可创建/加入私网，或直接打开应用';
    }

    renderKV($('overview-kv'), [
      ['节点角色', ROLE_MAP[st.role] || st.role],
      ['所属网络', st.network || '尚未入网'],
      ['公网 IPv6', st.has_global_ipv6 ? (st.is_dual_stack ? '双栈可用' : '仅 IPv6') : '未检测到'],
      ['已安装插件', String(st.plugins ?? 0)],
      ['离线消息暂存', String(st.mailbox ?? 0)],
      ['运行时长', fmtUptime(st.uptime_secs)],
      ['监听地址', st.listen_addr || '—', 'mono']
    ]);

    const entry = $('network-entry');
    entry.classList.toggle('hidden', st.mode !== 'desktop' || (st.joined && !st.private_network));
    entry.textContent = st.private_network ? '管理私有网络' : '创建或加入私有网络';
    renderMounted(mounted);
  }

  function tierBadge(item) {
    const [label, color] = TIER_MAP[item.trust_tier] || ['社区', 'b-warn'];
    return h('span', { class: 'badge ' + color }, label);
  }

  const appHash = (id) => '#app=' + encodeURIComponent(id);
  const appPath = (id) => '/p/' + encodeURIComponent(id) + '/';

  function openApp(id) {
    const item = state.mounted.get(id);
    if (!item) return notify('暂无可打开界面', true);
    const frame = $('plugin-frame');
    frame.removeAttribute('src');
    // Never give community content access to the console origin. Scripts are
    // additionally disabled by the server policy for both kinds of mount.
    frame.setAttribute('sandbox', item.trust_tier === 1 ? 'allow-forms allow-same-origin' : '');
    $('app-name').textContent = item.name || id;
    $('app-source').replaceWith(Object.assign(tierBadge(item), { id: 'app-source' }));
    $('app-new-tab').href = '/' + appHash(id);
    $('app-loading').classList.remove('hidden');
    state.app = id;
    history.replaceState(null, '', '/' + appHash(id));
    frame.src = appPath(id);
    switchView('app');
  }

  function renderMounted(mounted) {
    const items = (mounted.plugins || []).filter((item) =>
      typeof item.plugin_id === 'string' && /^[a-z0-9][a-z0-9._-]{0,127}$/.test(item.plugin_id) && item.trust_tier !== 3);
    state.mounted = new Map(items.map((item) => [item.plugin_id, item]));
    const list = $('mounted-list');
    const nav = $('nav-plugins');
    clear(list);
    clear(nav);
    if (!items.length) {
      list.appendChild(h('div', { class: 'empty' }, '暂无已挂载的插件。'));
      return;
    }
    nav.appendChild(h('div', { class: 'muted small nav-section' }, '应用与插件'));
    for (const item of items) {
      const id = item.plugin_id;
      const name = item.name || id;
      nav.appendChild(h('button', { class: 'nav-btn', type: 'button', 'data-app': id, onclick: () => openApp(id) }, name, ' ', tierBadge(item)));
      list.appendChild(h('article', { class: 'item plugin-card' },
        h('div', null, h('strong', null, name), ' ', tierBadge(item), ' ', h('span', { class: 'muted small mono' }, item.version || '')),
        h('div', { class: 'row' },
          h('button', { class: 'btn btn-sm btn-primary', type: 'button', onclick: () => openApp(id) }, '直接打开'),
          h('a', { class: 'btn btn-sm', href: '/' + appHash(id), target: '_blank', rel: 'noopener noreferrer' }, '新窗口'))));
    }
    syncNavActive();
  }

  async function loadPlugins() {
    const [res, mounted] = await Promise.all([
      api('/api/plugins'),
      api('/api/mounted-plugins').catch(() => ({ plugins: [] }))
    ]);
    renderMounted(mounted);
    const tbody = $('plugins-tbody');
    clear(tbody);
    const list = res.plugins || [];
    if (!list.length) {
      tbody.appendChild(h('tr', null, h('td', { colspan: 6, class: 'empty' }, '尚未安装插件。')));
      return;
    }
    for (const p of list) {
      const id = p.plugin_id;
      const [tl, tc] = TIER_MAP[p.trust_tier] || ['未知', ''];
      const caps = p.granted_capabilities || [];
      const acts = [];
      if (state.mounted.has(id)) acts.push(h('button', { type: 'button', class: 'btn btn-sm btn-primary', onclick: () => openApp(id) }, '打开'));
      acts.push(h('button', { type: 'button', class: 'btn btn-sm', onclick: () => pluginAction(id, p.enabled ? 'disable' : 'enable') }, p.enabled ? '停用' : '启用'));
      acts.push(h('button', { type: 'button', class: 'btn btn-sm', onclick: () => openGrant(id, caps) }, '权限'));
      acts.push(h('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: () => { if (confirm(`确认卸载插件 ${id}？`)) pluginAction(id, 'remove'); } }, '卸载'));

      tbody.appendChild(h('tr', null,
        h('td', null, h('strong', null, (p.manifest && p.manifest.name) || id), ' ', h('span', { class: 'muted small mono' }, `${id}@${p.version || '-'}`)),
        h('td', null, h('span', { class: 'badge ' + tc }, tl)),
        h('td', null, RT_MAP[p.runtime_type] || '—'),
        h('td', null, h('span', { class: 'badge ' + (p.enabled ? 'b-ok' : '') }, p.enabled ? '已启用' : '已停用')),
        h('td', { class: 'small muted' }, `${caps.length} 项`),
        h('td', { class: 'right' }, h('div', { class: 'row right-align' }, acts))
      ));
    }
  }

  async function pluginAction(id, action) {
    try {
      await postJSON('/api/plugins/action', { id, action });
      notify(`插件 ${id} ${ACT_MAP[action] || action}`);
      await loadPlugins();
    } catch (e) { notify(e.message, true); }
  }

  function openGrant(id, caps) {
    state.grantId = id;
    state.grantCaps = caps.map((c) => ({ type: c.type || '', scope: c.scope || '' }));
    $('dlg-grant-title').textContent = `权限授权 · ${id}`;
    renderGrantRows();
    $('dlg-grant').showModal();
  }

  function renderGrantRows() {
    const box = $('grant-rows');
    clear(box);
    if (!state.grantCaps.length) {
      box.appendChild(h('div', { class: 'empty' }, '暂无权限（默认零权限）'));
      return;
    }
    state.grantCaps.forEach((c, idx) => {
      box.appendChild(h('div', { class: 'item' },
        h('div', null, h('strong', null, c.type), ' ', h('span', { class: 'mono muted' }, c.scope)),
        h('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: () => { state.grantCaps.splice(idx, 1); renderGrantRows(); } }, '移除')
      ));
    });
  }

  async function loadMarket() {
    if (state.marketTab === 'official') {
      const data = await api('/api/official-index');
      const box = $('official-index-body');
      clear(box);
      const idx = data && data.index !== undefined ? data.index : data;
      const entries = (idx && (idx.plugins || idx.entries)) || [];
      if (!idx || !entries.length) {
        box.appendChild(h('div', { class: 'empty' }, '尚无推荐索引。'));
        return;
      }
      const list = h('div', { class: 'list' });
      for (const e of entries) {
        const m = e.manifest || e;
        const pid = m.pluginId || m.plugin_id || m.id || '—';
        list.appendChild(h('div', { class: 'item' },
          h('div', null, h('strong', null, m.name || pid), ' ', h('span', { class: 'mono small muted' }, `${pid} v${m.version || '-'}`)),
          h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { $('ab-panel').open = true; $('ab-stage-id').value = pid; $('ab-ctrl-id').value = pid; notify(`已填入 ${pid} 到升级栏`); } }, '填入升级栏')
        ));
      }
      box.appendChild(list);
    } else if (state.marketTab === 'community') {
      const data = await api('/api/community-index');
      const box = $('community-list');
      clear(box);
      const entries = (data && (data.entries || data.plugins)) || (Array.isArray(data) ? data : []);
      if (!entries.length) {
        box.appendChild(h('div', { class: 'empty' }, '社区索引为空。'));
        return;
      }
      const list = h('div', { class: 'list' });
      for (const e of entries) {
        const m = e.manifest || e;
        const pid = m.pluginId || m.plugin_id || '—', ver = m.version || '';
        list.appendChild(h('div', { class: 'item' },
          h('div', null,
            h('strong', null, m.name || pid), ' ',
            h('span', { class: 'badge b-warn' }, '社区'), ' ',
            h('span', { class: 'mono small muted' }, `${pid}@${ver}`)
          ),
          h('button', { type: 'button', class: 'btn btn-sm btn-primary', onclick: async () => {
            try {
              await postJSON('/api/community/install', { plugin_id: pid, version: ver, capabilities: [] });
              notify(`已安装 ${pid}（默认零权限）`);
            } catch (err) { notify(err.message, true); }
          } }, '沙箱安装')
        ));
      }
      box.appendChild(list);
    } else {
      const data = await api('/api/plugin-revocations');
      const box = $('revocations-list');
      clear(box);
      const list = (data && data.revocations) || [];
      if (!list.length) {
        box.appendChild(h('div', { class: 'empty' }, '当前无插件撤销记录。'));
        return;
      }
      const wrap = h('div', { class: 'list' });
      for (const r of list) {
        wrap.appendChild(h('div', { class: 'item' },
          h('div', null,
            h('span', { class: 'badge b-err' }, '已撤销'), ' ',
            h('span', { class: 'mono' }, r.artifact_sha256 || r.plugin_id || '—'),
            r.reason ? h('div', { class: 'small muted' }, r.reason) : null
          )
        ));
      }
      box.appendChild(wrap);
    }
  }

  async function loadNetwork() {
    const [ng, tr] = await Promise.all([api('/api/netgrade'), api('/api/traffic')]);
    const c = ng.connectivity || {};
    renderKV($('netgrade-kv'), [
      ['当前角色', ROLE_MAP[ng.active_role] || ng.active_role],
      ['推荐角色', ROLE_MAP[ng.recommended_role] || ng.recommended_role],
      ['双栈桥接', ng.dual_stack_bridge ? '已启用' : '未启用'],
      ['公网 IPv6', c.has_global_ipv6 ? '可用' : '不可用'],
      ['公网 IPv4', c.has_public_ipv4 ? '可用' : 'NAT 后'],
      ['外接电源', c.on_ac_power === false ? '电池模式' : '外接供电']
    ]);

    const sh = tr.shaper || {};
    const cas = tr.cas_offload || {};
    renderKV($('traffic-kv'), [
      ['实测上行带宽', fmtBps(sh.measured_upload_bps)],
      ['当前允许中继', fmtBps(sh.allowed_relay_bps)],
      ['本机前台状态', sh.foreground_busy ? '活跃（已避让）' : '空闲'],
      ['累计中继流量', fmtBytes(sh.total_relayed_bytes)],
      ['CAS 分片拉取', String(cas.chunks_fetched ?? cas.total_fetched ?? 0)]
    ]);
    const pct = Math.round((sh.max_relay_ratio ?? 0.2) * 100);
    $('relay-ratio').value = String(Math.min(50, Math.max(5, pct)));
    $('relay-ratio-val').textContent = `${$('relay-ratio').value}%`;
  }

  function renderSettings(data) {
    const item = data.autostart || {};
    $('startup-enabled').checked = Boolean(item.enabled);
    $('startup-enabled').disabled = !item.supported;
    $('startup-info').textContent = item.supported ? '仅影响当前系统用户。' : '不支持开机自启。';
    renderKV($('startup-detail'), [['启动程序', item.exec_path], ['监听地址', data.listen], ['数据目录', data.data_dir]]);
  }

  async function loadSettings() {
    try { renderSettings(await consoleSettings()); }
    catch { renderSettings({}); }
  }

  $('startup-enabled').addEventListener('change', async (e) => {
    e.target.disabled = true;
    try {
      await postJSON('/api/settings/autostart', { enabled: e.target.checked });
      notify('已更新开机自启');
    } catch (err) { notify(err.message, true); }
    await loadSettings();
  });

  $('plugin-frame').addEventListener('load', () => $('app-loading').classList.add('hidden'));
  $('app-reload').addEventListener('click', () => {
    if (state.app) { $('app-loading').classList.remove('hidden'); $('plugin-frame').src = appPath(state.app); }
  });

  async function loadCurrent() {
    try {
      if (state.view === 'overview') await loadOverview();
      else if (state.view === 'plugins') await loadPlugins();
      else if (state.view === 'market') await loadMarket();
      else if (state.view === 'network') await loadNetwork();
      else if (state.view === 'settings') await loadSettings();
      $('last-sync').textContent = `更新于 ${new Date().toLocaleTimeString()}`;
    } catch (e) {
      $('hdr-dot').className = 'dot err';
      notify(`加载失败：${e.message}`, true);
    }
  }

  // --- Event wiring ---
  $('nav-list').addEventListener('click', (e) => {
    const b = e.target.closest('.nav-btn');
    if (b) switchView(b.dataset.view);
  });
  $('market-tabs').addEventListener('click', (e) => {
    const b = e.target.closest('.tab');
    if (b) switchMarketTab(b.dataset.tab);
  });
  $('btn-refresh').addEventListener('click', loadCurrent);
  $('btn-regrade').addEventListener('click', loadNetwork);
  $('btn-copy-peer').addEventListener('click', async () => {
    if (!state.peerId) return;
    try { await navigator.clipboard.writeText(state.peerId); notify('已复制节点 PeerID'); }
    catch { notify('复制失败', true); }
  });

  $('btn-toggle-install').addEventListener('click', () => $('form-install-local').classList.toggle('hidden'));
  $('form-install-local').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await postJSON('/api/plugins/install', { path: $('local-plugin-path').value.trim() });
      $('local-plugin-path').value = '';
      $('form-install-local').classList.add('hidden');
      notify('本地插件已安装');
      loadPlugins();
    } catch (err) { notify(err.message, true); }
  });

  function parseScope(raw) {
    const m = /^(\d+(?:\.\d+)?)\s*(kb|mb|gb)$/i.exec(raw);
    if (!m) return raw;
    const mul = { kb: 1024, mb: 1048576, gb: 1073741824 }[m[2].toLowerCase()];
    return String(Math.round(Number(m[1]) * mul));
  }
  $('btn-grant-add').addEventListener('click', () => {
    const type = $('grant-new-type').value.trim(), scope = parseScope($('grant-new-scope').value.trim());
    if (!type) return notify('请填写权限类型', true);
    state.grantCaps.push({ type, scope });
    $('grant-new-type').value = '';
    $('grant-new-scope').value = '';
    renderGrantRows();
  });
  $('btn-grant-close').addEventListener('click', () => $('dlg-grant').close());
  $('form-grant').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await postJSON('/api/plugins/grant', { id: state.grantId, capabilities: state.grantCaps });
      $('dlg-grant').close();
      notify(`已更新 ${state.grantId} 授权`);
      loadPlugins();
    } catch (err) { notify(err.message, true); }
  });

  $('btn-toggle-official-apply').addEventListener('click', () => $('form-official-apply').classList.toggle('hidden'));
  $('form-official-apply').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await postJSON('/api/official-index/apply', JSON.parse($('official-index-json').value));
      $('official-index-json').value = '';
      $('form-official-apply').classList.add('hidden');
      notify('推荐索引验签并应用成功');
      loadMarket();
    } catch (err) { notify(err.message, true); }
  });

  $('form-ab-stage').addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = $('ab-stage-file').files[0];
    if (!file) return;
    try {
      const manifest = JSON.parse($('ab-stage-manifest').value);
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = '';
      for (let i = 0; i < buf.length; i += 8192) bin += String.fromCharCode(...buf.subarray(i, i + 8192));
      const res = await postJSON('/api/official-plugin/stage', {
        plugin_id: $('ab-stage-id').value.trim(),
        manifest,
        artifact_base64: btoa(bin)
      });
      $('ab-ctrl-id').value = res.plugin_id || $('ab-stage-id').value.trim();
      notify(`已暂存至槽位 ${res.slot}（v${res.version}）`);
    } catch (err) { notify(err.message, true); }
  });

  $('btn-ab-activate').addEventListener('click', async () => {
    const id = $('ab-ctrl-id').value.trim();
    if (!id) return notify('请先填写目标插件 ID', true);
    try {
      const res = await postJSON('/api/official-plugin/activate', { plugin_id: id });
      notify(`已切换至槽位 ${res.slot}（v${res.version}）`);
    } catch (err) { notify(err.message, true); }
  });
  $('btn-ab-rollback').addEventListener('click', async () => {
    const id = $('ab-ctrl-id').value.trim();
    if (!id) return notify('请先填写目标插件 ID', true);
    if (!confirm(`确认回滚插件 ${id}？`)) return;
    try {
      const res = await postJSON('/api/official-plugin/rollback', { plugin_id: id });
      notify(`已回滚至槽位 ${res.slot}（v${res.version}）`);
    } catch (err) { notify(err.message, true); }
  });

  $('btn-toggle-comm-merge').addEventListener('click', () => $('form-comm-merge').classList.toggle('hidden'));
  $('form-comm-merge').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await postJSON('/api/community-index/merge', JSON.parse($('comm-entry-json').value));
      $('comm-entry-json').value = '';
      $('form-comm-merge').classList.add('hidden');
      notify('社区条目已合并');
      loadMarket();
    } catch (err) { notify(err.message, true); }
  });

  $('btn-toggle-rev-add').addEventListener('click', () => $('form-rev-add').classList.toggle('hidden'));
  $('form-rev-add').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!confirm('确认导入撤销记录？匹配插件将被清除。')) return;
    try {
      await postJSON('/api/plugin-revocations', JSON.parse($('rev-json').value));
      $('rev-json').value = '';
      $('form-rev-add').classList.add('hidden');
      notify('撤销记录已生效');
      loadMarket();
    } catch (err) { notify(err.message, true); }
  });

  $('relay-ratio').addEventListener('input', (e) => { $('relay-ratio-val').textContent = `${e.target.value}%`; });
  $('form-ratio').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await postJSON('/api/traffic', { max_relay_ratio: Number($('relay-ratio').value) / 100 });
      notify('中继上行占比已保存');
      loadNetwork();
    } catch (err) { notify(err.message, true); }
  });

  $('btn-chunk-get').addEventListener('click', () => {
    const hash = $('chunk-hash').value.trim();
    if (!/^[a-fA-F0-9]{64}$/.test(hash)) return notify('请输入 SHA-256', true);
    window.open(`/api/chunks/${encodeURIComponent(hash)}`, '_blank', 'noopener');
  });
  $('chunk-file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    const hash = $('chunk-hash').value.trim();
    e.target.value = '';
    if (!file) return;
    if (!/^[a-fA-F0-9]{64}$/.test(hash)) return notify('请输入 SHA-256', true);
    try {
      const res = await api(`/api/chunks/${encodeURIComponent(hash)}`, { method: 'PUT', body: await file.arrayBuffer() });
      notify(`分片已写入：${res.hash || hash}`);
    } catch (err) { notify(err.message, true); }
  });

  $('form-fallback').addEventListener('submit', async (e) => {
    e.preventDefault();
    const force = $('fb-force').checked;
    if (force && !confirm('确认强制触发带外恢复？')) return;
    const mirrors = $('fb-mirrors').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    try {
      const res = await postJSON('/api/fallback/recover', {
        force,
        p2p_healthy: $('fb-p2p').checked,
        local_sequence: Number($('fb-seq').value || 0),
        mirrors: mirrors.length ? mirrors : undefined
      });
      const pre = $('fb-result');
      pre.textContent = JSON.stringify(res, null, 2);
      pre.classList.remove('hidden');
      notify('带外恢复检查已完成');
    } catch (err) { notify(err.message, true); }
  });

  setInterval(() => {
    if (document.visibilityState === 'visible' && state.view === 'overview') loadOverview().catch(() => {});
  }, 15000);

  loadCurrent().then(() => {
    const match = /^#app=(.*)$/.exec(location.hash);
    if (match) {
      try { openApp(decodeURIComponent(match[1])); }
      catch { notify('应用地址无效', true); }
    }
  });
})();
