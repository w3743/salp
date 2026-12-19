(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  let csrf;
  const show = m => { const o = $('network-result'); o.textContent = m || ''; o.classList.toggle('hidden', !m); };
  async function req(p, o) {
    const r = await fetch(p, o);
    if (!r.ok) throw new Error((await r.text()).trim() || `HTTP ${r.status}`);
    return r.json();
  }
  async function refresh() {
    const s = await req('/api/status');
    $('network-new').classList.toggle('hidden', s.joined);
    $('network-fabric').classList.toggle('hidden', s.fabric_ready);
    $('network-create').classList.toggle('hidden', !s.fabric_ready);
    for (const id of ['network-owner', 'network-revoke']) $(id).classList.toggle('hidden', !s.network_owner || s.network_start_failed);
    $('network-check').classList.toggle('hidden', !s.private_network || s.network_owner || s.network_start_failed);
    if (s.network_start_failed) { $('network-state').textContent = '状态：未启动'; show('网络未启动：' + s.network_start_failure); }
    else if (s.joined) $('network-state').textContent = '状态：已入网 ' + (s.network || '') + (s.network_owner ? '（建网人）' : '');
    else $('network-state').textContent = s.fabric_ready ? '状态：底网就绪，可创建或加入私网。' : '状态：请先完成步骤 1 配置底网。';
  }
  const ready = req('/api/settings', {headers: {'X-Salp-Console': '1'}, cache: 'no-store'}).then(d => { csrf = d.csrf; return refresh(); }).catch(e => show(e.message));
  $('network-copy').addEventListener('click', async () => {
    const v = $('network-code').value;
    if (!v) return;
    try { await navigator.clipboard.writeText(v); show('已复制到剪贴板。'); }
    catch { $('network-code').select(); show('已选中，请按 Ctrl+C 复制。'); }
  });
  $('network-setup').addEventListener('submit', async e => {
    e.preventDefault();
    await ready;
    if (!csrf) return;
    const f = e.target, b = e.submitter || f.querySelector('button'), c = $('network-code'), w = $('network-code-wrap');
    if (f.id === 'network-revoke' && !confirm('永久撤销此设备访问？')) return;
    if (b) b.disabled = true;
    show('处理中…'); c.value = ''; w.classList.add('hidden');
    try {
      const r = await req(f.dataset.endpoint, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Salp-CSRF': csrf}, body: JSON.stringify(Object.fromEntries(new FormData(f)))});
      c.value = r.device_code || r.invite_code || '';
      w.classList.toggle('hidden', !c.value);
      if (c.value) { c.select(); show('已生成，点击“一键复制”发给对方。'); }
      else if (r.revoked) { f.reset(); show('已撤销该设备。'); }
      else if (r.configured) { f.reset(); await refresh(); show('中继已启用，现在可创建或加入私网。'); }
      else if (r.joined) { f.reset(); show('已保存并启动，可用下方测试连接。'); await refresh(); }
      else show(r.connected ? '已与建网设备建立加密连接。' : '暂未连到建网设备，请检查对端在线与中继。');
    } catch (err) { show(err.message); }
    finally { if (b) b.disabled = false; }
  });
})();
