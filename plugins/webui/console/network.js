(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  let csrf;
  async function json(path, options) {
    const res = await fetch(path, options);
    if (!res.ok) throw new Error((await res.text()).trim());
    return res.json();
  }
  async function refresh() {
    const st = await json('/api/status');
    $('network-new').classList.toggle('hidden', st.joined);
    $('network-owner').classList.toggle('hidden', !st.network_owner || st.network_start_failed);
    $('network-check').classList.toggle('hidden', !st.private_network || st.network_owner || st.network_start_failed);
    if (st.network_start_failed) $('network-result').textContent = '入网配置已保留，但网络未启动。请检查端口和证书有效期。';
    const addr = $('network-owner').elements.bootstrap_address;
    addr.disabled = !!st.shared_fabric;
    addr.classList.toggle('hidden', addr.disabled);
    if (!addr.value) addr.value = st.bootstrap_address || '';
  }
  async function init() {
    csrf = (await json('/api/settings', {headers: {'X-Salp-Console': '1'}, cache: 'no-store'})).csrf;
    await refresh();
  }
  const ready = init().catch(err => { $('network-result').textContent = err.message; });
  $('network-setup').addEventListener('submit', async (e) => {
    e.preventDefault();
    await ready;
    if (!csrf) return;
    const form = e.target, button = e.submitter, output = $('network-result'), code = $('network-code');
    if (button) button.disabled = true;
    output.textContent = '正在处理…';
    code.value = '';
    code.classList.add('hidden');
    try {
      const res = await json(form.dataset.endpoint, {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-Salp-CSRF': csrf},
        body: JSON.stringify(Object.fromEntries(new FormData(form)))
      });
      code.value = res.device_code || res.invite_code || '';
      code.classList.toggle('hidden', !code.value);
      if (code.value) { code.select(); output.textContent = '请复制下面的代码发给对方。'; }
      else if (res.joined) {
        form.reset();
        output.textContent = '已保存入网配置并启动。对端是否可达，请用连接测试确认。';
        await refresh();
      } else output.textContent = res.connected ? '已与建网设备建立加密连接。' : '暂未连到建网设备，请检查对端在线和地址可达。';
    } catch (err) { output.textContent = err.message; }
    finally { if (button) button.disabled = false; }
  });

})();
