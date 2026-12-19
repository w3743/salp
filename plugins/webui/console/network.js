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
    $('network-announce').classList.toggle('hidden', !st.lan_listening);
    $('network-new').classList.toggle('hidden', st.joined || st.lan_waiting);
    for (const id of ['scan', 'network-lan']) $(id).classList.toggle('hidden', !st.lan_supported || st.fabric_ready);
    $('network-fabric').classList.toggle('hidden', st.fabric_ready);
    $('network-create').classList.toggle('hidden', !st.fabric_ready);
    for (const id of ['network-owner', 'network-revoke']) $(id).classList.toggle('hidden', !st.network_owner || st.network_start_failed);
    $('network-check').classList.toggle('hidden', !st.private_network || st.network_owner || st.network_start_failed);
    if (st.lan_waiting) $('network-result').textContent = '配置已保留。请仅连接一个专用网络，再重启 Salp。';
    else if (st.network_start_failed) $('network-result').textContent = '入网配置已保留，网络未启动：' + st.network_start_failure;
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
    const form = e.target, button = e.submitter || form.querySelector('button'), notice = form.querySelector('output'), output = notice || $('network-result'), code = $('network-code');
    if (form.id === 'network-revoke' && !confirm('永久撤销此设备的私网访问？')) return;
    if (button) button.disabled = true;
    output.textContent = form.id === 'scan' ? '正在查找…' : notice ? '正在开放发现…' : '正在处理…';
    if (!notice) code.classList.add('hidden');
    try {
      const res = await json(form.dataset.endpoint, {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-Salp-CSRF': csrf},
        body: JSON.stringify(form.id === 'network-lan' ? {lan:true} : Object.fromEntries(new FormData(form)))
      });
      if (form.id === 'scan') {
        notice.textContent = res.candidates?.length ? '核对后选择地址，再确认保存。' : '未发现设备，请对方开启发现。';
        for (const addr of res.candidates || []) {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn';
          b.textContent = addr;
          b.onclick = () => {
            const f = $('network-fabric');
            f.querySelector('details').open = true;
            f.elements.relays.value = 'tcp://' + addr;
            f.elements.relays.focus();
          };
          notice.append(b);
        }
        return;
      }
      if (notice) { notice.textContent = '发现已关闭'; return; }
      code.value = res.device_code || res.invite_code || '';
      code.classList.toggle('hidden', !code.value);
      if (code.value) { code.select(); output.textContent = '请把下方代码发给对方。'; }
      else if (res.revoked) {
        form.reset();
        output.textContent = '已撤销设备。其他成员同步后会拒绝其新连接。';
      } else if (res.configured) {
        form.reset();
        await refresh();
        output.textContent = res.lan_endpoint ? '已监听 tcp://' + res.lan_endpoint + '，可创建网络。' : '地址已保存。';
      } else if (res.joined) {
        form.reset();
        output.textContent = '已启动，请测试连接。';
        await refresh();
      } else output.textContent = res.connected ? '已与建网设备建立加密连接。' : '连接失败，请检查网络。';
    } catch (err) { output.textContent = err.message; }
    finally { if (button) button.disabled = false; }
  });

})();
