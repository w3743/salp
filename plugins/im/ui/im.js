"use strict";
const by = id => document.getElementById(id);
const make = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
const SVG_NS = "http://www.w3.org/2000/svg";
function svgIcon(paths) {
  const s = document.createElementNS(SVG_NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  for (const d of paths) {
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", d);
    s.append(p);
  }
  return s;
}
function hashColor(id) {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) | 0;
  return "av-" + (Math.abs(h) % 8);
}
function initials(name, kind) {
  if (kind === "group") return (name || "群").slice(0, 1).toUpperCase();
  const clean = (name || "?").replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, "");
  return (clean.slice(0, 2) || name.slice(0, 1) || "?").toUpperCase();
}
function makeAvatar(id, name, kind, size, online) {
  const wrap = make("span", undefined, "av-wrap");
  const av = make("span", initials(name, kind), "avatar " + (size ? size + " " : "") + hashColor(id));
  av.setAttribute("aria-hidden", "true");
  wrap.append(av);
  if (online !== undefined) wrap.append(make("span", undefined, online ? "presence on" : "presence"));
  return wrap;
}

let current = "", mode = "all", panel = "", state, convs = [], busy = false, again = false, noticeTimer = 0;
const sent = new Map();
const dayKey = s => new Date(s * 1000).toLocaleDateString();
function dayLabel(s) {
  const d = new Date(s * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) return "今天";
  const y = new Date(now);
  y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return "昨天";
  return d.toLocaleDateString();
}
const timeStr = s => new Date(s * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
const chosen = () => convs.find(c => c.key === current);
const sender = m => m.from ?? m.sender ?? "";

function showNotice(msg, autoClear = false) {
  const el = by("notice");
  clearTimeout(noticeTimer);
  el.textContent = msg || "";
  el.hidden = !msg;
  if (msg && autoClear) noticeTimer = setTimeout(() => { el.hidden = true; el.textContent = ""; }, 2600);
}
async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showNotice("已复制 " + label, true);
  } catch {
    showNotice("复制失败，请手动选中复制", true);
  }
}
async function api(path, data) {
  const opts = data === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)};
  const res = await fetch(path, opts);
  if (!res.ok) throw new Error("操作未完成（" + res.status + "）");
  return res.json();
}
async function update() {
  if (busy) { again = true; return; }
  busy = true;
  try {
    state = await api("/api/bootstrap");
    build();
    list();
    chat();
  } catch (e) { showNotice(e.message); }
  finally {
    busy = false;
    if (again) { again = false; void update(); }
  }
}
function build() {
  const dm = new Map();
  const peer = id => {
    if (!dm.has(id)) dm.set(id, {key: "dm:" + id, id, kind: "dm", name: id.slice(0, 12), online: state.peers.includes(id), messages: []});
    return dm.get(id);
  };
  for (const id of state.peers) peer(id);
  for (const m of state.dms) peer(m.peer_id).messages.push(m);
  for (const [id, msgs] of sent) peer(id).messages.push(...msgs);
  convs = [
    ...dm.values(),
    ...state.groups.map(g => ({
      key: "group:" + g.group_id, id: g.group_id, kind: "group", name: g.name, epoch: g.epoch, members: g.members, online: true, messages: g.messages
    }))
  ];
  for (const c of convs) c.messages.sort((a, b) => a.sent_at - b.sent_at);
  convs.sort((a, b) => (b.messages.at(-1)?.sent_at || 0) - (a.messages.at(-1)?.sent_at || 0) || a.name.localeCompare(b.name));
  by("self").textContent = state.self;
  const selfAv = by("self-av");
  selfAv.textContent = initials(state.self, "dm");
  selfAv.className = "avatar small " + hashColor(state.self);
  by("sync").disabled = !state.offline_ready;
}
function list() {
  const q = by("filter").value.trim().toLowerCase();
  const box = by("conversations");
  box.replaceChildren();
  let count = 0;
  for (const c of convs) {
    if ((mode !== "all" && c.kind !== mode) || (!c.name.toLowerCase().includes(q) && !c.id.toLowerCase().includes(q))) continue;
    count++;
    const b = make("button", undefined, "row");
    b.type = "button";
    b.setAttribute("aria-pressed", String(c.key === current));
    const last = c.messages.at(-1);
    const preview = last ? ((sender(last) === state.self ? "我: " : "") + last.text) : (c.kind === "group" ? "本机群组 · " + c.members.length + " 人" : "点击开始加密对话");
    const idCol = make("span", undefined, "identity");
    idCol.append(make("strong", c.name), make("small", preview));
    const meta = make("span", undefined, "row-meta");
    if (last) meta.append(make("span", timeStr(last.sent_at), "row-time"));
    if (c.kind === "group") meta.append(make("span", "群组", "row-tag"));
    b.append(makeAvatar(c.id, c.name, c.kind, "", c.online), idCol, meta);
    b.onclick = () => {
      current = c.key;
      showNotice("");
      by("text").value = "";
      autoGrow();
      setPanel("");
      list();
      chat(true);
      if (!by("send").hidden) by("text").focus();
    };
    box.append(b);
  }
  if (!count) box.append(make("p", q ? "未找到匹配的会话" : "暂无会话，点击右上角 ＋ 新建群组", "conv-empty"));
}
function sameGroup(a, b) {
  return !!a && !!b && sender(a) === sender(b) && dayKey(a.sent_at) === dayKey(b.sent_at) && Math.abs(a.sent_at - b.sent_at) <= 300;
}
function renderWelcome(box) {
  const card = make("div", undefined, "welcome");
  const logo = make("div", undefined, "welcome-logo");
  logo.append(svgIcon(["M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"]));
  card.append(logo, make("h2", "欢迎使用 Salp 聊天"), make("p", "点对点端到端加密通信。选择左侧会话，或分享你的节点 ID 与好友建立连接。"));
  if (state?.self) {
    const idCard = make("div", undefined, "id-card");
    idCard.append(make("span", state.self, "mono"));
    const cp = make("button", "复制 ID", "accent");
    cp.type = "button";
    cp.onclick = () => void copyText(state.self, "本机节点 ID");
    idCard.append(cp);
    card.append(idCard);
  }
  const act = make("button", "新建群组");
  act.type = "button";
  act.onclick = () => by("group-dialog").showModal();
  card.append(act);
  box.append(card);
}
function chat(scroll = false) {
  const c = chosen(), box = by("messages");
  const bottom = box.scrollHeight - box.clientHeight - box.scrollTop < 60;
  const oldTop = box.scrollTop;
  by("shell").classList.toggle("open", !!c);
  const headAvWrap = by("head-av-wrap");
  headAvWrap.hidden = !c;
  if (c) {
    const headAv = by("head-av");
    headAv.textContent = initials(c.name, c.kind);
    headAv.className = "avatar small " + hashColor(c.id);
    by("head-dot").className = c.online ? "presence on" : "presence";
  }
  by("title").textContent = c?.name || "Salp 聊天";
  by("subtitle").textContent = !c
    ? "端到端加密点对点会话"
    : c.kind === "group"
      ? "本机群组 · " + c.members.length + " 位成员 · Epoch " + c.epoch
      : c.online ? "端到端加密 · 密封离线信箱已就绪" : "端到端加密 · 仅历史记录";
  by("find").disabled = by("detail").disabled = !c;
  by("find").setAttribute("aria-pressed", String(panel === "search"));
  by("detail").setAttribute("aria-pressed", String(panel === "details"));

  const canSend = !!c && c.kind === "dm" && state.peers.includes(c.id);
  by("send").hidden = !canSend;
  const hint = by("composer-hint");
  if (c && !canSend) {
    hint.textContent = c.kind === "group" ? "当前为本机群组，网络群消息投递尚未开放" : "该联系人未配置离线信箱，暂不可投递新消息";
    hint.hidden = false;
  } else {
    hint.hidden = true;
  }

  box.replaceChildren();
  if (!c) {
    renderWelcome(box);
  } else if (!c.messages.length) {
    box.append(make("p", "暂无消息，发一条打个招呼吧", "empty"));
  } else {
    c.messages.forEach((m, i, ms) => {
      if (!i || dayKey(ms[i - 1].sent_at) !== dayKey(m.sent_at)) {
        const d = make("div", undefined, "date");
        d.append(make("span", dayLabel(m.sent_at)));
        box.append(d);
      }
      const from = sender(m), out = from === state.self;
      const prev = sameGroup(ms[i - 1], m), next = sameGroup(m, ms[i + 1]);
      const seq = prev ? (next ? "middle" : "last") : (next ? "first" : "single");
      const row = make("div", undefined, out ? "msg out" : "msg");
      row.id = "msg-" + i;
      row.dataset.seq = seq;

      if (!out) {
        const avCol = make("div", undefined, "msg-av");
        if (seq === "single" || seq === "last") avCol.append(makeAvatar(from || c.id, from.slice(0, 12) || c.name, "dm", "mini"));
        row.append(avCol);
      }
      const col = make("div", undefined, "msg-col");
      if (!out && !prev && c.kind === "group") col.append(make("span", from.slice(0, 12), "msg-sender"));
      col.append(make("div", m.text, "bubble"));
      if (seq === "single" || seq === "last" || m.deposited) {
        const foot = make("div", undefined, "msg-foot");
        foot.append(make("span", timeStr(m.sent_at)));
        if (out) {
          const chk = make("span", m.deposited ? "✓ 已投递信箱" : "✓", "msg-check");
          foot.append(chk);
        }
        col.append(foot);
      }
      row.append(col);
      box.append(row);
    });
  }
  box.scrollTop = scroll || bottom ? box.scrollHeight : oldTop;
  if (panel === "details") setPanel(panel);
  if (panel === "search") by("extra-body").querySelector("input")?.oninput();
}
function setPanel(p) {
  panel = p;
  const c = chosen(), body = by("extra-body");
  by("extras").hidden = !p || !c;
  by("find").setAttribute("aria-pressed", String(panel === "search" && !!c));
  by("detail").setAttribute("aria-pressed", String(panel === "details" && !!c));
  if (!p || !c) return;
  body.replaceChildren();
  by("extra-title").textContent = p === "search" ? "搜索聊天记录" : "会话详情";
  if (p === "details") {
    const hero = make("div", undefined, "detail-hero");
    hero.append(makeAvatar(c.id, c.name, c.kind, "lg", c.online), make("h3", c.name));
    hero.append(make("small", c.kind === "group" ? "本机加密群组 · Epoch " + c.epoch : (c.online ? "离线信箱已就绪" : "未配置离线投递")));
    body.append(hero);

    const idBlock = make("div", undefined, "detail-block");
    idBlock.append(make("span", c.kind === "group" ? "群组 ID" : "节点 PeerID", "detail-label"));
    const idCard = make("div", undefined, "id-card");
    idCard.append(make("span", c.id, "mono"));
    const cp = make("button", "复制");
    cp.type = "button";
    cp.onclick = () => void copyText(c.id, "ID");
    idCard.append(cp);
    idBlock.append(idCard);
    body.append(idBlock);

    if (c.kind === "group") {
      const mBlock = make("div", undefined, "detail-block");
      mBlock.append(make("span", "群成员（" + c.members.length + "）", "detail-label"));
      const ul = make("ul", undefined, "member-list");
      for (const m of c.members) {
        const li = make("li", undefined, "member-item");
        li.append(makeAvatar(m, m.slice(0, 12), "dm", "mini"), make("span", m, "mono"));
        ul.append(li);
      }
      mBlock.append(ul);
      body.append(mBlock);
    }
    return;
  }
  const input = make("input", undefined, "extra-search"), ol = make("ol", undefined, "search-res");
  input.type = "search";
  input.placeholder = "输入关键词搜索本会话…";
  input.setAttribute("aria-label", "消息关键字");
  input.oninput = () => {
    ol.replaceChildren();
    const q = input.value.trim().toLowerCase();
    if (!q) return;
    let hits = 0;
    chosen()?.messages.forEach((m, i) => {
      if (!m.text.toLowerCase().includes(q)) return;
      hits++;
      const li = make("li"), btn = make("button", undefined, "search-hit");
      btn.type = "button";
      btn.append(make("span", m.text.slice(0, 80)), make("small", dayLabel(m.sent_at) + " " + timeStr(m.sent_at)));
      btn.onclick = () => {
        setPanel("");
        const msg = by("msg-" + i);
        if (msg) {
          msg.tabIndex = -1;
          msg.focus();
          msg.scrollIntoView({block: "center"});
          msg.classList.add("flash");
          setTimeout(() => msg.classList.remove("flash"), 1400);
        }
      };
      li.append(btn);
      ol.append(li);
    });
    if (!hits) ol.append(make("li", "没有匹配的消息", "conv-empty"));
  };
  body.append(input, ol);
  input.focus();
}
function autoGrow() {
  const ta = by("text");
  ta.rows = 1;
  const lines = Math.min(5, Math.max(1, ta.value.split("\n").length));
  ta.rows = lines;
}

by("filter").oninput = list;
by("tabs").onclick = e => {
  const button = e.target.closest("button[data-kind]");
  if (!button) return;
  mode = button.dataset.kind;
  for (const tab of by("tabs").children) tab.setAttribute("aria-pressed", String(tab === button));
  list();
};
by("copy-self").onclick = () => { if (state?.self) void copyText(state.self, "本机节点 ID"); };
by("back").onclick = () => { current = ""; setPanel(""); list(); chat(); };
by("find").onclick = () => setPanel(panel === "search" ? "" : "search");
by("detail").onclick = () => setPanel(panel === "details" ? "" : "details");
by("close-extra").onclick = () => setPanel("");
by("new-group").onclick = () => by("group-dialog").showModal();
by("cancel").onclick = () => by("group-dialog").close();
document.addEventListener("keydown", e => { if (e.key === "Escape" && panel) setPanel(""); });

by("text").addEventListener("input", autoGrow);
by("text").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    by("send").requestSubmit();
  }
});

by("create").onsubmit = async e => {
  e.preventDefault();
  const name = new FormData(e.target).get("name").trim();
  if (!name) return;
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
  const submit = e.target.querySelector('[type="submit"]');
  submit.disabled = true;
  try {
    await api("/api/groups/create", {group_id: id, name});
    by("group-dialog").close();
    e.target.reset();
    by("group-error").textContent = "";
    current = "group:" + id;
    setPanel("");
    await update();
  } catch (err) { by("group-error").textContent = err.message; }
  finally { submit.disabled = false; }
};
by("send").onsubmit = async e => {
  e.preventDefault();
  const c = chosen(), input = by("text"), text = input.value.trim();
  if (!c || !text) return;
  const submit = by("send-btn");
  submit.disabled = true;
  try {
    await api("/api/im/offline/send", {peer_id: c.id, text});
    const records = sent.get(c.id) || [];
    records.push({text, from: state.self, sent_at: Math.floor(Date.now() / 1000), deposited: true});
    sent.set(c.id, records.slice(-100));
    if (chosen()?.key === c.key && input.value.trim() === text) {
      input.value = "";
      autoGrow();
    }
    build(); list(); chat(true);
  } catch (err) { showNotice(err.message); }
  finally { submit.disabled = false; }
};
by("sync").onclick = async () => {
  by("sync").disabled = true;
  try {
    const res = await api("/api/im/offline/sync", {});
    showNotice("离线信箱已同步 · 收到新消息 " + res.received + " 条", true);
  } catch (err) { showNotice(err.message); }
  finally { by("sync").disabled = false; await update(); }
};
const stream = new EventSource("/api/events");
stream.addEventListener("state", update);
stream.onerror = () => { showNotice("实时连接中断，正在自动重连…"); };
stream.onopen = () => { showNotice(""); };
void update();
