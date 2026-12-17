"use strict";
const by = id => document.getElementById(id);
const make = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
let current = "", mode = "all", panel = "", state, convs = [], busy = false, again = false;
const sent = new Map();
const day = s => new Date(s * 1000).toLocaleDateString();
const time = s => new Date(s * 1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"});
const chosen = () => convs.find(c => c.key === current);
async function api(path, data) {
  const opts = data === undefined ? {} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)};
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
  } catch (e) { by("notice").textContent = e.message; }
  finally {
    busy = false;
    if (again) { again = false; void update(); }
  }
}
function build() {
  const dm = new Map();
  const peer = id => {
    if (!dm.has(id)) dm.set(id,{key:"dm:"+id,id,kind:"dm",name:id.slice(0,12),messages:[]});
    return dm.get(id);
  };
  for (const id of state.peers) peer(id);
  for (const m of state.dms) peer(m.peer_id).messages.push(m);
  for (const [id, msgs] of sent) peer(id).messages.push(...msgs);
  convs = [...dm.values(), ...state.groups.map(g => ({
    key:"group:"+g.group_id,id:g.group_id,kind:"group",name:g.name,epoch:g.epoch,members:g.members,messages:g.messages
  }))];
  for (const c of convs) c.messages.sort((a,b) => a.sent_at - b.sent_at);
  convs.sort((a,b) => (b.messages.at(-1)?.sent_at || 0) - (a.messages.at(-1)?.sent_at || 0) || a.name.localeCompare(b.name));
  by("self").textContent = state.self;
  by("sync").disabled = !state.offline_ready;
}
function list() {
  const query = by("filter").value.trim().toLowerCase();
  by("conversations").replaceChildren();
  for (const c of convs) {
    if ((mode !== "all" && c.kind !== mode) || (!c.name.toLowerCase().includes(query) && !c.id.toLowerCase().includes(query))) continue;
    const b = make("button",undefined,"row");
    b.type = "button";
    b.setAttribute("aria-pressed",String(c.key === current));
    const copy = make("span",undefined,"identity");
    copy.append(make("strong",c.name),make("small",c.messages.at(-1)?.text || (c.kind === "group" ? "群组" : "设备联系人")));
    b.append(make("span",c.kind === "group" ? "群" : c.name[0].toUpperCase(),"avatar"),copy);
    if (c.messages.length) b.append(make("small",time(c.messages.at(-1).sent_at)));
    b.onclick = () => { current = c.key; by("notice").textContent=""; by("text").value=""; setPanel(""); list(); chat(true); };
    by("conversations").append(b);
  }
}
const sender = m => m.from ?? m.sender;
function same(a,b) {
  return !!a && !!b && sender(a) === sender(b) && day(a.sent_at) === day(b.sent_at) && Math.abs(a.sent_at-b.sent_at) <= 300;
}
function chat(scroll = false) {
  const c = chosen(), box = by("messages");
  const bottom = box.scrollHeight - box.clientHeight - box.scrollTop < 48;
  const oldTop = box.scrollTop;
  by("shell").classList.toggle("open",!!c);
  by("title").textContent = c?.name || "Salp 聊天";
  by("subtitle").textContent = !c ? "选择一个会话" : c.kind === "group" ? "本机群组 · Epoch " + c.epoch : "密封离线信箱";
  by("find").disabled = by("detail").disabled = !c;
  by("send").hidden = !c || c.kind !== "dm" || !state.peers.includes(c.id);
  box.replaceChildren();
  if (!c || !c.messages.length) box.append(make("p",c ? "暂无消息" : "从左侧选择一个会话","empty"));
  if (c) c.messages.forEach((m,i,ms) => {
    if (!i || day(ms[i-1].sent_at) !== day(m.sent_at)) box.append(make("div",day(m.sent_at),"date"));
    const out = sender(m) === state.self;
    const row = make("div",undefined,out ? "msg out" : "msg");
    const prev = same(ms[i-1],m), next = same(m,ms[i+1]);
    row.id = "msg-"+i;
    row.dataset.seq = prev ? (next ? "middle" : "last") : (next ? "first" : "single");
    if (!prev) row.append(make("small",(out ? "我" : sender(m).slice(0,12)) + " · " + time(m.sent_at)));
    row.append(make("div",m.text,"bubble"));
    if (m.deposited) row.append(make("small","已投递信箱，未确认收件"));
    box.append(row);
  });
  box.scrollTop = scroll || bottom ? box.scrollHeight : oldTop;
  if (panel === "details") setPanel(panel);
  if (panel === "search") by("extra-body").querySelector("input")?.oninput();
}
function setPanel(p) {
  panel = p;
  const c = chosen(), body = by("extra-body");
  by("extras").hidden = !p || !c;
  if (!p || !c) return;
  body.replaceChildren();
  by("extra-title").textContent = p === "search" ? "搜索消息" : "会话详情";
  if (p === "details") {
    body.append(make("h2",c.name),make("p",c.id));
    if (c.kind === "group") {
      const ul = make("ul");
      c.members.forEach(m => ul.append(make("li",m)));
      body.append(make("p","成员 · " + c.members.length),ul);
    } else body.append(make("p",state.peers.includes(c.id) ? "已配置离线信箱联系人" : "未配置离线投递"));
    return;
  }
  const input = make("input"), ol = make("ol");
  input.type = "search";
  input.setAttribute("aria-label","消息关键字");
  input.oninput = () => {
    ol.replaceChildren();
    const q = input.value.trim().toLowerCase();
    if (!q) return;
    chosen()?.messages.forEach((m,i) => {
      if (!m.text.toLowerCase().includes(q)) return;
      const li = make("li"), button = make("button",m.text.slice(0,72));
      button.onclick = () => { setPanel(""); const msg = by("msg-"+i); if (msg) { msg.tabIndex = -1; msg.focus(); msg.scrollIntoView({block:"center"}); }};
      li.append(button);
      ol.append(li);
    });
  };
  body.append(input,ol);
  input.focus();
}
by("filter").oninput = list;
by("tabs").onclick = e => {
  const button = e.target.closest("button[data-kind]");
  if (!button) return;
  mode = button.dataset.kind;
  for (const tab of by("tabs").children) tab.setAttribute("aria-pressed",String(tab === button));
  list();
};
by("back").onclick = () => { current=""; setPanel(""); list(); chat(); };
by("find").onclick = () => setPanel(panel === "search" ? "" : "search");
by("detail").onclick = () => setPanel(panel === "details" ? "" : "details");
by("close-extra").onclick = () => setPanel("");
by("new-group").onclick = () => by("group-dialog").showModal();
by("cancel").onclick = () => by("group-dialog").close();
by("create").onsubmit = async e => {
  e.preventDefault();
  const name = new FormData(e.target).get("name").trim();
  if (!name) return;
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)),b => b.toString(16).padStart(2,"0")).join("");
  const submit = e.target.querySelector('[type="submit"]');
  submit.disabled = true;
  try {
    await api("/api/groups/create",{group_id:id,name});
    by("group-dialog").close();
    e.target.reset();
    by("group-error").textContent="";
    current = "group:"+id;
    setPanel("");
    await update();
  } catch (err) { by("group-error").textContent = err.message; }
  finally { submit.disabled = false; }
};
by("send").onsubmit = async e => {
  e.preventDefault();
  const c = chosen(), input = by("text"), text = input.value.trim();
  if (!c || !text) return;
  const submit = e.target.querySelector("button");
  submit.disabled = true;
  try {
    await api("/api/im/offline/send",{peer_id:c.id,text});
    const records = sent.get(c.id) || [];
    records.push({text,from:state.self,sent_at:Math.floor(Date.now()/1000),deposited:true});
    sent.set(c.id,records.slice(-100));
    if (chosen()?.key === c.key && input.value.trim() === text) input.value = "";
    build(); list(); chat(true);
  } catch (err) { by("notice").textContent = err.message; }
  finally { submit.disabled = false; }
};
by("sync").onclick = async () => {
  by("sync").disabled = true;
  try {
    const res = await api("/api/im/offline/sync",{});
    by("notice").textContent = "已同步 · 新消息 " + res.received + " 条";
  } catch (err) { by("notice").textContent = err.message; }
  finally { by("sync").disabled = false; await update(); }
};
const stream = new EventSource("/api/events");
stream.addEventListener("state",update);
stream.onerror = () => { by("notice").textContent = "实时连接中断，正在重连。"; };
stream.onopen = () => { by("notice").textContent = ""; };
void update();
