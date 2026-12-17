"use strict";
// Read-only workbench. Task data ships only as AES-GCM ciphertext (data.js);
// the entered code derives the key (PBKDF2-SHA256) and decrypts in-browser.
// A code only decrypts its own owner's payload (admin code: all tasks).

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const money = (n) =>
  "¥" + Number(n).toLocaleString("zh-CN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

function todayShanghai() {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
  }).format(new Date());
}

const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

async function tryDecrypt(code, payload) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(payload.salt),
      iterations: payload.iterations, hash: "SHA-256" },
    keyMaterial, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(payload.iv) }, key, b64ToBytes(payload.data));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function unlock(code) {
  const attempts = (window.WORKBENCH_PAYLOADS || []).map((p) =>
    tryDecrypt(code, p).catch(() => null));
  const results = await Promise.all(attempts);
  return results.find(Boolean) || null;
}

// ---- rendering -------------------------------------------------------------

const OPEN_STATUSES = ["待提单", "待定", "预留"];
const DONE_STATUSES = ["已用", "已提单", "已完成"];
const isOpen = (t) => OPEN_STATUSES.includes(t.status);
const isDone = (t) => DONE_STATUSES.includes(t.status);
let currentData = null;
let showDone = false;
const nextDeadline = (t) =>
  [t.invoiceDue, t.submitDate].filter(Boolean).sort()[0] || "9999-12-31";

function taskHtml(t, today, showOwner) {
  const overdue = isOpen(t) && nextDeadline(t) < today;
  const dueToday = isOpen(t) && nextDeadline(t) === today;
  const cls = overdue ? "urgent" : dueToday ? "today" : t.status === "已用" ? "done" : "";
  const meta = [
    `<span class="badge ${esc(t.status)}">${esc(t.status)}</span>`,
    showOwner ? `<span>负责人：${esc(t.owner)}</span>` : "",
    t.invoiceDue ? `<span>开票截止：${esc(t.invoiceDue)}</span>` : "",
    t.submitDate ? `<span>提单日：${esc(t.submitDate)}</span>` : "",
    overdue ? `<span style="color:#b3261e;font-weight:600">已逾期</span>` : "",
    dueToday ? `<span style="color:#8a5a00;font-weight:600">今天截止</span>` : "",
  ].filter(Boolean).join("");
  return `<article class="task ${cls}">
    <div class="task-top">
      <div><div class="task-title">${esc(t.item)}</div>
      <div class="task-detail">${esc(t.detail)}</div></div>
      <div class="amount">${money(t.amount)}</div>
    </div>
    <div class="meta">${meta}</div>
    ${t.note ? `<div class="note">${esc(t.note)}</div>` : ""}
    ${t.source ? `<div class="note">费用来源：${esc(t.source)}</div>` : ""}
  </article>`;
}

function section(title, tasks, today, showOwner) {
  return `<h2>${esc(title)} <span class="count">${tasks.length} 笔</span></h2>` +
    (tasks.length
      ? tasks.map((t) => taskHtml(t, today, showOwner)).join("")
      : `<p class="empty">无</p>`);
}

function render(data) {
  currentData = data;
  const today = todayShanghai();
  const isAdmin = data.role === "admin";
  $("board-title").textContent =
    `${data.project} · ${isAdmin ? "管理员视图" : data.name + "的任务"}`;
  $("board-subtitle").textContent = `目标：${data.goal} · 今天 ${today}`;

  const { planningTotal, usedTotal, remainingTotal } = data.totals;
  const pct = Math.min(100, (usedTotal / planningTotal) * 100);
  let html = `<div class="card">
    <div class="totals">
      <span>规划总额 <b>${money(planningTotal)}</b></span>
      <span>已报销占用 <b>${money(usedTotal)}</b></span>
      <span>还需提单 <b>${money(remainingTotal)}</b></span>
    </div>
    <div class="progress"><div style="width:${pct.toFixed(1)}%"></div></div>
    <div class="note">已使用 ${pct.toFixed(1)}%</div>
  </div>`;

  const doneCount = data.tasks.filter(isDone).length;
  html += `<label class="show-done"><input type="checkbox" id="show-done"${showDone ? " checked" : ""}> 显示已提/已用（${doneCount} 笔）</label>`;

  const open = data.tasks.filter(isOpen);
  const visible = (tasks) => showDone ? tasks : tasks.filter((t) => !isDone(t));
  const urgent = open.filter((t) => nextDeadline(t) <= today)
    .sort((a, b) => nextDeadline(a).localeCompare(nextDeadline(b)));
  const upcoming = open.filter((t) => nextDeadline(t) > today)
    .sort((a, b) => nextDeadline(a).localeCompare(nextDeadline(b)));

  html += section("今天要处理（含逾期）", urgent, today, isAdmin);
  html += section("接下来", upcoming, today, isAdmin);

  if (isAdmin) {
    const byStatus = {};
    for (const t of data.tasks) {
      byStatus[t.status] = byStatus[t.status] || { n: 0, sum: 0 };
      byStatus[t.status].n++; byStatus[t.status].sum += t.amount;
    }
    html += `<h2>状态汇总</h2><div class="card"><table class="summary">
      <tr><th>状态</th><th>笔数</th><th>金额</th></tr>` +
      Object.entries(byStatus).map(([s, v]) =>
        `<tr><td>${esc(s)}</td><td>${v.n}</td><td>${money(v.sum)}</td></tr>`).join("") +
      `</table></div>`;

    const owners = [...new Set(data.tasks.map((t) => t.owner))];
    html += `<h2>各负责人待办</h2><div class="card"><table class="summary">
      <tr><th>负责人</th><th>待办笔数</th><th>待办金额</th><th>最近截止</th></tr>` +
      owners.map((o) => {
        const mine = open.filter((t) => t.owner === o);
        const sum = mine.reduce((a, t) => a + t.amount, 0);
        const next = mine.length
          ? mine.map(nextDeadline).sort()[0] : "—";
        return `<tr><td>${esc(o)}</td><td>${mine.length}</td><td>${money(sum)}</td><td>${esc(next)}</td></tr>`;
      }).join("") + `</table></div>`;

    for (const o of owners) {
      html += section(`${o}的全部任务`,
        visible(data.tasks.filter((t) => t.owner === o)), today, false);
    }
  } else {
    html += section("我的全部任务", visible(data.tasks), today, false);
  }

  $("content").innerHTML = html;
  $("show-done").addEventListener("change", (e) => {
    showDone = e.target.checked;
    render(currentData);
  });
  $("login").hidden = true;
  $("board").hidden = false;
}

// ---- wiring ----------------------------------------------------------------

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("login-btn"), err = $("login-error");
  btn.disabled = true; btn.textContent = "验证中…"; err.hidden = true;
  try {
    const data = await unlock($("code").value.trim());
    if (!data) {
      err.textContent = "授权码不正确，请确认后重试。";
      err.hidden = false;
      return;
    }
    $("code").value = "";
    render(data);
  } catch {
    err.textContent = "验证失败，请刷新页面重试。";
    err.hidden = false;
  } finally {
    btn.disabled = false; btn.textContent = "查看我的任务";
  }
});

$("logout").addEventListener("click", () => location.reload());
