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
  const invoiceToday = isOpen(t) && t.invoiceDue && t.invoiceDue <= today;
  const submitToday = isOpen(t) && t.submitDate && t.submitDate <= today;
  const cls = overdue ? "urgent" : (invoiceToday || submitToday) ? "today" : isDone(t) ? "done" : "";
  const title = t.detail && t.detail !== t.item ? `${t.item} · ${t.detail}` : t.item;
  const action = submitToday ? "今天提单" : invoiceToday ? "今天开票" : "";
  const remind = [
    action ? `<span class="action-banner">${action}${overdue ? "（已逾期）" : ""}</span>` : "",
    t.invoiceDue && isOpen(t)
      ? `<span class="invoice-remind">提前2天开票 · 开票截止 <b>${esc(t.invoiceDue)}</b></span>` : "",
  ].filter(Boolean).join("");
  const notes = [t.note, t.source ? `费用来源：${t.source}` : ""].filter(Boolean).join("；");
  return `<article class="task ${cls}">
    <div class="title-date-row">
      <div class="task-title-red">${esc(title)}</div>
      <div class="submit-date-red">提单 ${esc(t.submitDate || "待定")}</div>
    </div>
    <div class="second-row">
      <div class="remind-line">${remind}</div>
      <div class="amount-big amount-right">${money(t.amount)}</div>
    </div>
    ${showOwner || isDone(t) ? `<div class="key-dates">${showOwner ? `<span>负责人 ${esc(t.owner)}</span>` : ""}${isDone(t) ? `<span>${esc(t.status)}</span>` : ""}</div>` : ""}
    ${notes ? `<div class="note-small">${esc(notes)}</div>` : ""}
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
  $("board-title").textContent = isAdmin ? "全部任务" : `${data.name}的任务`;
  $("board-subtitle").textContent = `今天 ${today}`;

  const open = data.tasks.filter(isOpen)
    .sort((a, b) => nextDeadline(a).localeCompare(nextDeadline(b)));
  const done = data.tasks.filter(isDone);
  const urgent = open.filter((t) => nextDeadline(t) <= today);
  const upcoming = open.filter((t) => nextDeadline(t) > today);
  const openSum = open.reduce((a, t) => a + t.amount, 0);

  let html = `<div class="card summary-line">
    总共 <b>${open.length} 笔</b>待处理（${money(openSum)}），今天要处理 <b>${urgent.length} 笔</b>
  </div>`;

  html += section("今天要处理", urgent, today, isAdmin);
  html += section("接下来", upcoming, today, isAdmin);

  html += `<label class="show-done"><input type="checkbox" id="show-done"${showDone ? " checked" : ""}> 显示已提/已用（${done.length} 笔）</label>`;
  if (showDone) html += section("已提/已用", done, today, isAdmin);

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
