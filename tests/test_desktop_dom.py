"""DOM reconciliation regression tests for src/desktop/static/index.html."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

INDEX_HTML = Path(__file__).resolve().parents[1] / "src" / "desktop" / "static" / "index.html"

_HARNESS_JS = r"""
const fs = require('fs');
const vm = require('vm');

const htmlPath = process.argv[1];
const scenario = process.argv[2];
const html = fs.readFileSync(htmlPath, 'utf8');
const match = html.match(/<script>([\s\S]*?)<\/script>/);
if (!match) throw new Error('inline <script> not found in index.html');
const scriptSrc = match[1];

const TRACKED_CONTAINERS = new Set([
  'disk-body',
  'proc-body',
  'task-list',
  'tok-trend',
  'tok-tool-body',
  'lease-list',
  'undo-list',
]);

let stats = {
  createElement: 0,
  containerClears: 0,
  removeChild: 0,
  addEventListener: 0,
  taskTailFetches: 0,
};

function resetStats() {
  stats = {
    createElement: 0,
    containerClears: 0,
    removeChild: 0,
    addEventListener: 0,
    taskTailFetches: 0,
  };
}

class FakeElement {
  constructor(tagName, id) {
    this.tagName = String(tagName || 'DIV').toUpperCase();
    this.id = id || '';
    this.className = '';
    this.title = '';
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.colSpan = 1;
    this.style = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this._textContent = '';
  }

  get firstChild() {
    return this.children.length ? this.children[0] : null;
  }

  get lastChild() {
    return this.children.length ? this.children[this.children.length - 1] : null;
  }

  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 && idx + 1 < this.parentNode.children.length
      ? this.parentNode.children[idx + 1]
      : null;
  }

  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this.children.map((c) => c.textContent).join('');
  }

  set textContent(val) {
    const next = val == null ? '' : String(val);
    if (next === '' && TRACKED_CONTAINERS.has(this.id)) {
      stats.containerClears += 1;
    }
    for (const c of this.children) {
      c.parentNode = null;
    }
    this.children = [];
    this._textContent = next;
  }

  appendChild(child) {
    if (child.parentNode) {
      const idx = child.parentNode.children.indexOf(child);
      if (idx >= 0) child.parentNode.children.splice(idx, 1);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  insertBefore(child, refNode) {
    if (child.parentNode) {
      const oldIdx = child.parentNode.children.indexOf(child);
      if (oldIdx >= 0) child.parentNode.children.splice(oldIdx, 1);
    }
    child.parentNode = this;
    if (!refNode) {
      this.children.push(child);
      return child;
    }
    const idx = this.children.indexOf(refNode);
    if (idx < 0) this.children.push(child);
    else this.children.splice(idx, 0, child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
      stats.removeChild += 1;
    }
    return child;
  }

  addEventListener(type, fn) {
    stats.addEventListener += 1;
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(fn);
  }

  click() {
    const fns = this.listeners.click || [];
    for (const fn of fns) fn({ target: this, preventDefault() {} });
  }

  querySelectorAll() {
    return [];
  }
}

function createHarness() {
  const elements = new Map();
  const docListeners = {};

  function getOrCreate(id, tag = 'DIV') {
    if (!elements.has(id)) {
      const node = new FakeElement(tag, id);
      elements.set(id, node);
    }
    return elements.get(id);
  }

  // Pre-seed elements with initial static HTML structure
  const cpuBar = getOrCreate('cpu-bar', 'DIV');
  cpuBar.appendChild(new FakeElement('I'));
  const memBar = getOrCreate('mem-bar', 'DIV');
  memBar.appendChild(new FakeElement('I'));

  getOrCreate('disk-body', 'TBODY');
  getOrCreate('proc-body', 'TBODY');

  const taskList = getOrCreate('task-list', 'DIV');
  const emptyTask = new FakeElement('DIV');
  emptyTask.className = 'empty';
  emptyTask.textContent = '暂无后台任务';
  taskList.appendChild(emptyTask);

  const leaseList = getOrCreate('lease-list', 'DIV');
  const emptyLease = new FakeElement('DIV');
  emptyLease.className = 'empty';
  emptyLease.textContent = '暂无生效租约';
  leaseList.appendChild(emptyLease);

  const undoList = getOrCreate('undo-list', 'DIV');
  const emptyUndo = new FakeElement('DIV');
  emptyUndo.className = 'empty';
  emptyUndo.textContent = '暂无快照记录';
  undoList.appendChild(emptyUndo);

  const tokTrend = getOrCreate('tok-trend', 'DIV');
  const emptyTrend = new FakeElement('DIV');
  emptyTrend.className = 'empty';
  emptyTrend.style.padding = '0';
  emptyTrend.style.alignSelf = 'center';
  emptyTrend.textContent = '暂无工具调用趋势';
  tokTrend.appendChild(emptyTrend);

  const tokToolBody = getOrCreate('tok-tool-body', 'TBODY');
  const emptyTr = new FakeElement('TR');
  const emptyTd = new FakeElement('TD');
  emptyTd.colSpan = 8;
  emptyTd.className = 'empty';
  emptyTd.textContent = '暂无统计数据';
  emptyTr.appendChild(emptyTd);
  tokToolBody.appendChild(emptyTr);

  const auditList = getOrCreate('audit-list', 'DIV');
  const emptyAudit = new FakeElement('DIV');
  emptyAudit.className = 'empty';
  emptyAudit.textContent = '暂无记录';
  auditList.appendChild(emptyAudit);

  const document = {
    hidden: false,
    getElementById(id) {
      return getOrCreate(id, 'DIV');
    },
    createElement(tag) {
      stats.createElement += 1;
      return new FakeElement(tag);
    },
    querySelectorAll() {
      return [];
    },
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    },
  };

  // Virtual timer queue
  let now = 0;
  let nextTimerId = 1;
  const timers = new Map();

  function fakeSetTimeout(fn, delay) {
    const id = nextTimerId++;
    timers.set(id, { id, fn, runAt: now + Math.max(0, Number(delay) || 0) });
    return id;
  }

  function fakeClearTimeout(id) {
    timers.delete(id);
  }

  async function flushMicrotasks() {
    for (let i = 0; i < 12; i++) {
      await Promise.resolve();
    }
  }

  async function advanceTime(ms) {
    const target = now + ms;
    while (true) {
      await flushMicrotasks();
      let earliest = null;
      for (const t of timers.values()) {
        if (t.runAt <= target && (!earliest || t.runAt < earliest.runAt)) {
          earliest = t;
        }
      }
      if (!earliest) break;
      timers.delete(earliest.id);
      now = earliest.runAt;
      earliest.fn();
      await flushMicrotasks();
    }
    now = target;
    await flushMicrotasks();
  }

  // EventSource mock
  let activeEventSource = null;
  class FakeEventSource {
    constructor(url) {
      this.url = url;
      this.listeners = {};
      activeEventSource = this;
    }
    addEventListener(type, fn) {
      if (!this.listeners[type]) this.listeners[type] = [];
      this.listeners[type].push(fn);
    }
    emit(type, dataObj) {
      const fns = this.listeners[type] || [];
      const payload = typeof dataObj === 'string' ? dataObj : JSON.stringify(dataObj);
      for (const fn of fns) fn({ data: payload });
    }
  }

  // Configurable mock API responses
  const apiState = {
    state: {
      state: { sandbox_mode: 'whitelist', workspaces: ['C:\\ws'], tool_switches: {}, shell_engines: {} },
      config: { mcp_url: 'http://127.0.0.1:18765/mcp', tunnel_provider: 'none', app_version: 'test' },
      tunnel: { status: 'offline', provider: 'none' },
      tools: [],
    },
    tunnel: { tunnel: { status: 'offline', provider: 'none' } },
    system: {
      cpu: { percent: 15.2, cores_logical: 8 },
      memory: { percent: 42.1, used_gb: 6.7, total_gb: 16.0 },
      os: { hostname: 'TEST-PC', uptime_hours: 12 },
      process_count: 120,
      disks: [
        { mountpoint: 'C:\\', total_gb: 500, free_gb: 210, percent: 58 },
        { mountpoint: 'D:\\', total_gb: 1000, free_gb: 640, percent: 36 },
      ],
      top_processes: [
        { name: 'python.exe', pid: 101, memory_mb: 145.2 },
        { name: 'node.exe', pid: 202, memory_mb: 98.4 },
      ],
    },
    tasks: {
      running: 2,
      tasks: [
        { task_id: 't1', status: 'running', command: 'pytest -q', shell: 'git_bash', duration_sec: 12 },
        { task_id: 't2', status: 'running', command: 'npm run dev', shell: 'git_bash', duration_sec: 4 },
      ],
    },
    taskTails: {
      t1: { tail: 'line 1\nline 2\nstill running...' },
      t2: { tail: 'server listening on :3000' },
    },
    leases: {
      leases: [
        { lease_id: 'l1', summary: 'edit C:\\ws', remaining_sec: 300 },
        { lease_id: 'l2', summary: 'run tests', remaining_sec: 120 },
      ],
    },
    undo: {
      entries: [
        { id: 'u1', path: 'C:\\ws\\a.py', restored: false },
        { id: 'u2', path: 'C:\\ws\\b.py', restored: false },
      ],
    },
    audit: { entries: [] },
    tokenStats: {
      session: {
        totals: { calls: 10, ok_calls: 9, error_calls: 1, est_request_tokens: 400, est_response_tokens: 1200, est_total_tokens: 1600, request_bytes: 1600, response_bytes: 4800 },
        comparison: { codemode: { calls: 3, est_total_tokens: 700 }, regular: { calls: 7, est_total_tokens: 900 } },
        by_tool: [
          { tool: 'read_file', category: 'regular', calls: 7, est_request_tokens: 200, est_response_tokens: 700, est_total_tokens: 900, avg_tokens_per_call: 128, request_bytes: 800, response_bytes: 2800 },
          { tool: 'run_workspace_script', category: 'codemode', calls: 3, est_request_tokens: 200, est_response_tokens: 500, est_total_tokens: 700, avg_tokens_per_call: 233, request_bytes: 800, response_bytes: 2000 },
        ],
      },
      ring: {
        totals: { calls: 15, ok_calls: 14, error_calls: 1, est_request_tokens: 600, est_response_tokens: 1800, est_total_tokens: 2400, request_bytes: 2400, response_bytes: 7200 },
        comparison: { codemode: { calls: 4, est_total_tokens: 900 }, regular: { calls: 11, est_total_tokens: 1500 } },
        by_tool: [
          { tool: 'read_file', category: 'regular', calls: 7, est_request_tokens: 200, est_response_tokens: 700, est_total_tokens: 900, avg_tokens_per_call: 128, request_bytes: 800, response_bytes: 2800 },
          { tool: 'write_file', category: 'regular', calls: 4, est_request_tokens: 200, est_response_tokens: 400, est_total_tokens: 600, avg_tokens_per_call: 150, request_bytes: 800, response_bytes: 1600 },
          { tool: 'run_workspace_script', category: 'codemode', calls: 4, est_request_tokens: 200, est_response_tokens: 700, est_total_tokens: 900, avg_tokens_per_call: 225, request_bytes: 800, response_bytes: 2800 },
        ],
      },
      recent: Array.from({ length: 40 }, (_, i) => ({
        ts: '2026-12-30T10:00:00Z',
        tool: i % 3 === 0 ? 'run_workspace_script' : 'read_file',
        category: i % 3 === 0 ? 'codemode' : 'regular',
        ok: i !== 5,
        est_request_tokens: 20 + i,
        est_response_tokens: 50 + i,
        est_total_tokens: 70 + 2 * i,
        request_bytes: 100,
        response_bytes: 200,
        duration_ms: 15,
      })),
    },
  };

  function makeResponse(status, body) {
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      json: () => Promise.resolve(JSON.parse(JSON.stringify(body))),
    });
  }

  function fetch(url) {
    if (url.startsWith('/api/state')) return makeResponse(200, apiState.state);
    if (url.startsWith('/api/tunnel')) return makeResponse(200, apiState.tunnel);
    if (url.startsWith('/api/system')) return makeResponse(200, apiState.system);
    if (url.startsWith('/api/tasks/') && url.includes('tail_lines=')) {
      stats.taskTailFetches += 1;
      const tid = url.split('/api/tasks/')[1].split('?')[0];
      return makeResponse(200, apiState.taskTails[tid] || { tail: '' });
    }
    if (url.startsWith('/api/tasks')) return makeResponse(200, apiState.tasks);
    if (url.startsWith('/api/leases')) return makeResponse(200, apiState.leases);
    if (url.startsWith('/api/undo')) return makeResponse(200, apiState.undo);
    if (url.startsWith('/api/audit/stats')) return makeResponse(200, apiState.tokenStats);
    if (url.startsWith('/api/audit')) return makeResponse(200, apiState.audit);
    if (url.startsWith('/api/reload/status')) return makeResponse(404, { detail: 'not supported' });
    return makeResponse(200, {});
  }

  const sandbox = {
    document,
    window: { EventSource: FakeEventSource },
    EventSource: FakeEventSource,
    fetch,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    navigator: { clipboard: { writeText: () => Promise.resolve() } },
    console,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    JSON,
    Error,
    Promise,
    encodeURIComponent,
  };
  sandbox.window.document = document;
  sandbox.globalThis = sandbox;

  vm.runInNewContext(scriptSrc, sandbox);
  for (const fn of docListeners.DOMContentLoaded || []) fn();

  return {
    document,
    apiState,
    advanceTime,
    flushMicrotasks,
    getEventSource: () => activeEventSource,
  };
}

function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

(async () => {
  if (scenario === 'steady_state_60s') {
    const h = createHarness();
    await h.flushMicrotasks();

    const taskList = h.document.getElementById('task-list');
    assert(taskList.children.length === 2, 'expected 2 task cards');
    // Reversed order: [t2, t1], so index 1 is t1
    const t1Card = taskList.children[1];
    const t1ViewBtn = t1Card.children[0].children[3];
    const t1Pre = t1Card.children[1];
    assert(t1Pre.style.display === 'none', 'pre initially hidden');

    // Open t1 log viewer
    t1ViewBtn.click();
    await h.flushMicrotasks();
    assert(t1Pre.style.display === 'block', 'pre opened');
    assert(t1Pre.textContent === 'line 1\nline 2\nstill running...', 'pre text loaded');
    assert(stats.taskTailFetches === 1, 'initial tail fetch count == 1');

    // Reset counters after initial render + log open
    resetStats();

    // Simulate 60 seconds of steady-state polling + periodic tool_call SSE refreshes
    for (let s = 0; s < 6; s++) {
      h.getEventSource().emit('audit', { event: 'tool_call', tool: 'read_file', ok: true, ts: '2026-12-30T10:01:00Z' });
      await h.advanceTime(10000);
    }

    // Confirm zero steady-state churn across all 7 containers (note: audit SSE itself creates audit items,
    // so we check that no tracked container was cleared and no task tail was refetched, and also verify
    // zero createElement when no audit SSE is emitted).
    const afterSse = { ...stats };
    assert(afterSse.containerClears === 0, 'containerClears must be 0, got ' + afterSse.containerClears);
    assert(afterSse.taskTailFetches === 0, 'taskTailFetches must be 0, got ' + afterSse.taskTailFetches);
    assert(taskList.children[1] === t1Card, 't1 card reference preserved');
    assert(taskList.children[1].children[1] === t1Pre, 't1 <pre> reference preserved');
    assert(t1Pre.style.display === 'block', 't1 <pre> still open after 60s');
    assert(t1Pre.textContent === 'line 1\nline 2\nstill running...', 't1 <pre> content preserved');

    // Now run a pure 60s poll steady-state window (no audit SSE) and assert literally 0 createElement/removeChild/addEventListener
    resetStats();
    await h.advanceTime(60000);
    console.log(JSON.stringify({ ok: true, pureSteady60s: stats, withSse: afterSse }));
    assert(stats.createElement === 0, 'expected 0 createElement in 60s steady-state, got ' + stats.createElement);
    assert(stats.containerClears === 0, 'expected 0 containerClears');
    assert(stats.removeChild === 0, 'expected 0 removeChild, got ' + stats.removeChild);
    assert(stats.addEventListener === 0, 'expected 0 addEventListener, got ' + stats.addEventListener);
    assert(stats.taskTailFetches === 0, 'expected 0 taskTailFetches');
    return;
  }

  if (scenario === 'task_updates_and_ordering') {
    const h = createHarness();
    await h.flushMicrotasks();

    const taskList = h.document.getElementById('task-list');
    // Initial reversed order: [t2, t1]
    const t2Card = taskList.children[0];
    const t1Card = taskList.children[1];
    const t1Pre = t1Card.children[1];
    t1Card.children[0].children[3].click();
    await h.flushMicrotasks();
    assert(t1Pre.style.display === 'block', 't1 log open');

    resetStats();
    // Update t1 duration and add t3 at end -> reversed order should be [t3, t2, t1]
    h.apiState.tasks = {
      running: 3,
      tasks: [
        { task_id: 't1', status: 'running', command: 'pytest -q', shell: 'git_bash', duration_sec: 15 },
        { task_id: 't2', status: 'running', command: 'npm run dev', shell: 'git_bash', duration_sec: 7 },
        { task_id: 't3', status: 'running', command: 'python worker.py', shell: 'git_bash', duration_sec: 1 },
      ],
    };
    await h.advanceTime(2500);

    assert(taskList.children.length === 3, 'expected 3 tasks');
    assert(taskList.children[0].children[0].children[1].textContent === 'python worker.py', 't3 first');
    assert(taskList.children[1] === t2Card, 't2 reused at index 1');
    assert(taskList.children[2] === t1Card, 't1 reused at index 2');
    assert(t1Card.children[1] === t1Pre && t1Pre.style.display === 'block', 't1 open pre preserved on reorder');
    assert(t1Card.children[0].children[2].textContent === 'git_bash · 15s', 't1 duration updated in place');
    assert(stats.taskTailFetches === 0, 'no redundant tail fetches');

    // Now t2 stops and t3 departs -> reversed order [t2, t1]
    h.apiState.tasks = {
      running: 1,
      tasks: [
        { task_id: 't1', status: 'running', command: 'pytest -q', shell: 'git_bash', duration_sec: 18 },
        { task_id: 't2', status: 'stopped', command: 'npm run dev', shell: 'git_bash', duration_sec: 9 },
      ],
    };
    await h.advanceTime(2500);
    assert(taskList.children.length === 2, 'expected 2 tasks after t3 departs');
    assert(taskList.children[0] === t2Card, 't2 back at index 0');
    assert(taskList.children[1] === t1Card, 't1 back at index 1');
    assert(t2Card.children[0].children[0].className === 'pill warn', 't2 badge updated to warn');
    assert(t2Card.children[0].children[4].disabled === true, 't2 stop button disabled');
    assert(t1Pre.style.display === 'block', 't1 pre still open');
    console.log(JSON.stringify({ ok: true }));
    return;
  }

  if (scenario === 'empty_transitions') {
    const h = createHarness();
    await h.flushMicrotasks();

    // Verify all 7 containers are populated initially
    assert(h.document.getElementById('disk-body').children.length === 2, 'disks populated');
    assert(h.document.getElementById('proc-body').children.length === 2, 'procs populated');
    assert(h.document.getElementById('task-list').children.length === 2, 'tasks populated');
    assert(h.document.getElementById('lease-list').children.length === 2, 'leases populated');
    assert(h.document.getElementById('undo-list').children.length === 2, 'undo populated');
    assert(h.document.getElementById('tok-trend').children.length === 40, 'trend populated');
    assert(h.document.getElementById('tok-tool-body').children.length === 2, 'tool rows populated');

    // Empty all collections
    h.apiState.system.disks = [];
    h.apiState.system.top_processes = [];
    h.apiState.tasks = { running: 0, tasks: [] };
    h.apiState.leases = { leases: [] };
    h.apiState.undo = { entries: [] };
    h.apiState.tokenStats = {
      session: { totals: {}, comparison: {}, by_tool: [] },
      ring: { totals: {}, comparison: {}, by_tool: [] },
      recent: [],
    };
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'read_file', ok: true, ts: '2026-12-30T10:02:00Z' });
    await h.advanceTime(15000);

    assert(h.document.getElementById('disk-body').children.length === 0, 'disk-body empty');
    assert(h.document.getElementById('proc-body').children.length === 0, 'proc-body empty');
    assert(h.document.getElementById('task-list').children.length === 1 && h.document.getElementById('task-list').firstChild.className === 'empty', 'task-list empty placeholder');
    assert(h.document.getElementById('lease-list').children.length === 1 && h.document.getElementById('lease-list').firstChild.className === 'empty', 'lease-list empty placeholder');
    assert(h.document.getElementById('undo-list').children.length === 1 && h.document.getElementById('undo-list').firstChild.className === 'empty', 'undo-list empty placeholder');
    assert(h.document.getElementById('tok-trend').children.length === 1 && h.document.getElementById('tok-trend').firstChild.className === 'empty', 'tok-trend empty placeholder');
    const toolBody = h.document.getElementById('tok-tool-body');
    assert(toolBody.children.length === 1 && toolBody.firstChild.firstChild.className === 'empty', 'tok-tool-body empty placeholder');
    assert(toolBody.firstChild.firstChild.textContent === '本次运行暂无工具调用', 'session empty msg');

    // Repopulate all collections and verify .empty placeholders are removed
    h.apiState.system.disks = [{ mountpoint: 'C:\\', total_gb: 500, free_gb: 200, percent: 60 }];
    h.apiState.system.top_processes = [{ name: 'python.exe', pid: 101, memory_mb: 150 }];
    h.apiState.tasks = { running: 1, tasks: [{ task_id: 't9', status: 'running', command: 'echo hi', shell: 'git_bash', duration_sec: 1 }] };
    h.apiState.leases = { leases: [{ lease_id: 'l9', summary: 'ws', remaining_sec: 60 }] };
    h.apiState.undo = { entries: [{ id: 'u9', path: 'C:\\ws\\z.py', restored: false }] };
    h.apiState.tokenStats = {
      session: {
        totals: { calls: 1, ok_calls: 1, error_calls: 0, est_request_tokens: 10, est_response_tokens: 20, est_total_tokens: 30, request_bytes: 40, response_bytes: 80 },
        comparison: { codemode: { calls: 0, est_total_tokens: 0 }, regular: { calls: 1, est_total_tokens: 30 } },
        by_tool: [{ tool: 'read_file', category: 'regular', calls: 1, est_request_tokens: 10, est_response_tokens: 20, est_total_tokens: 30, avg_tokens_per_call: 30, request_bytes: 40, response_bytes: 80 }],
      },
      ring: { totals: {}, comparison: {}, by_tool: [] },
      recent: [{ ts: '2026-12-30T10:03:00Z', tool: 'read_file', category: 'regular', ok: true, est_request_tokens: 10, est_response_tokens: 20, est_total_tokens: 30, request_bytes: 40, response_bytes: 80, duration_ms: 5 }],
    };
    h.getEventSource().emit('approval', { type: 'lease_updated' });
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'read_file', ok: true, ts: '2026-12-30T10:03:00Z' });
    await h.advanceTime(15000);

    for (const id of ['task-list', 'lease-list', 'undo-list', 'tok-trend']) {
      const c = h.document.getElementById(id);
      assert(c.children.length === 1 && c.firstChild.className !== 'empty', id + ' repopulated without .empty');
    }
    assert(toolBody.children.length === 1 && toolBody.firstChild.firstChild.className !== 'empty', 'tok-tool-body repopulated without .empty');
    console.log(JSON.stringify({ ok: true }));
    return;
  }

  if (scenario === 'token_scope_switch') {
    const h = createHarness();
    await h.flushMicrotasks();

    const tbody = h.document.getElementById('tok-tool-body');
    const btnRing = h.document.getElementById('btn-tok-ring');
    const btnSession = h.document.getElementById('btn-tok-session');
    const trendEl = h.document.getElementById('tok-trend');
    const readFileRow = tbody.children[0];
    const firstBar = trendEl.children[0];

    assert(tbody.children.length === 2, 'session has 2 tool rows');
    btnRing.click();
    assert(tbody.children.length === 3, 'ring has 3 tool rows');
    assert(tbody.children[0] === readFileRow, 'read_file row reused across scope switch');
    assert(trendEl.children[0] === firstBar, 'trend bar untouched across scope switch');
    assert(h.document.getElementById('tok-calls').textContent === '15', 'KPI calls updated to ring');

    btnSession.click();
    assert(tbody.children.length === 2, 'session restored to 2 rows');
    assert(tbody.children[0] === readFileRow, 'read_file row still reused');
    assert(h.document.getElementById('tok-calls').textContent === '10', 'KPI calls restored to session');

    // Empty scope switch updates empty message in place
    h.apiState.tokenStats = {
      session: { totals: {}, comparison: {}, by_tool: [] },
      ring: { totals: {}, comparison: {}, by_tool: [] },
      recent: [],
    };
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'read_file', ok: true, ts: '2026-12-30T10:04:00Z' });
    await h.advanceTime(300);
    const emptyRow = tbody.firstChild;
    assert(emptyRow.firstChild.textContent === '本次运行暂无工具调用', 'session empty msg');
    resetStats();
    btnRing.click();
    assert(tbody.firstChild === emptyRow, 'empty row reused on scope switch');
    assert(emptyRow.firstChild.textContent === '近期日志暂无工具调用', 'ring empty msg updated');
    assert(stats.createElement === 0, '0 createElement on empty scope switch');
    console.log(JSON.stringify({ ok: true }));
    return;
  }

  if (scenario === 'in_place_updates') {
    const h = createHarness();
    await h.flushMicrotasks();

    const diskRow0 = h.document.getElementById('disk-body').children[0];
    const procRow0 = h.document.getElementById('proc-body').children[0];
    const leaseRow0 = h.document.getElementById('lease-list').children[0];
    const undoRow0 = h.document.getElementById('undo-list').children[0];
    const trendBar0 = h.document.getElementById('tok-trend').children[0];
    const toolRow0 = h.document.getElementById('tok-tool-body').children[0];

    resetStats();
    h.apiState.system.disks[0].free_gb = 199;
    h.apiState.system.top_processes[0].memory_mb = 200.5;
    h.apiState.leases.leases[0].remaining_sec = 295;
    h.apiState.undo.entries[0].restored = true;
    h.apiState.tokenStats.recent[0].est_total_tokens = 500;
    h.apiState.tokenStats.session.by_tool[0].calls = 9;

    await h.advanceTime(15000);
    // Also trigger token stats refresh via SSE
    const beforeSse = { ...stats };
    assert(beforeSse.createElement === 0, '0 createElement on in-place system/lease/undo updates, got ' + beforeSse.createElement);
    assert(beforeSse.addEventListener === 0, '0 addEventListener on in-place updates');
    assert(beforeSse.containerClears === 0, '0 containerClears on in-place updates');

    assert(h.document.getElementById('disk-body').children[0] === diskRow0, 'disk row reused');
    assert(diskRow0.children[2].textContent === '199 GB', 'disk cell updated');
    assert(h.document.getElementById('proc-body').children[0] === procRow0, 'proc row reused');
    assert(procRow0.children[2].textContent === '200.5', 'proc cell updated');
    assert(h.document.getElementById('lease-list').children[0] === leaseRow0, 'lease row reused');
    assert(leaseRow0.children[0].textContent.includes('剩余 295s'), 'lease label updated');
    assert(h.document.getElementById('undo-list').children[0] === undoRow0, 'undo row reused');
    assert(undoRow0.children[0].textContent.includes('（已撤销）'), 'undo label updated');
    assert(undoRow0.children[1].disabled === true, 'undo button disabled updated');

    // Trigger token stats refresh (creates audit item for SSE, but 0 new trend/tool nodes)
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'read_file', ok: true, ts: '2026-12-30T10:05:00Z' });
    await h.advanceTime(300);
    assert(h.document.getElementById('tok-trend').children[0] === trendBar0, 'tok-bar reused');
    assert(h.document.getElementById('tok-tool-body').children[0] === toolRow0, 'tok-tool row reused');
    assert(toolRow0.children[2].textContent === '9', 'tok-tool calls cell updated');
    console.log(JSON.stringify({ ok: true }));
    return;
  }

  throw new Error('Unknown scenario: ' + scenario);
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""


def _run_dom_scenario(scenario: str) -> dict[str, Any]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not available for DOM harness test")
    result = subprocess.run(
        [node, "-e", _HARNESS_JS, str(INDEX_HTML), scenario],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, f"DOM scenario {scenario!r} failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    assert lines, f"no JSON output from DOM scenario {scenario!r}"
    return json.loads(lines[-1])


def test_polled_containers_never_clear_via_textcontent() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    for container_id in ("disk-body", "proc-body", "task-list", "tok-trend", "tok-tool-body", "lease-list", "undo-list"):
        pattern = rf"el\('{re.escape(container_id)}'\)[\s\S]{{0,120}}\.textContent\s*=\s*''"
        assert not re.search(pattern, html), f"{container_id} should not be cleared with textContent = ''"


def test_steady_state_60s_zero_dom_churn_and_preserved_task_logs() -> None:
    report = _run_dom_scenario("steady_state_60s")
    assert report["ok"] is True
    assert report["pureSteady60s"] == {
        "createElement": 0,
        "containerClears": 0,
        "removeChild": 0,
        "addEventListener": 0,
        "taskTailFetches": 0,
    }


def test_task_updates_and_reverse_ordering_preserve_open_log() -> None:
    report = _run_dom_scenario("task_updates_and_ordering")
    assert report["ok"] is True


def test_empty_state_transitions_all_containers() -> None:
    report = _run_dom_scenario("empty_transitions")
    assert report["ok"] is True


def test_set_token_scope_updates_rows_and_empty_message() -> None:
    report = _run_dom_scenario("token_scope_switch")
    assert report["ok"] is True


def test_in_place_updates_reuse_rows_and_listeners() -> None:
    report = _run_dom_scenario("in_place_updates")
    assert report["ok"] is True
