"""Virtual browser and HTTP clock shared by the desktop script tests."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

INDEX_HTML = Path(__file__).resolve().parents[1] / "src" / "desktop" / "static" / "index.html"

_HARNESS_JS = r"""
const fs = require('fs');
const vm = require('vm');

const htmlPath = process.argv[2];
const scenario = process.argv[3];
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

function createHarness(options = {}) {
  const calls = [];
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
    querySelector(selector) {
      if (selector.startsWith('input[name="sandbox"]')) return getOrCreate(selector, 'INPUT');
      return null;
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
    for (let i = 0; i < 32; i++) {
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
      undo_tools: ['write_file', 'edit_file', 'run_workspace_script'],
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

  if (options.configure) options.configure(apiState);

  function fetch(url) {
    const call = {url, start: now, end: null};
    calls.push(call);
    function makeResponse(status, body) {
      const override = options.reply ? options.reply(url, body, now) || {} : {};
      status = override.status || status;
      const snapshot = JSON.stringify(override.body || body);
      function respond() {
        call.end = now;
        return {
          ok: status >= 200 && status < 300,
          status,
          json: () => Promise.resolve(JSON.parse(snapshot)),
        };
      }
      if (!override.delay) return Promise.resolve(respond());
      return new Promise(resolve => fakeSetTimeout(() => resolve(respond()), override.delay));
    }
    if (url.startsWith('/api/dashboard?')) {
      const boot = url.includes('mode=boot');
      return makeResponse(200, {
        mode: boot ? 'boot' : 'resume',
        ...(boot ? {state: apiState.state, tunnel: apiState.tunnel.tunnel, audit: apiState.audit} : {}),
        system: apiState.system, system_pending: false, reload: null,
        tasks: apiState.tasks, leases: apiState.leases, undo: apiState.undo, audit_stats: apiState.tokenStats,
      });
    }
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
    Date: class extends Date {
      constructor(...args) { super(...(args.length ? args : [1700000000000 + now])); }
      static now() { return 1700000000000 + now; }
    },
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
    calls,
    el: id => getOrCreate(id),
    pending: fnName => [...timers.values()].filter(t => t.fn.name === fnName).length,
    setHidden(hidden) {
      document.hidden = hidden;
      for (const fn of docListeners.visibilitychange || []) fn();
    },
  };
}

function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

"""


def run_dom_scenario(script: str, scenario: str) -> dict[str, Any]:
    node = shutil.which("node")
    assert node, "Node.js is required to run desktop script tests"
    result = subprocess.run(
        [node, "-", str(INDEX_HTML), scenario],
        input=_HARNESS_JS + "\n(async () => {\n" + script + "\n})().catch(e => {console.error(e); process.exit(1);});",
        capture_output=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, f"DOM scenario {scenario!r} failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    assert lines, f"no JSON output from DOM scenario {scenario!r}"
    return json.loads(lines[-1])
