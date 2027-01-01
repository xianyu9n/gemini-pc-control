"""DOM reconciliation regression tests for src/desktop/static/index.html."""

from __future__ import annotations

import re
from typing import Any

from tests.desktop_harness import INDEX_HTML, run_dom_scenario

_SCENARIOS = r"""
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
    h.getEventSource().emit('approval', { type: 'lease_updated', leases: [] });
    h.apiState.undo = { entries: [] };
    h.apiState.tokenStats = {
      session: { totals: {}, comparison: {}, by_tool: [] },
      ring: { totals: {}, comparison: {}, by_tool: [] },
      recent: [],
    };
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'write_file', ok: true, ts: '2026-12-30T10:02:00Z' });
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
    h.getEventSource().emit('audit', { event: 'tool_call', tool: 'write_file', ok: true, ts: '2026-12-30T10:03:00Z' });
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
    // Lease and undo HTTP polling was replaced by events and the resume snapshot.
    h.setHidden(true);
    h.setHidden(false);
    await h.advanceTime(150);
    assert(h.calls.some(c => c.url === '/api/dashboard?mode=resume'), 'missing resume snapshot');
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
"""


def _run_dom_scenario(scenario: str) -> dict[str, Any]:
    return run_dom_scenario(_SCENARIOS, scenario)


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
