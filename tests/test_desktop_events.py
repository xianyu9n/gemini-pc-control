"""Event ordering, retry and coalescing in the real desktop script."""

import pytest

from tests.desktop_harness import run_dom_scenario

_EVENTS = r"""
const push = (h, leases) => h.getEventSource().emit('approval', {type:'lease_updated', leases});
const write = h => h.getEventSource().emit('audit', {event:'tool_call', tool:'write_file', ok:true});
const leases = [
  {lease_id:'a', summary:'editor', remaining_sec:1},
  {lease_id:'b', summary:'builder', remaining_sec:100},
];
const isBoot = url => url.startsWith('/api/dashboard?mode=boot');
const undoCalls = h => h.calls.filter(c => c.url.startsWith('/api/undo'));

if (scenario === 'add' || scenario === 'clear') {
  const old = scenario === 'add' ? [] : leases;
  const next = scenario === 'add' ? leases.map(l => ({...l, remaining_sec:100})) : [];
  const h = createHarness({
    configure(api) { api.leases.leases = old; },
    reply(url) { if (url === '/api/leases' || isBoot(url)) return {delay:600}; },
  });
  await h.advanceTime(10);
  const list = h.el('lease-list');
  h.apiState.leases.leases = next;
  push(h, next);
  function check() {
    const buttons = list.children.map(row => row.children[1]).filter(Boolean);
    assert(buttons.length === next.length, 'wrong revoke count: ' + list.textContent);
    for (const btn of buttons) {
      assert(!btn.disabled && btn.textContent === '撤销' && btn.listeners.click.length === 1, 'missing revoke control');
    }
    assert(list.textContent.includes(scenario === 'add' ? 'builder' : '暂无生效租约'), 'wrong lease state');
  }
  check();
  await h.advanceTime(600);
  check();
  await h.advanceTime(6000);
  check();
  assert(h.calls.filter(c => c.url === '/api/leases' || isBoot(c.url)).length === 1, 'unexpected lease poll');
} else if (scenario === 'fallback' || scenario === 'resume' || scenario === 'boot') {
  const h = createHarness({
    configure(api) {
      api.audit.entries = [{event:'tool_call', tool:'prior_call', ts:'2026-12-30T09:00:00Z'}];
    },
    reply(url, _, now) {
      if (scenario === 'fallback') {
        if (isBoot(url)) return {status:503};
        if (now === 0 && (url === '/api/state' || url === '/api/leases' || url.startsWith('/api/undo'))) return {delay:600};
      }
      if (scenario === 'resume' && url.endsWith('mode=resume')) return {delay:600};
      if (scenario === 'boot' && isBoot(url)) return {delay:600};
    },
  });
  await h.advanceTime(10);
  let card;
  if (scenario === 'resume') {
    card = h.el('task-list').children[1];
    card.children[0].children[3].click();
    await h.flushMicrotasks();
    h.setHidden(true);
    h.setHidden(false);
    await h.advanceTime(160);
  }
  h.getEventSource().emit('state', {...h.apiState.state.state, emergency_stop:true, gemini_decision_timeout_ms:3700});
  h.apiState.leases.leases = [];
  push(h, []);
  h.apiState.undo.entries = [{id:'fresh', path:'fresh.py'}];
  h.apiState.tokenStats.session.totals.calls = 11;
  write(h);
  await h.advanceTime(1400);
  assert(h.el('lease-list').textContent === '暂无生效租约', 'old snapshot revived leases');
  assert(h.el('undo-list').textContent.includes('fresh.py'), 'old snapshot replaced undo');
  assert(h.el('audit-list').textContent.includes('prior_call'), 'boot history missing');
  assert(h.el('audit-list').textContent.includes('write_file'), 'snapshot erased SSE audit entry');
  assert(h.el('tok-calls').textContent === '11', 'stale token statistics');
  assert(h.el('btn-estop').className === 'danger armed', 'old snapshot hid active emergency stop');
  assert(h.el('decision-timeout').value === 3700, 'old snapshot reverted live settings');
  assert(h.el('mcp-url').textContent === h.apiState.state.config.mcp_url, 'static boot configuration missing');
  if (scenario === 'fallback') {
    assert(h.calls.some(c => c.url === '/api/leases' && c.end === 600), 'missing delayed lease request');
    assert(undoCalls(h).length === 2 && undoCalls(h)[1].start >= 600, 'need one trailing undo read');
  }
  if (card) {
    assert(card === h.el('task-list').children[1] && card.children[1].style.display === 'block', 'log collapsed');
    assert(stats.taskTailFetches === 1, 'unexpected log refetch');
  }
} else if (scenario === 'cross') {
  const h = createHarness({
    reply(url) { if (isBoot(url)) return {delay:600}; },
  });
  await h.advanceTime(10);
  h.setHidden(true);
  h.apiState.tasks.tasks = [h.apiState.tasks.tasks[0]];
  h.apiState.system.cpu.percent = 81;
  h.setHidden(false);
  await h.advanceTime(180);
  const container = h.el('task-list');
  const card = container.firstChild;
  assert(container.children.length === 1, 'expected fresh resume task');
  card.children[0].children[3].click();
  await h.advanceTime(700);
  assert(container.children.length === 1 && container.firstChild === card, 'boot revived obsolete task');
  assert(h.el('cpu-value').textContent.includes('81.0%'), 'boot reverted fresh telemetry');
  assert(card.children[1].style.display === 'block' && stats.taskTailFetches === 1, 'fresh log lost');
  assert(h.el('mcp-url').textContent === h.apiState.state.config.mcp_url, 'lost boot-only data');
  assert(h.calls.length === 3, 'duplicate request after concurrent snapshots');
} else if (scenario === 'overlap') {
  const entry = {event:'tool_call', tool:'same_call', ts:'2026-12-30T09:00:00Z'};
  const h = createHarness({
    configure(api) { api.audit.entries = [entry]; },
    reply(url) { if (isBoot(url)) return {delay:600}; },
  });
  await h.advanceTime(10);
  h.getEventSource().emit('audit', entry);
  h.getEventSource().emit('audit', entry);
  await h.advanceTime(700);
  assert(h.el('audit-list').children.length === 2, 'duplicated or lost overlapping audit events');
} else if (scenario === 'expiry') {
  let expired = false, failures = 0;
  const h = createHarness({
    reply(url, _, now) {
      if (!expired || url !== '/api/leases') return;
      if (!failures) {
        failures++;
        return {status:503};
      }
      return {body:{leases:[{...leases[1], remaining_sec:100 - Math.floor(now / 1000)}]}};
    },
  });
  await h.advanceTime(10);
  push(h, leases);
  expired = true;
  h.apiState.leases.leases = [{...leases[1], remaining_sec:90}];
  await h.advanceTime(6000);
  const list = h.el('lease-list');
  assert(failures === 1, 'expiry must trigger reconciliation');
  assert(list.textContent.includes('剩余 94s'), 'second countdown stalled: ' + list.textContent);
  assert(list.children.length === 1 && list.textContent.includes('builder'), 'calibration never recovered');
  assert(h.pending('tickLeaseCountdown') === 1, 'one countdown after recovery');
  h.setHidden(true);
  const count = h.calls.length;
  await h.advanceTime(4000);
  assert(h.calls.length === count && !h.pending('tickLeaseCountdown'), 'hidden tab must be idle');
  h.setHidden(false);
  h.setHidden(true);
  h.setHidden(false);
  await h.advanceTime(1200);
  assert(list.textContent.includes('剩余 89s'), 'resume must refresh active leases');
  assert(h.pending('tickLeaseCountdown') === 1, 'duplicate timer after resume');
} else if (scenario === 'undo_late' || scenario === 'undo_busy') {
  const delayed = scenario === 'undo_late';
  const h = createHarness({
    configure(api) { api.undo.entries = []; },
    reply(url, _, now) {
      if (delayed && now === 0 && (url.startsWith('/api/undo') || isBoot(url))) return {delay:600};
    },
  });
  await h.advanceTime(10);
  const list = h.el('undo-list');
  function event(n) {
    h.apiState.undo.entries = [{id:'u' + n, path:'change-' + n + '.py'}];
    write(h);
  }
  if (delayed) {
    event(1);
    await h.advanceTime(1500);
    assert(list.textContent.includes('change-1.py'), 'write lost during old request: ' + list.textContent);
    assert(undoCalls(h).length <= 2, 'duplicate trailing refresh');
  } else {
    for (let i = 1; i <= 100; i++) {
      event(i);
      await h.advanceTime(200);
      if (i % 10 === 0) {
        const last = /change-(\d+)\.py/.exec(list.textContent);
        assert(last && Number(last[1]) >= i - 5, 'starved at event ' + i + ': ' + list.textContent);
      }
    }
    await h.advanceTime(1000);
    assert(list.textContent.includes('change-100.py'), 'lost last update');
    assert(undoCalls(h).length <= 52, 'refresh rate too high');
  }
  const requests = undoCalls(h);
  assert(requests.length > 0 && requests.every(c => c.url === '/api/undo?limit=8'), 'unbounded request');
  for (let i = 1; i < requests.length; i++) {
    assert(requests[i].start >= requests[i-1].end, 'overlapping undo requests');
    assert(requests[i].start - requests[i-1].start >= 250, 'refresh burst');
  }
} else {
  throw new Error(scenario);
}
console.log(JSON.stringify({ok:true}));
"""


@pytest.mark.parametrize("scenario", ["add", "clear", "expiry", "undo_late", "undo_busy", "fallback", "resume", "boot", "overlap", "cross"])
def test_desktop_event_ordering(scenario: str) -> None:
    assert run_dom_scenario(_EVENTS, scenario)["ok"] is True
