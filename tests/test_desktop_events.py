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


@pytest.mark.parametrize("scenario", ["add", "clear", "expiry", "undo_late", "undo_busy"])
def test_desktop_event_ordering(scenario: str) -> None:
    assert run_dom_scenario(_EVENTS, scenario)["ok"] is True
