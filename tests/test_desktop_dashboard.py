"""Initial dashboard recovery must not depend on an SSE reconnect."""

import pytest

from tests.desktop_harness import run_dom_scenario

_BOOT = r"""
let boots = 0;
const h = createHarness({
  configure(api) {
    api.audit.entries = [{event:'tool_call', tool:'prior_call', ok:true}];
    api.state.state.gemini_decision_timeout_ms = 3700;
  },
  reply(url) {
    if (url === '/api/dashboard?mode=boot') {
      boots++;
      if (scenario === 'unavailable' || (scenario === 'retry' && boots === 1)) return {status:503};
    }
  },
});
await h.advanceTime(10);
h.getEventSource().emit('hello', {});
await h.advanceTime(1500);
assert(boots >= 1 && boots <= 2, 'expected bounded boot attempts');
if (scenario === 'success') {
  assert(h.calls.length === 1 && boots === 1, 'first paint must use just the batch request');
}
function check() {
  assert(h.el('decision-timeout').value === 3700, 'configuration not restored');
  assert(h.el('mcp-url').textContent === h.apiState.state.config.mcp_url, 'MCP URL not restored');
  assert(h.el('ws-list').textContent.includes('ws'), 'workspace missing');
  assert(h.el('audit-list').textContent.includes('prior_call'), 'audit history missing');
  assert(h.el('tok-calls').textContent === '10', 'stats missing');
  assert(h.el('lease-list').children.length === 2, 'leases missing');
  assert(h.el('undo-list').children.length === 2, 'undo missing');
  assert(h.el('pill-app').className === 'pill ok', 'stale boot error');
}
check();
h.setHidden(true);
h.setHidden(false);
await h.advanceTime(500);
assert(h.calls.some(c => c.url === '/api/dashboard?mode=resume'), 'expected resume snapshot');
check();
console.log(JSON.stringify({ok:true}));
"""


_RESUME_PENDING_SYSTEM = r"""
let systemFetches = 0;
const h = createHarness({
  reply(url, body) {
    if (url === '/api/dashboard?mode=resume') {
      return { body: { ...body, system: null, system_pending: true } };
    }
    if (url === '/api/system?include_policy=0') {
      systemFetches++;
      return { delay: 250 };
    }
  },
});
await h.advanceTime(10);
assert(systemFetches === 0, 'boot with inline system should not fetch /api/system immediately');

h.apiState.leases.leases[0].remaining_sec = 123;
h.apiState.system.cpu.percent = 42.5;
h.setHidden(true);
h.setHidden(false);
await h.advanceTime(150);
assert(h.calls.some(c => c.url === '/api/dashboard?mode=resume'), 'expected resume snapshot');
assert(h.el('lease-list').children[0].children[0].textContent.includes('剩余 123s'), 'fast panel not updated immediately');
assert(systemFetches === 1, 'expected async /api/system?include_policy=0 trigger on system_pending=true');
assert(!h.el('cpu-value').textContent.includes('42.5%'), 'delayed /api/system should not have resolved yet');

await h.advanceTime(250);
assert(h.el('cpu-value').textContent.includes('42.5%'), 'async /api/system response did not update system panel');
console.log(JSON.stringify({ok:true}));
"""


@pytest.mark.parametrize("scenario", ["retry", "unavailable", "success"])
def test_dashboard_boot_recovery(scenario: str) -> None:
    assert run_dom_scenario(_BOOT, scenario)["ok"] is True


def test_dashboard_resume_pending_system_refreshes_async() -> None:
    assert run_dom_scenario(_RESUME_PENDING_SYSTEM, "resume_pending")["ok"] is True
