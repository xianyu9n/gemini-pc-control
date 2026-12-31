"""The dashboard distinguishes estimated bytes from ordinary measurements."""

from tests.desktop_harness import run_dom_scenario


def test_dashboard_marks_estimated_bytes() -> None:
    script = r"""
    const h = createHarness({configure(api) {
      const stats = api.tokenStats;
      const mixed = {request_bytes:10, response_bytes:20, estimated_request_bytes:90, estimated_response_bytes:30};
      Object.assign(stats.session.totals, mixed);
      Object.assign(stats.session.by_tool[0], mixed);
      stats.recent[0].io_estimated = true;
    }});
    await h.advanceTime(10);
    assert(h.el('tok-bytes').textContent === '约 150 B', 'mixed byte total');
    assert(h.el('tok-bytes-split').textContent === '入参 约 100 B · 出参 约 50 B', 'directions');
    assert(h.el('tok-tool-body').textContent.includes('约 150 B'), 'per-tool estimate');
    assert(h.el('tok-trend').children.some(bar => bar.title.includes('约 300 B')), 'recent estimate');
    h.el('btn-tok-ring').click();
    assert(h.el('tok-bytes').textContent === '9.4 KB', 'ordinary total has no estimate marker');
    console.log(JSON.stringify({ok:true}));
    """
    assert run_dom_scenario(script, "estimated_bytes")["ok"] is True
