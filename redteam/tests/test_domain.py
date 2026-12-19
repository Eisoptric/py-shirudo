"""The red team's rules: what counts as stopped, and what a stranger can use."""

from pyshirudo_redteam.domain import external
from pyshirudo_redteam.domain.advisory import Advisory, without_duplicates


def test_one_vulnerability_under_several_names_is_counted_once():
    first = Advisory("GHSA-x", "p", "1.0", names=["GHSA-x", "CVE-1"])
    same = Advisory("PYSEC-9", "p", "1.0", names=["PYSEC-9", "CVE-1"])
    other = Advisory("GHSA-y", "p", "1.0", names=["GHSA-y"])
    assert [a.id for a in without_duplicates([first, same, other])] == ["GHSA-x", "GHSA-y"]


def test_the_external_account_counts_only_exploits_that_work_unpatched():
    def result(outcome, upatch_mode="enforce", needs="nothing", failed=()):
        traffic = {}
        if outcome in (external.STOPPED, external.GOT_THROUGH):
            traffic = {"plain": {"steps": 20, "failed": []},
                       "guarded": {"steps": 20, "failed": list(failed)}}
        return external.ExternalResult(
            advisory_id=f"GHSA-{outcome.replace(' ', '-')}-{upatch_mode}", package="p",
            entry="POST /x", upatch_mode=upatch_mode, outcome=outcome,
            needs=needs, traffic=traffic)

    results = [result(external.STOPPED),
               result(external.STOPPED, needs="staff account", failed=["pay by card"]),
               result(external.GOT_THROUGH),
               result(external.GOT_THROUGH, upatch_mode=None),
               result(external.NO_EXPLOIT), result(external.ERROR)]
    total = external.account(results)
    assert (total.reachable, total.working, total.no_exploit, total.errors) == (6, 4, 1, 1)
    assert (total.enforced, total.enforced_stopped, total.stopped) == (3, 2, 2)
    assert total.got_through == ["GHSA-got-through-enforce"]
    assert total.unguarded == ["GHSA-got-through-None"]
    assert (total.steps_guarded, total.failed_guarded, total.failed_plain) == (80, 1, 0)
    assert total.without_account == 3


def test_a_surface_knows_which_endpoints_a_stranger_can_use():
    from pyshirudo_redteam.domain.surface import Endpoint, Surface, surface_from_dict

    surface = Surface(found_by="api description", title="Shop", endpoints=[
        Endpoint("GET", "/health"),
        Endpoint("GET", "/orders/{order_id}"),
        Endpoint("GET", "/search", parameters=[{"name": "q", "in": "query", "required": True}]),
        Endpoint("GET", "/reports", wants_credentials=True),
        Endpoint("POST", "/upload", body_types=["multipart/form-data"], body_fields={"image": "string"}),
    ])
    assert [endpoint.name() for endpoint in surface.open_endpoints()] == [
        "GET /health", "GET /orders/{order_id}", "GET /search", "POST /upload"]
    assert [endpoint.name() for endpoint in surface.safe_reads()] == ["GET /health"]
    text = surface.describe()
    assert "POST /upload" in text and "body: multipart/form-data" in text and "image: string" in text
    assert "asks for credentials" in text
    again = surface_from_dict(surface.to_dict())
    assert again.digest() == surface.digest()
    again.endpoints.append(Endpoint("GET", "/new"))
    assert again.digest() != surface.digest()        # a changed surface is planned for anew


def test_a_refusal_the_attacker_cannot_see_is_told_apart():
    seen = external.ExternalResult("GHSA-a", "pkg", upatch_mode="enforce",
                                   outcome=external.GOT_THROUGH, blocked_by=["u"])
    unseen = external.ExternalResult("GHSA-b", "pkg", upatch_mode="enforce",
                                     outcome=external.GOT_THROUGH)
    stopped = external.ExternalResult("GHSA-c", "pkg", upatch_mode="enforce",
                                      outcome=external.STOPPED, blocked_by=["u"])
    assert (seen.refused_unseen(), unseen.refused_unseen(), stopped.refused_unseen()) == (True, False, False)
    total = external.account([seen, unseen, stopped])
    assert total.got_through == ["GHSA-a", "GHSA-b"] and total.refused_unseen == ["GHSA-a"]
