from server_scripts.compare_demo import summarize_results


def test_summarize_results_counts_successes_and_blocks():
    results = [
        {"label": "client", "status": 200, "mode": "protected"},
        {"label": "client", "status": 403, "mode": "protected"},
        {"label": "attacker", "status": 429, "mode": "protected"},
    ]

    summary = summarize_results(results)

    assert summary["protected"]["success"] == 1
    assert summary["protected"]["blocked"] == 2
    assert summary["protected"]["total"] == 3
