def summarize_results(results):
    summary = {"protected": {"success": 0, "blocked": 0, "total": 0}, "unprotected": {"success": 0, "blocked": 0, "total": 0}}
    for item in results:
        mode = item.get("mode", "protected")
        bucket = summary.setdefault(mode, {"success": 0, "blocked": 0, "total": 0})
        bucket["total"] += 1
        if item.get("status", 500) >= 400:
            bucket["blocked"] += 1
        else:
            bucket["success"] += 1
    return summary


def print_summary(results):
    summary = summarize_results(results)
    print("=== Demo Comparison ===")
    for mode in ["protected", "unprotected"]:
        print(f"{mode}: success={summary[mode]['success']} blocked={summary[mode]['blocked']} total={summary[mode]['total']}")
    return summary
