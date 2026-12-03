# A decide() policy script (Policy API v1, policy-api-v1.md), proven with
# the same kit: packages under a copyleft licence go to review, a
# malicious verdict is denied, everything else follows the set.

policy(api = 1)

COPYLEFT = ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"]

def decide(ctx):
    for v in ctx["verdicts"]:
        for f in v["findings"]:
            if f.get("kind") == "malicious":
                return deny
    if ctx["facts"].get("licence") in COPYLEFT:
        return needs_review
    return allow
