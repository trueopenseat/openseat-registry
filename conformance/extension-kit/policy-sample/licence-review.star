# A decide() policy script (Policy API v1, policy-api-v1.md), proven with
# the same kit: packages under a copyleft licence go to review, a
# malicious verdict is denied, everything else follows the set. A
# published file is not sent back to review.

policy(api = 1)

COPYLEFT = ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"]

def decide(ctx):
    for v in ctx["verdicts"]:
        for f in v["findings"]:
            if f.get("kind") == "malicious":
                return deny
    # A copyleft licence is reviewed once, before publication; a published
    # file (`ctx["published"]`, a re-evaluation) stays served.
    if ctx["facts"].get("licence") in COPYLEFT and not ctx["published"]:
        return needs_review
    return allow
