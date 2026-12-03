# Policy API v1: the names a decide() script can use besides the Starlark
# standard functions and `struct`. Each binds a host function (registry-ext
# `policy.rs`); the script never reaches `_host` itself. A policy script
# reads nothing but its `ctx`: no archive, no clock, no other package.

policy = lambda **kw: _host("policy", **kw)

allow = "allow"
deny = "deny"
needs_review = "needs_review"
