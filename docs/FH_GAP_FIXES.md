# fh gap fixes (v7.2.0, repackaged as v7.2.1)

Implemented from FH_GAP_ANALYSIS.md, vayu way (no fh API copy):
security section 2 (injection, panic, timeout panic, IP spoof,
constraints, requestid, ratelimit eviction, session TTL/lock,
httpsignature replay, basicauth hashes), behaviour section 3
(global middleware 404/405/OPTIONS, optional params), config
section 5.2 core fields, TLS state on Ctx, validation rules,
middleware section 7.1 items, plus pre-existing failures in the
uploaded tree: chunked trailers on reactor, MaxConnsPerIP/
slowloris engine selection, h2c on epoll reactor.

Remaining separate-module decisions: MIRA/continuity/FHX wire
compat, securetransport wire compat with fh clients, XDP,
HTTP/3 client, 103 Early Hints/H2 push.
