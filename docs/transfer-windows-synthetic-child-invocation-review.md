# Independent review: synthetic child invocation

The independent reviewer accepted
`transfer-windows-synthetic-child-invocation-proposal.md` for implementation at
SHA-256 `447b50d7cdb336ad6a5735b073032190ae0c115d3533569c1550dfa174f01db6`.
The review covers only the explicit, unverified synthetic fixture assumptions
and the specified owned-child object-identity checks. It does not qualify actual
Windows APIs, code, execution, production trust or a transfer.

Implementation must compare the exact remote handle values encoded for and
used by the fixed child entry. Any unavailable or failed object identity or
access check fails closed before resume. Retain all relevant handles through
settlement and independently review the resulting source before building it.
