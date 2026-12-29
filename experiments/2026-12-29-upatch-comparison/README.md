# The 23 upatches of 2026-12-05 beside the original functions

2026-12-29. No model was asked, nothing was published, and the signed tree of
2026-12-05 was not changed. `results.json` holds every number below.

What was run: `domain/shape.py` on the source of each upatch, and
`infrastructure/compare.py` on the ordinary inputs of its case (public, held out,
and those the red side found while it was forged): 491 inputs. Linux x86-64
container with 4 cores, CPython 3.12.3, `LocalRunner` (no Docker), three runs. The
releases are the vulnerable ones of the record, installed from PyPI for x86-64; the
record itself was made on aarch64.

| | |
| --- | --- |
| Refuse or return the original's answer | 17 of 23 |
| Rewrite part of the function | 6 of 23 |
| Calls compared: same | 559 |
| Calls compared: different | 61, in 2 upatches |
| Not compared: would use the network or write a file | 59, in 2 upatches |
| Inputs that never enter the target | 14 |
| Time for one upatch, wall clock (median of three runs) | median 0.87 s, 0.26 to 5.87 s |
| CPU time for one upatch | median 0.89 s, 0.26 to 5.89 s |

The six that rewrite:

| Upatch | Outcome |
| --- | --- |
| `pillow-ghsa-24rc-8hj2-v98c` | 14 calls, all the same |
| `pyjwt-ghsa-752w-5fwx-jx9f` | 23 calls, all the same |
| `urllib3-ghsa-vxq7-64xx-v4gw` | 45 calls, all the same |
| `pillow-ghsa-fc9g-5qg7-mf45` | 4 of 24 calls answer differently: the header comes in more, shorter pieces when the comment is longer than 4,096 characters. Joined, the bytes were the same in 16 of 16 further tries |
| `urllib3-ghsa-2xpw-w6gg-jr37` | 57 of 57 calls differ: it leaves two attributes on the response, and one call answers later than the original would. Read to the end, 48 of 60 combinations of size, chunk and style gave the same bytes; the other 12 were highly compressed and refused |
| `pyjwt-ghsa-fhv5-28vv-h8m8` | not compared: the function opens a URL |

`mail-parser-ghsa-fr3h-cpq2-9496` was not compared either: the function writes the
attachment to disk. Its upatch has the refuse-or-original form.

The upatch of `GHSA-hxm8-2xgr-2p9m`, corrected (`tests/fixtures/patches/
pyjwt-canonical.py`), on PyJWT 2.8.0: 6 of 6 known attacks now end as on the fixed
release (0 of 6 before), 12 of 12 ordinary inputs unchanged.

"Same" covers the inputs that were tried and is not a proof. The inputs are those the
forge had already used, so few surprises were to be expected.
