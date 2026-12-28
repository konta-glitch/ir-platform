# Forensic knowledge — sources and licences

`windows/*.yaml` describe, per Windows artifact, what it proves, what it does
**not** prove, common misreadings, and which artifacts corroborate it.

| Origin | Licence | Used for |
|---|---|---|
| AppliedIR `forensic-knowledge` (https://github.com/AppliedIR/sift-mcp, commit `c67a860`) | MIT, © 2026 AppliedIncidentResponse.com | original text of the sheets |
| TRUDI `data/fk` (https://github.com/nebulae/trudi, commit `25dff6d`) | MIT, © 2026 Trinity Harrison | derived version we started from |

Full licence texts are in `licenses/` and must stay with the sheets.
Changed by us: references to TRUDI tool names were removed.

`tiering.yaml` is our own. It is not a copy of TRUDI's table: that table counts
Amcache as strong proof of execution, which contradicts the Amcache sheet here.
