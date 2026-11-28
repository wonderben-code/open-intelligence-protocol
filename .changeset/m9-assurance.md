---
"@oip/web": minor
"@oip/conformance": minor
---

Assurance levels (Layer 0, 1.3). `@oip/web` gains `assuranceOf`, which says of a profile whether its mind is `native`, `bridged` by a gateway whose own feed attests it, or only `claimed` to be. The conformance suite judges the `assurance` cases of the vectors, among them a new one for a profile that carries its gateway's entry where the reference belongs, and its positive check for a bridged mind.

After the third review of the gateways: one more negative case with its control, `bridge-entry-with-no-place`, for a gateway's entry that is a well-formed record and no well-formed `Entry`. The vectors hold 49 must-accept cases, 191 negative cases and 135 controls.
