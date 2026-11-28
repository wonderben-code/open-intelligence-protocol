---
"@oip/did-resolver": minor
---

Resolves `did:oip` for the tools of the DID ecosystem (Layer 1, Section 5).

- `getResolver` is a driver for the DIF `did-resolver` library. It has no dependency on the library.
- `resolveDid` gives the result of a resolution, with `versionId` for the document of an earlier version.
- `handle`, and the program `oip-did-resolver`, are the HTTP interface of a driver for the DIF Universal Resolver.
- A mind that has retired is `deactivated` at every version, and the HTTP interface answers 410 for each (OEP-0006, item 7).
- A DID that is not written as DID Core writes one is `invalidDid`. A DID URL with `versionTime` is `invalidDidUrl`: a log has no version by time.
- The parameters of a DID URL in the name and in the query of the request are one list. A `versionId` in the query was dropped where the name had a parameter of its own, and the latest document was given for a question about an earlier version. A DID URL with `versionId` more than once is refused with `invalidDidUrl`.

After the third review: a query runs from the first `?` to the fragment, so a `?` within it no longer cuts the parameters off.
