---
"@oip/indexer": minor
---

`oip-indexer rekey <directory>` gives the key the indexer signs with up and makes another: one identity event, signed with the control key that `init` wrote to `next-control.key`, which removes the old key, says since when it was compromised if it was (`--compromised-since`), and names the new one. `rekey` and `rekeyCommand` do the same in a program. Until now such an event had to be written by hand.
