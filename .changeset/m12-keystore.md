---
"@oip/keystore": minor
"@oip/client": patch
---

A control key remembers the event that commits to it. `ControlKeys.published` marks the keys the event commits to with `after`, the event's position in the log and its content ID (`ControlKeyInfo.after`, a `LogPosition`), in the write that destroys the keys that signed. A key restored from a backup has no `after`.

`@oip/client` no longer destroys a control key because the log it was shown does not commit to it. A resolver that was away for a mind's last event serves the log without it, and that log verifies: the key it does not commit to may be the mind's next. An identity change is now refused with `stale-version`, with nothing signed, published or destroyed, where the log lacks the event a control key comes after, and with `duplicity` where it has another event in that place. A key is destroyed only where the log shows that it signed. From a restored keystore, the first identity change needs every resolver the mind names to answer.
