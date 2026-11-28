---
"@oip/keystore": minor
"@oip/client": patch
---

A control key remembers the event that commits to it. `ControlKeys.published` marks the keys the event commits to with `after`, the event's position in the log and its content ID (`ControlKeyInfo.after`, a `LogPosition`), in the write that destroys the keys that signed. A key restored from a backup has no `after`.

`@oip/client` no longer destroys a control key because the log it was shown does not commit to it. A resolver that was away for a mind's last event serves the log without it, and that log verifies: the key it does not commit to may be the mind's next. An identity change is now refused with `stale-version`, with nothing signed, published or destroyed, where the log lacks the event a control key comes after, and with `duplicity` where it has another event in that place. A key is destroyed only where the log shows that it signed. From a restored keystore, the first identity change needs every resolver the mind names to answer.

A keychain lock keeps each key under an account of its own, `<keystore>/<role>/<random>`, and replaces none. `Lock` has an optional `forget`, which `changeLock` calls for the lock before only once the role is stored under the new one, and for the new one where the write failed. `Keystore.restore` gives the restored keystore an identifier of its own. Before, restoring a backup beside the keystore it was made of, under the same keychain, replaced that keystore's keys in the keychain and locked it out, and a `changeLock` whose write failed did the same. A document sealed by an earlier version, under the account `<keystore>/<role>`, still opens.

`ControlKeys.sign` and `InvocationKeys.sign` check, remember and sign their own copy of the event. Before, an object that changed while the keystore wrote down what a key was bound to was signed as it then stood: two events from one key. `pending` and `keys` give out copies.

Nothing is sealed that could not be read back. A change that would make the document of a role longer than `MAX_DOCUMENT_BYTES` is refused with `argument` before a key is bound or a position remembered. A backup may be as long as `MAX_BACKUP_BYTES` (20 MiB), and is read at that length.

The generation of a role counts every change to what is stored of it, and so `backupDue` names a role whose keys remember something a backup lacks: a control key bound to an event, a position an invocation key signed for.
