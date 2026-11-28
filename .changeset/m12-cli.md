---
"@oip/cli": minor
---

`oip send --data <json>` carries data as `application/json`, beside `--text` and `--record` or alone. A request to a bridged MCP server is such a packet: `oip send <address> --verb request --data '{"tool":"search","arguments":{"query":"leases"}}'`.

`oip resolve` says of a mind that a gateway holds the keys of that it is bridged, by which gateway and for what, where the gateway's feed shows it, and has the answer as `assurance` in its JSON.

`oip keys restore` says which of the mind's resolvers did not answer (`unanswered` in its JSON). The client makes no identity change from a restored backup until every resolver has answered, since the log from some of them may be the log as the backup knew it.
