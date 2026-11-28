# ADR-0035: What the review of the MCP server changed

**Status:** Accepted, 21 November 2026 (M8).

It replaces part of decisions 7, 10 and 12 of [ADR-0028](0028-the-mcp-server.md), and adds to it.

## Context

`@oip/mcp-server` gives an assistant the use of a mind ([ADR-0028](0028-the-mcp-server.md)). Its one promise to the person is that nothing that binds them is signed unless they said yes to it, or a policy of theirs permits it.

An independent review, given the repository, the specification and the diff, found that the mechanism holds: no Commitment, Receipt or Delegation could be signed without a question or a policy. What failed was what the question shows and what the model is told. Its report is in [reviews/build/M8-mcp-server.md](../../reviews/build/M8-mcp-server.md). Four findings were of High severity:

- a stranger's Commitment wrote lines of the question through a party's `role`, the one text of it that was not escaped;
- the question left out terms that bind;
- a stranger's words reached the model outside `untrusted`;
- one `oip_status` call made 4,161 requests.

## Decision

1. **All of it, or no question.** This replaces part of decision 7. The question shows or names every member of the record: the conditions, the deliverables, `selfReport` in words, terms the server does not know, extensions, the record it replaces, and any member no schema has. A promise or a statement is shown whole, up to 2,000 characters. Any other value is shown as the record has it, up to 600 characters. A question is 8,000 characters at most. Where the whole cannot be shown within that, no question is put and nothing is signed: the person reads the record with `oip commit`, which shows any length. A person is not asked to say yes to what they were not shown.

2. **Every line begins with the server's own words.** Every text of a record is another's, the roles and the currency too. Each is on one line, after words of the server's. A role that the protocol does not define, and a currency that is no plain code, are strings of JSON in ASCII, and said to be the writer's own. A run of three or more blanks is counted and not shown, so nothing stands far off to the right. A test checks each line of a question against the list of the server's own beginnings.

3. **A Receipt's question names its record.** By content ID, with its parties, promise, price, deadline and status. Two Commitments that differ in price alone gave the same question.

4. **A policy speaks of everything it lets through.** This replaces part of decision 10. A record is signed unasked only if every statement of the policy holds, and for each member the record has, a statement selects that member, something in it, or something it is in. For `terms` and `terms.price` that is asked of each of their members. The record's form (`oip`, `type`, `proof`, `created`) and its `author` are not asked of.

   The policy language is a delegation's (Layer 1, 11.3), and there "a policy constrains only what it selects" is safe, because a party bound through a delegate is bound to the delegation's terms (Layer 2, 5.4). Here the mind signs with its own key, and the whole record binds. The first example a reader was given, a price limit, signed a promise to hand over a car at a price of 1 USD.

   A statement may speak of a member without limiting it, as `["!=", ".promise", ""]`. Then the person has said that any promise will do.

5. **No tool says what the policy permits.** `oip_status` no longer has `policyPermitsSigningUnasked`. With it, a model that obeyed a packet could find which of a stranger's Commitments would be signed in silence.

6. **A policy that is there and cannot be read stops the server.** Only a file that is not there is no policy.

7. **What another mind wrote is under `untrusted` in every result.** This adds to decision 6. A party's role, where the protocol does not define it. The words of a Commitment that another mind wrote, after the person co-signed it. The words of a Commitment made of another mind's Offer. Each with the notice. A record that the mind signed is still another's words where another wrote them.

8. **An Offer is taken up only if it is its author's and stands open.** A name in `author` is not a signature.

9. **What no Commitment may be is refused before the person is asked.** A mind named twice, a payer or payee that is no party, a payer that is the payee (Layer 2, 5.1). They were asked about, and failed after the yes.

10. **A result has one budget for other minds' words.** 60,000 characters, counted as they are shown, with every escape written out, shared by every copy in the result. The bounds on one text and one structure stay. One packet read by its ID has 240,000.

11. **`oip_inbox` shows what it has not shown, each sender in turn.** The server notes which packets it has shown the assistant, in the mind's directory, apart from which packets the mind received. A call shows the oldest of each sender in turn, and the next call goes on. `all` and `before` page through what is kept, and `packet` reads one. Before, a call showed the newest of one reading and the rest were never shown: 120 packets hid one for good.

12. **Whom a record binds is judged with the logs fetched once.** `Mind.countsForEach` of `@oip/client` judges a record for several minds at once.

13. **A path of the machine is not said to the model.** This replaces part of decision 12. An error names "the mind's directory". The log has the path. A home directory names an account.

14. **`printable` escapes every format character.** The controls of bidirectional text, the characters of no width, the soft hyphen and the tags. With tag characters a promise held text that a person could not see and a model could read. The change is the one the M9 branch made to `@oip/local`, brought down to this one.

15. **`oip_receipt` is marked as what cannot be taken back.** `reads` means that a tool sends, signs and publishes nothing and takes nothing from a mailbox. Such a tool still asks the mind's services and may note in the directory what it found.

## Consequences

- A Commitment with a long promise, or with much in its terms, cannot be signed through the server. The person signs it with the command.
- A policy written for the server as it was, a price limit alone, permits nothing now, and the person is asked. The server says at each start whether a policy is in force, and not whether it would ever permit anything.
- A policy for a kind of deal must name the promise word for word, or say that any promise will do.
- The mind's directory gains `inbox-shown`, a note for each packet the assistant was shown.
- A model reads a long packet in pieces, or by its ID.
- `@oip/client` gains one method.

## Alternatives

- **Show a long promise in part, and say that there is more.** It was so. The words after the cut are signed all the same, and the person cannot learn them from the server.
- **Refuse a policy for a Commitment in which the mind owes.** A creditor that pays a price owes too. What a policy must speak of does not depend on the role.
- **A pattern for the promise.** `like` is reserved in the policy language (Layer 1, 11.3). Until it is defined, a policy names a promise exactly, or lets any through and says so.
- **Bound a namespaced role and a currency in the schema.** That is a change to the record format, and a matter for an OEP. The server holds whatever the schema admits.
- **Newest first in `oip_inbox`.** The newest of a flood is the flood. In turn by sender, a sender's own packets wait behind one another, and nobody else's.
- **Keep the notes of what was shown in the kept packets themselves.** The `oip` command keeps packets in the same place, and a packet it received is new to the assistant.
