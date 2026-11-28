// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * `@oip/client`: the library applications use. It makes and manages a mind,
 * publishes, resolves, finds, sends and receives, and verifies everything it
 * receives before it returns it.
 *
 * @packageDocumentation
 */

export {
  type Answer,
  type Asking,
  askJson,
  askRecord,
  DEFAULT_MAX_BYTES,
  DEFAULT_TIMEOUT_MS,
  exchange,
  type Fetch,
  httpsOrigin,
  MAX_DETAIL_LENGTH,
  recordBody,
  refusalOf,
  TransportError,
  type TransportFailure,
  type TransportOptions,
} from "./transport.ts";
export { type AliasCheck, type AliasOptions, type DidLike } from "./aliases.ts";
export {
  type Assured,
  type Clock,
  DEFAULT_MAX_FEED_ENTRIES,
  DEFAULT_MAX_LOGS,
  type FeedReading,
  type HomeAnswer,
  Lookup,
  MAX_FEED_PAGES,
  type LookupOptions,
  type ReadFeed,
  type Resolved,
  type ResolverAnswer,
  systemClock,
} from "./lookup.ts";
export {
  type Finding,
  type Found,
  type IndexerAnswer,
  type Listed,
  MAX_RESULTS,
  type NotFound,
  type Ranking,
} from "./find.ts";
export {
  type Acting,
  carried,
  type Fields,
  type Grant,
  MAX_MINDS_AT_ONCE,
  MAX_REVOCATIONS_READ,
  type RevocationReading,
  Reader,
  type ReadingContext,
  type Sight,
  type Sightings,
  type Verdict,
} from "./dealings.ts";
export {
  DEFAULT_EXPIRES_IN,
  type Delivery,
  type Inbox,
  type MailboxAnswer,
  MAX_EXPIRES_IN,
  MAX_MAILBOX_ITEMS,
  MAX_QUERY_EXPIRES_IN,
  type Message,
  type Received,
  type Retried,
  type Sent,
  type SessionEvent,
} from "./messages.ts";
export {
  type CollectiveChanges,
  type ControlOptions,
  type IdentityChanges,
  type KeyEntry,
  type MemberOptions,
  Mind,
  type MindOptions,
  type NewCollective,
  type NewMind,
  type ReceiveOptions,
  type RetryOptions,
} from "./mind.ts";
export { type ChainView, type SessionView } from "./sessions.ts";
export {
  type Listening,
  type ListenOptions,
  type OpenSocket,
  type SocketLike,
  type SocketState,
} from "./socket.ts";
export { MAX_QUEUED, type Queued } from "./outbox.ts";
export {
  DEFAULT_TTL,
  type DeliveryLimits,
  type Endpoint,
  homeEndpoints,
  type LocationFields,
  type ProfileFields,
  type Publication,
} from "./publish.ts";
