// RAC-TesTing · Kumatanga profile — findings from the source review
// (bibicheick/Kumatanga, main at c5ef15f, Dec 2026). They are printed with every
// report so the live results and the code-level picture travel together.
// status: FIXED = fixed in Kumatanga branch claude/project-thread-lwikuo;
// OPEN = needs an owner decision; ACCEPTED = by design, documented.

export const REVIEW = [
  {
    id: 'SR-1', severity: 'HIGH', status: 'FIXED',
    title: 'Any device could read a group\'s member list and join it by external commit',
    detail: 'GET /v1/groups/{id}/group-info served the GroupInfo (full ratchet tree) to every device of the organisation, and POST /v1/groups/commit accepted an MLS external commit from any device in the new tree. An insider who learned a group id (a ministers\' group, say) could add themselves. Members would see the join, but nothing stopped it.',
    fix: 'kt-core groups.rs: GroupInfo and external commits now only for devices of a user already in the group (resync, new phone). Others get the same 404 as an unknown group. Test updated (tests/api.rs).',
    live: 'authz/bola-groupinfo with --group-id',
  },
  {
    id: 'SR-2', severity: 'HIGH', status: 'FIXED',
    title: 'No rate limit on admin sign-in and device challenge',
    detail: 'Every admin sign-in costs an Argon2id hash and 3 failures lock an account with no timed unlock, so anyone on the network could burn CPU or lock every admin. /v1/auth/challenge writes a database row per call.',
    fix: 'Installer nginx: limit_req 10/min (burst 5) on admin sign-in, invitations and break-glass; 5/s (burst 20) on /v1/auth/; 429 beyond.',
    live: 'rate/*',
  },
  {
    id: 'SR-3', severity: 'MEDIUM', status: 'FIXED',
    title: 'Admin sign-in told a password guesser which accounts exist, are locked or lack 2FA',
    detail: 'Locked, disabled and no-2FA accounts answered 403 before the password was checked; an unknown login answered 401.',
    fix: 'kt-core admins.rs: wrong password → 401 in every case; "locked" / "two-factor not set up" only after the right password.',
    live: 'admin/login-unknown',
  },
  {
    id: 'SR-4', severity: 'MEDIUM', status: 'FIXED',
    title: 'TLS 1.2 accepted CBC and static-RSA suites; API answers lacked nosniff/Referrer-Policy',
    detail: 'nginx used its default cipher list. Only the /admin/ pages carried security headers.',
    fix: 'Installer nginx: ECDHE+AEAD suites only, X25519 first; nosniff, X-Frame-Options DENY and Referrer-Policy no-referrer on every answer (app copies hidden to avoid duplicates).',
    live: 'tls/*, web/*',
  },
  {
    id: 'SR-5', severity: 'MEDIUM', status: 'OPEN',
    title: 'Envelope sender is not signed: a device can relay envelopes "from" another device',
    detail: 'POST /v1/messages/relay (mesh hand-over) accepts an envelope for any known, non-revoked sender id, because envelope headers carry no sender signature. Content cannot be forged (Double Ratchet and MLS authenticate it, recipients drop it), but an insider device can put false "from" metadata into the compliance archive and call log, and fill other users\' queues.',
    fix: 'Needs a protocol decision: sign the envelope header with the sender\'s device signing key (DSigK) and verify it in kt-core and on relays. Add it to the external audit list (threat model R9/R14).',
  },
  {
    id: 'SR-6', severity: 'LOW', status: 'ACCEPTED',
    title: 'Admin accounts lock with no timed unlock',
    detail: 'Owner decision (ADR 0018). With SR-2 an attacker needs minutes per guess; recovery is another admin or kt-admin admin-reset (break-glass).',
  },
  {
    id: 'SR-7', severity: 'INFO', status: 'ACCEPTED',
    title: 'Files are fetched by id (capability) by any device of the organisation',
    detail: 'By design (ADR 0013): the id is 128 random bits and the content is end-to-end encrypted.',
  },
  {
    id: 'SR-8', severity: 'INFO', status: 'ACCEPTED',
    title: 'Every device can search the whole directory',
    detail: 'By design (ADR 0012): needed to start conversations. Metadata (A6) is visible to insiders.',
  },
];
