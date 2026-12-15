# ADR-009 IdP Claim Mapping: Platform Roles and Tag Eligibility from Login and Linked IdPs

| | |
| --- | --- |
| **Number** | ADR-009 |
| **Approver** | Daniel Schwen |
| **Jira** | [PPLT-488](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-488). Unblocks [PPLT-38](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-38). Related: [PPLT-4](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-4), [PPLT-34](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-34), [PPLT-40](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-40), [PPLT-51](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-51), [PPLT-489](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-489), [PPLT-538](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-538) |
| **Resolves** | [ADR-007](0007-design-platform-jwts.md) Q-2 (freshness mechanism and maximum ages, as configuration with proposed defaults) and Q-3 (authentication-only IdPs, as the `trusted_for_tags` setting). PPLT-40's open item "map IdP groups or claims to org roles and tags". The data-model side of [PPLT-34][pplt-34] Q-15 |
| **Related** | [ADR-001][adr-001], [ADR-003][adr-003], [ADR-005][adr-005], [ADR-007](0007-design-platform-jwts.md) (§9), [PPLT-34 Authorization draft][pplt-34] (§5.3, §5.4, §6, §8.1, §9.1, §9.2), [Database schema](../design/database_schema.md), [Credential Plane](../design/credential-plane.md), [DeepLynx User Credentials](../design/deeplynx-user-auth.md), [User Proof Chain](../design/user-proof-chain.md) |

This ADR decides how the platform turns what an identity provider says about a user (groups, roles, other claims) into org membership, platform group membership, org roles and sensitivity tag eligibility. It covers the front-door IdP the user signs in with and secondary IdPs the user links later, such as an HPC IdP whose groups encode access to export-controlled codes. It is written for the developer who builds PPLT-38, the owners of ADR-007 and PPLT-34, and the classification authority.

## Status

Proposed 2026-12-14. Not built. This ADR changes no code.

## Context

### What the code does today

The OIDC callback ([`backend/app/oidc.py`](../../backend/app/oidc.py) `upsert_user`, called from [`backend/app/security.py`](../../backend/app/security.py)) reads only `sub`, `email`, `name`, `preferred_username` and `nonce` from the ID token. It reads no groups claim, calls no userinfo endpoint, and discards the upstream access and refresh tokens. A new user gets `users.role` (`admin` or `user`) from `oidc_providers.default_role`, which is never refreshed, and `require_admin` checks `role == "admin"`.

The RBAC tables exist (migration `b45ab8e34eb9`, [`database_schema.md`](../design/database_schema.md)), but only organizations, members and projects have write paths ([`rbac.py`](../../backend/app/services/rbac.py)). Role grants are PPLT-538 and per-org admins are PPLT-489. Each org has exactly one `oidc_provider_id`. `user_identities` is in the MVP schema but not built. The sensitivity tag tables are designed and non-MVP. No PDP, tag check or Connected accounts view exists.

### What earlier decisions already require

- **No pass-through.** The platform maps IdP groups to platform roles, and agents never see raw groups (PPLT-34 §6). Tokens carry no roles, groups or tag eligibility, and the PDP decides from platform records at request time (ADR-007 J-5, §9.2).
- **Per-IdP results with provenance and freshness.** Mapping results are stored with the asserting IdP and the time of the last assertion. Each IdP declares how its records stay fresh and a maximum age, and an older record is denied (ADR-007 §9.3).
- **Multiple IdPs, never linked by email.** Mappings are per IdP, accounts are linked only through an explicit verified step, and each IdP has a `trusted_for_tags` setting (PPLT-34 §5.4).
- **Tags are compartmented and owned upstream.** EC and CUI eligibility comes only from an IdP authoritative for that tag, one tag maps to one group with no wildcards, and the platform keeps no record of its own of who holds EC access (PPLT-34 §5.3).
- **Provision in bulk, fail closed.** Access comes through IdP groups mapped at org or project level, direct grants are the exception, and failures deny (PPLT-34 P7, P11, Q-6).
- **One IdP per org, and SysAdmin is a flag.** An org member signs in through the org's IdP, and SysAdmin is `users.is_sys_admin`, not a role (PPLT-40, designed but not built). Roles carry no scope; the table they are granted through sets the scope.

### Two kinds of IdP

The **front-door IdP** is the org's `oidc_provider_id`. It authenticates the user, its claims arrive at every login, and the org already trusts it to say who its members are. A **linked IdP** doesn't log the user in. The user links it later, usually so the [Credential Plane](../design/credential-plane.md) can derive a service credential (`idp_derived`), but its groups can still carry authority: an HPC IdP's `ec-bison-users` group says the user may run an export-controlled code, which should decide whether the user can see the agent that runs it.

### The tension

PPLT-34 says the platform keeps no eligibility record and checks live, ADR-007 §9.3 stores mapping results, and PPLT-40 adds admin-made tag grants. Calling the IdP on every request would add latency to every check and, under P7, turn an IdP outage into a lockout. The resolution is to separate an **assertion** from a **determination**: the platform stores what an IdP said and when, never its own conclusion that a user is eligible. The conclusion is computed at every check from fresh assertions and the current mappings, and an assertion past its maximum age counts as absent.

## Decision

### Rules

| # | Rule |
| --- | --- |
| M-1 | **Map, never pass through.** Raw claim values never enter a token, an A2A message, an agent-visible API or any log except `identity_audit`. PPLT-38 reviews check the token-minting paths (`identity.mint_for_user`, `extra_claims` on `mint_user_token` in `sdk/prometheus_api/agent/identity.py`, and ADR-007's agent tokens) for leaks. |
| M-2 | **Store assertions, compute grants.** An assertion is "provider P said identity I had value V for claim C, last at time T" (`idp_assertions`). Derived grants are computed at check time by joining fresh assertions to current mappings, and are never written to the grant tables. |
| M-3 | **Each provider declares a claim profile:** which claims it reads, from where, whether it is for login or linking, whether it is trusted for tags, how its assertions stay fresh, and their maximum age. |
| M-4 | **Mappings are exact.** One provider, one claim, one exact value, one target. No wildcards, prefixes, regular expressions or case folding. A value may have several mappings, but a tag has at most one mapping per provider (PPLT-34 §5.3.2). |
| M-5 | **Four target types:** org membership, group membership, org role and tag eligibility. Project roles come through groups and `project_group_roles`, so one IdP group stands for one project team (PPLT-34 P11). No mapping can produce `is_sys_admin`. |
| M-6 | **Only the org's own IdP maps into the org.** Membership, group and role mappings in org O must name O's `oidc_provider_id`. A linked IdP feeds tag eligibility only. |
| M-7 | **Tags declare where eligibility comes from.** An `idp` tag (EC, CUI, proprietary) counts only through a fresh, mapped assertion, can't be granted directly, and isn't covered by `sensitivity_tag.bypass`. A `platform` tag (an org's own team tags) also accepts direct grants. Every tag mapping needs a provider with `trusted_for_tags = true`. |
| M-8 | **Stale means absent.** An assertion counts only while `now − last_asserted_at ≤ max_assertion_age_seconds` and its provider is enabled. A tag-trusted provider can't use `login_only`. |
| M-9 | **A sync replaces the whole value set.** Each login, link, re-check or SCIM push replaces the identity's stored values for each configured claim in one transaction, serialized by a row lock on `user_identities`, and the later one wins. A missing claim is an empty set. A definitive refusal (`invalid_grant`, disabled account) deletes the identity's assertions. A transient failure deletes nothing, and the values age out. |
| M-10 | **Linking is explicit.** A linked identity is created only while the user is signed in, through an authorization-code flow with PKCE, never by matching an email. Unlinking deletes the identity, its assertions and its stored tokens. |
| M-11 | **Grants only add up.** Effective authority is the union of direct and derived grants. There are no deny mappings. Admins can't edit derived grants, and a sync never touches direct grants. |
| M-12 | **Every effective grant says why.** Each effective row carries its source (`direct`, or the mapping and assertion), so a decision can name its reason, for example "member of `thermal` through inl-okta group `prom-thermal-team`, asserted at 09:12". |
| M-13 | **Mapping changes take effect at once,** at each affected user's next PDP check, with no re-login or batch job. Every mapping and profile change is audited. |

### Claim profile on `oidc_providers`

| Column | Values | Meaning |
| --- | --- | --- |
| `usage` | `login`, `linked`, `both` | `login` providers appear on the sign-in page and back orgs; `linked` ones appear only in Connected accounts |
| `claim_paths` | list, for example `["groups"]` or `["realm_access.roles"]` | Claims stored as assertions. A dotted path reads a nested claim. Non-string values are ignored and logged without the value. An empty list means no claims are stored and no mapping can match |
| `use_userinfo` | boolean, default `false` | Read claims from userinfo instead of the ID token |
| `trusted_for_tags` | boolean, default `false` | Whether tag mappings may use this provider. `false` makes it authentication-only (ADR-007 Q-3). Setting `true` needs the classification authority's approval, and the API requires an `approval_ref`, which is stored on the `identity_audit` row |
| `freshness_mode` | `login_only`, `refresh_recheck`, `scim` | How assertions are refreshed ("Freshness") |
| `recheck_interval_seconds` | integer | `refresh_recheck` only |
| `max_assertion_age_seconds` | integer, required | Age past which assertions stop counting (M-8) |

`users.role` and `oidc_providers.default_role` become legacy. Login no longer assigns a role, and platform administration comes from `users.is_sys_admin`, which only a sys admin can set.

### New and changed tables

Extending [`database_schema.dbml`](../design/database_schema.dbml):

```dbml
Table user_identities {
  // existing (MVP, not yet built): id, user_id, oidc_provider_id, subject, created_at
  linked_at timestamptz            // null for the identity created at first login
  last_synced_at timestamptz       // last assertion event that succeeded, for the status UI
  last_sync_error text             // last failure, for example "refresh_token revoked"; never a token value
}

Table idp_assertions {
  user_identity_id uuid [not null]  // FK user_identities.id ON DELETE CASCADE
  claim text [not null]             // one entry of the provider's claim_paths
  value text [not null]             // the exact value the IdP sent
  first_asserted_at timestamptz [not null]
  last_asserted_at timestamptz [not null]
  indexes {
    (user_identity_id, claim, value) [pk]
    (claim, value)                  // for the mapping join and the admin preview
  }
}

Table idp_claim_mappings {
  id uuid [pk]
  oidc_provider_id uuid [not null]  // FK oidc_providers.id
  claim text [not null]
  value text [not null]
  target_type text [not null]       // organization_member | group | organization_role | sensitivity_tag
  organization_id uuid [not null]   // every target lives in an org
  group_id uuid                     // set only for target_type = group; FK groups(id, organization_id)
  role_id uuid                      // set only for target_type = organization_role
  sensitivity_tag_id uuid           // set only for target_type = sensitivity_tag
  created_at timestamptz [not null]
  created_by_user_id uuid
  indexes {
    (oidc_provider_id, claim, value, target_type, organization_id, group_id, role_id, sensitivity_tag_id) [unique, note: 'NULLS NOT DISTINCT']
    (sensitivity_tag_id, oidc_provider_id) [unique, note: 'partial: WHERE target_type = sensitivity_tag (M-4)']
  }
  // CHECK: exactly the target column that target_type names is set, and the others are null.
  // Service rules: membership, group and role targets need organizations.oidc_provider_id = oidc_provider_id (M-6);
  // tag targets need oidc_providers.trusted_for_tags (M-7).
}

Table sensitivity_tags {
  // existing (non-MVP) columns, plus:
  eligibility_source text [not null, default: 'platform']  // platform | idp (M-7)
}
```

`NULLS NOT DISTINCT` needs Postgres 15 or later (`admin-db` runs 18); older servers need a `COALESCE` expression index. The existing grant tables don't change, so a stale assertion can never leave a row behind.

### Effective grants

The PDP reads only these views. "Fresh" means `a.last_asserted_at > now() - p.max_assertion_age_seconds AND p.is_enabled`.

| View | Direct part | Derived part |
| --- | --- | --- |
| `effective_organization_members` | `organization_users` | Fresh assertions matching that org's `organization_member`, `group` or `organization_role` mappings |
| `effective_group_members` | `group_users` | Fresh assertions matching `group` mappings |
| `effective_organization_roles` | `organization_user_roles` | Fresh assertions matching `organization_role` mappings |
| `effective_project_roles` | `project_user_roles` | `project_group_roles` over `effective_group_members`, plus org roles applied to the org's projects |
| `effective_tag_eligibility` | Active, unexpired rows of `sensitivity_tag_user_grants` and `sensitivity_tag_group_grants` (the group grants over `effective_group_members`), `platform` tags only | Fresh assertions matching `sensitivity_tag` mappings |

Each row carries `source` and, for derived rows, `idp_claim_mapping_id` and `last_asserted_at` (M-12). The visibility checks in `rbac.py` move to `effective_organization_members`. A direct grant still needs a direct membership row (the grant tables reference `organization_users`), so the admin UI warns when a direct role gives an IdP-provisioned user access that no longer depends on the IdP.

### Flows

```mermaid
sequenceDiagram
  participant UI as Browser
  participant BE as Backend
  participant FD as Front-door IdP (inl-okta)
  participant LI as Linked IdP (hpc)
  participant V as Vault
  UI->>BE: GET /api/auth/login/inl-okta
  BE-->>UI: redirect (PKCE, nonce)
  UI->>FD: authenticate
  FD-->>BE: code at /api/auth/callback/inl-okta
  BE->>FD: token request (with offline_access if refresh_recheck)
  Note over BE: verify ID token, find user_identities (provider, sub),<br/>read claim_paths (or userinfo), replace idp_assertions,<br/>audit group.sync_delta
  BE->>V: store refresh token (refresh_recheck only)
  BE-->>UI: session cookie (is_sys_admin only, no roles or groups)
  UI->>BE: Connected accounts: link "hpc" (signed in)
  BE-->>UI: redirect (PKCE, nonce, state bound to the session)
  UI->>LI: authenticate
  LI-->>BE: code at the link callback
  Note over BE: verify ID token; (hpc, sub) must not belong to another user;<br/>create user_identities row on the signed-in user (linked_at),<br/>store assertions, audit idp.link_created
  BE->>V: store hpc refresh token
```

**Linking.** The session-bound `state` attaches the identity to the user who started the flow. If `(hpc, sub)` already belongs to another user, the link is refused and audited. One linked identity and its refresh token serve both this ADR and the Credential Plane's `idp_derived` mode. The token follows [Plane 1 token retention](../design/credential-plane.md#plane-1-token-retention-for-idp_derived) at `secret/data/idp/<provider_id>/{sub}` (`sub` is the platform user ID, ADR-007 J-9), and never goes into a cookie, token, Valkey or log.

**Re-check.** For a `refresh_recheck` provider, a backend job refreshes each identity's token every `recheck_interval_seconds` and replaces its assertions (M-9). A definitive refusal also deletes the stored token and sets `last_sync_error`, so Connected accounts asks the user to link again.

**Decision.** At every PEP (ADR-007 §9.1), the PDP reads the effective views. A user may see and invoke an agent only if a role in the project grants `agent.invoke` and their effective tag eligibility holds every tag on the agent's card that applies there. A run's `tag_ceiling` comes from `effective_tag_eligibility`, and each refresh drops tags no longer in it (ADR-007 §6 step 7).

### Freshness (ADR-007 Q-2)

| Mode | Refreshed by | Proposed `max_assertion_age_seconds` | Tags |
| --- | --- | --- | --- |
| `login_only` | Each login or re-link | `BACKEND_TOKEN_TTL_SECONDS` (86400 s today), read from that setting so it tracks the session length | No |
| `refresh_recheck` | The re-check job, every `recheck_interval_seconds` (proposed 900 s), using the stored refresh token | 3600 s, so an outage or repeated failures longer than an hour deny | Yes |
| `scim` | SCIM 2.0 pushes, plus a daily full reconcile | 93600 s (26 h); it only bounds missed pushes | Yes |

These are per-provider defaults for the approver and classification authority, changeable without amending this ADR. `login_only` needs no stored token or job, so it ships first, but a user removed from a group keeps the derived access until their next login or session end, which is why tags can't use it.

### Who manages mappings

| Mapping | Who may create or delete it | Checked against |
| --- | --- | --- |
| Membership, group or role in org O | A sys admin, or a holder of `idp_mapping.manage` in O (part of `org_admin` once PPLT-489 lands) | The provider is O's IdP (M-6), and the caller holds every permission of a mapped role (PPLT-40) |
| Tag, `platform` tag of org O | As above, plus `sensitivity_tag.manage` in O | The provider is `trusted_for_tags` |
| Tag, `idp` tag | A sys admin only, with an `approval_ref` for the classification authority's approval, stored on the `identity_audit` row | The provider is `trusted_for_tags`, and the tag has no other mapping on it |
| Claim profile, `trusted_for_tags` | A sys admin | — |

The mapping API is new (none of these routes exist yet): `GET`, `POST` and `DELETE /api/oidc-providers/{id}/mappings`, and `POST .../mappings/preview`, which returns the targets a sample claim set would produce. A route names the resource, never a role: each route checks the caller's permissions against the table above, so an org admin who holds `idp_mapping.manage` can use them without being a sys admin. The existing `/api/admin/...` routers gate the whole router on `require_admin` and are not the pattern to follow (route permissions are PPLT-489). The mapping page lists the values seen in `idp_assertions` for that provider and claim, with user counts. Agents can't edit mappings.

### Audit

Events: `idp.mapping_created`, `idp.mapping_deleted`, `idp.profile_changed`, `idp.link_created`, `idp.link_removed`, `idp.recheck_failed`, and `group.sync_delta` (values added and removed, PPLT-34 §8.1). They go to a new append-only admin-db table, `identity_audit` (`ts`, `event`, `actor_user_id`, `user_id`, `oidc_provider_id`, `idp_claim_mapping_id`, `detail` JSON), where the backend role has `INSERT` and `SELECT` only. Like the Credential Plane's `credential_audit`, it is an interim outbox for the ADR-002 Immutable Audit Log. This table is the only place claim values are recorded: logs and HTTP errors name the provider, claim and identity, never a value, and a test per code path asserts that a sentinel group name reaches `identity_audit` and not the logs.

### Worked example

Illustrative only; whether INL's HPC IdP sends groups is Q-7. `inl-okta` is `login`, `login_only`, not tag-trusted. `inl-hpc` is `linked`, `refresh_recheck` (900 s / 3600 s), tag-trusted. Org `INL` uses `inl-okta`, and its tag `ec:bison` is an `idp` tag. Mappings: `inl-okta` `groups` = `prom-users` → member of `INL`; `prom-thermal-team` → group `thermal` (which holds `project_member` on Thermal); `prom-inl-admins` → `org_admin`; `inl-hpc` `groups` = `ec-bison-users` → `ec:bison`.

1. The user signs in with `groups: ["prom-users", "prom-thermal-team"]`. With no admin action, they are an INL member and a `project_member` of Thermal, and see Thermal's untagged agents.
2. They link `inl-hpc`, which says `groups: ["ec-bison-users"]`. They become eligible for `ec:bison`, and `bison-agent`, whose card lists `ec:bison` (the card field is Q-5), appears.
3. HPC removes them from the group. Within 900 s the re-check deletes the assertion, the agent disappears, and the next refresh of a run that needs `ec:bison` is refused. Their Okta-based access is unaffected.
4. If HPC is down instead, `ec:bison` drops out 3600 s after the last good re-check, with no job deleting anything.
5. If Okta removes them from `prom-thermal-team`, it shows at their next login or within 86400 s, because `inl-okta` is `login_only`.

A change takes effect at the next PDP check. For a running run that is the next dispatch or agent-token refresh, at least every 10 minutes (ADR-007 §5.2), and a tool call already running finishes with its token.

### Options considered

- **Pass groups through to agents.** Rejected by PPLT-34 §6 and ADR-007 J-5: every agent would have to interpret every IdP's groups, and would learn more than it needs.
- **Write derived grants into the grant tables** with a `source` column and a sync job (the early PPLT-40 draft). Rejected: a stopped job fails open, a mapping change needs a re-sync of every user, and the primary keys would need `source`. Computing grants makes freshness a filter that fails closed. If the join ever gets slow, the views can become materialized without changing the PEPs.
- **Ask the IdP on every check.** Rejected: a round trip per PEP, many IdPs have no such API, and an IdP outage would lock everyone out.
- **SCIM only.** Rejected as the baseline because many partner and HPC IdPs can't push. It stays available as a mode.
- **Let linked IdPs grant membership and roles.** Rejected: it breaks "members sign in through the org's IdP" and lets one IdP's admins place users in another org.
- **Pattern mappings.** Rejected by PPLT-34 §5.3.2, and only exact matches can be audited from the table alone. The admin API can create per-project mappings in bulk.
- **Store only values some mapping uses.** Rejected: a new mapping would wait for each user's next login, and the admin page couldn't show real values. `claim_paths` already limits what is stored.

## Consequences

### Positive

- Users are provisioned by IdP group at org and project level (PPLT-34 P11), and admins configure mappings instead of adding people one at a time.
- EC and CUI eligibility stays owned upstream. The platform holds only time-limited assertions, so PPLT-34 §5.3.5 and ADR-007 §9.3 both hold.
- An authentication-only IdP is one setting, and a linked IdP such as HPC can decide agent visibility without becoming a login path.
- Every grant names its source, and mapping changes, removals and outages take effect without a batch job, failing closed.

### Negative

- Every PDP check joins assertions, mappings and providers. Any cache must be request-scoped or in Valkey (never a module-level dict, so `BACKEND_WORKERS` > 1 stays correct; [`backend/README.md`](../../backend/README.md), "Multi-worker"), invalidated on writes, and no longer-lived than the shortest maximum age it depends on. A PEP that reads `organization_users` directly would miss derived members.
- `login_only` keeps a removed group's access for up to a session. Shorter windows need `offline_access`, refresh tokens in Vault and a re-check job, none of which exist yet.
- Claim values are IdP-specific (Entra sends group object IDs, Keycloak nests roles), so admins rely on the values-seen list and the preview. An Entra "groups overage" response yields an empty set, which fails closed and must show in `last_sync_error`.
- `user_identities` must be built and `users.provider`, `external_subject` and `role` migrated first, on top of ADR-007's `sub` migration.
- A user given a direct role keeps their direct membership after the IdP removes them, until an admin removes it.

### Follow-on work

A possible build order for PPLT-38:

1. **Identities and the admin flag.** Build `user_identities`, move `users.provider` and `external_subject` to it, and enforce the org's IdP on membership (today `add_member` doesn't check it). Add `users.is_sys_admin` (backfilled from `role == "admin"`) and switch every admin check to it at once: `require_admin` and `is_platform_admin` in `security.py`, and `isPlatformAdmin` (`frontend/src/features/auth/roles.ts`) and the header role display in the frontend. Then retire `users.role`, `default_role`, its `_ROLES` check in `admin_oidc.py`, and its field in `AdminOidcProviders.tsx`.
2. **Assertions at login,** `login_only` only: the profile columns, `idp_assertions`, `group.sync_delta`, and the profile fields on the provider form.
3. **Mappings and effective views,** with the admin API, preview and a mappings section per provider in the frontend. Role targets depend on PPLT-538 and PPLT-489.
4. **Tags:** the sensitivity tables (PPLT-51), `eligibility_source`, tag mappings, and the agent-visibility check, with the agent list showing why an agent is unavailable (PPLT-34 §9.1).
5. **Linked IdPs:** the link flow, per-provider token storage, the re-check job, and the Connected accounts page, built once with the Credential Plane's [Connected accounts](../design/credential-plane.md#connected-accounts).
6. **SCIM,** if an IdP needs it.

Documents to update as each step lands: [Database schema](../design/database_schema.md); [`backend/CONTRACT.md`](../../backend/CONTRACT.md) and `frontend/src/lib/api/types.ts`; [Adding agents](../docs/dev-docs/adding-agents.md) and [`agent-template/TUTORIAL.md`](../../../agent-template/TUTORIAL.md) once Q-5 settles the card field. The [Credential Plane](../design/credential-plane.md) already uses the per-provider Vault path, which is what `secret/data/idp/{sub}` in ADR-007 and [DeepLynx User Credentials](../design/deeplynx-user-auth.md) means. ADR-007 needs no amendment: this ADR supplies the IdP profile §9.3 refers to, and for a linked IdP "log in again" means link again. PPLT-40's IdP mapping item is closed here.

### Open questions

| # | Question | Who decides |
| --- | --- | --- |
| Q-1 | Accept this ADR. | Daniel Schwen |
| Q-2 | The freshness defaults, and whether any tag needs a shorter window than its provider's. | Approver; classification authority for tag-trusted providers |
| Q-3 | Which IdPs are `trusted_for_tags`, and for which tags. | Classification authority (PPLT-34 §9.2) |
| Q-4 | Can a group hold an org-level role (`organization_group_roles`)? Until then, org roles map straight from a claim value. | PPLT-40 owners |
| Q-5 | How an agent card names a tag, since tag names are unique only within an org or project (PPLT-40 Decision 4). It must be its own field (ADR-007's `accepts_tags`), never the card's routing `tags` (`scope:<domain>`, `prometheus:orchestrator`, `capability_cache.get_by_tag`), or a visibility tag would change routing. | PPLT-40 / PPLT-51 owners |
| Q-6 | Must direct grants carry an expiry (PPLT-34 Q-6)? | PPLT-34 owners |
| Q-7 | Spike: does INL's HPC IdP (or the Okta org behind `slurm`'s `idp_derived` mode) send groups in refreshed ID tokens or userinfo, and allow `offline_access`? | PPLT-38 developer |
| Q-8 | Should `org_admin` be mappable from an IdP group, or only granted directly? This ADR allows it, subject to the "only grant what you hold" check. | Approver |
| Q-9 | A sys admin enters `approval_ref` alone. Is that enough, or must the classification authority create the approval in the platform? | Classification authority |

[adr-001]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/34866090
[adr-003]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/34866140
[adr-005]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/43319553
[pplt-34]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/35127425
