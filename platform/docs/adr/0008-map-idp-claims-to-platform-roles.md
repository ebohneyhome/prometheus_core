# ADR-008 IdP Claim Mapping: Platform Roles and Tag Eligibility from Login and Linked IdPs

| | |
| --- | --- |
| **Number** | ADR-008 |
| **Approver** | Daniel Schwen |
| **Jira** | [PPLT-488](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-488). Unblocks [PPLT-38](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-38). Related: [PPLT-4](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-4), [PPLT-34](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-34), [PPLT-40](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-40), [PPLT-51](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-51), [PPLT-489](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-489), [PPLT-538](https://nstinl.atlassian-us-gov-mod.net/browse/PPLT-538) |
| **Resolves** | [ADR-007](0007-design-platform-jwts.md) Q-2 (freshness mechanism and maximum ages, as configuration with proposed defaults) and Q-3 (authentication-only IdPs, as the `trusted_for_tags` setting). PPLT-40's open item "map IdP groups or claims to org roles and tags". The data-model side of [PPLT-34][pplt-34] Q-15 |
| **Related** | [ADR-001][adr-001], [ADR-003][adr-003], [ADR-005][adr-005], [ADR-007](0007-design-platform-jwts.md) (§9), [PPLT-34 Authorization draft][pplt-34] (§5.3, §5.4, §6, §8.1, §9.1, §9.2), [Database schema](../design/database_schema.md), [Credential Plane](../design/credential-plane.md), [DeepLynx User Credentials](../design/deeplynx-user-auth.md), [User Proof Chain](../design/user-proof-chain.md) |

This ADR decides how the platform turns what an identity provider says about a user (groups, roles, other claims) into platform authority: org membership, platform group membership, org roles, and eligibility for sensitivity tags. It covers both the "front door" IdP the user signs in with and secondary IdPs that the user links later, such as an HPC IdP whose groups encode access to export-controlled codes.

Readers: the developer who builds PPLT-38, the owners of ADR-007 and PPLT-34, and the classification authority, which decides which IdPs are trusted for which tags.

## Status

Proposed 2026-12-14. Not built. This ADR changes no code.

## Context

### What the code does today

The OIDC callback ([`backend/app/oidc.py`](../../backend/app/oidc.py) `upsert_user`, called from `GenericOidcProvider.callback` in [`backend/app/security.py`](../../backend/app/security.py)) verifies the ID token and reads only `sub`, `email`, `name`, `preferred_username` and `nonce`. It calls no userinfo endpoint and reads no groups or roles claim. It throws away the upstream access and refresh tokens. A new user gets `users.role` from `oidc_providers.default_role` (`admin` or `user`), and that value is never refreshed on later logins. The session cookie carries `role`, and `require_admin` checks `role == "admin"`.

The RBAC tables exist ([`database_schema.md`](../design/database_schema.md), migration `b45ab8e34eb9`): `organizations` (each with exactly one `oidc_provider_id`), `organization_users`, `groups`, `group_users`, `roles`, `permissions`, `role_permissions`, `organization_user_roles`, `project_user_roles` and `project_group_roles`. Only organizations, members and projects have write paths today ([`backend/app/services/rbac.py`](../../backend/app/services/rbac.py)). Role grants are PPLT-538 and per-org admins are PPLT-489. Project visibility is decided by org membership alone. `user_identities` (one row per user and provider, unique on `(oidc_provider_id, subject)`) is in the MVP schema but not built: the code still keeps `provider` and `external_subject` on `users`. The sensitivity tables (`sensitivity_tags`, `sensitivity_tag_user_grants`, `sensitivity_tag_group_grants`, `classification_levels`) are designed and marked non-MVP. No PDP, no tag check and no Connected accounts view exist yet.

### What earlier decisions already require

- **No pass-through.** PPLT-34 §6 chooses Option B: the platform maps IdP groups to platform roles, and agents never see raw groups. ADR-007 J-5 and §9.2 keep roles, project lists, IdP groups and tag eligibility out of every token, and the PDP decides from platform records at request time.
- **Per-IdP mappings with provenance and freshness.** ADR-007 §9.3 stores mapping results "as platform records with the IdP that asserted it and the time of the last assertion". Each IdP profile declares how its records stay fresh and a maximum age, and a record older than that age is denied. Q-2 (which mechanism, which ages) and Q-3 (authentication-only IdPs) were handed to PPLT-38.
- **Multiple IdPs, never linked by email.** PPLT-34 §5.4: group-to-role mappings are per IdP, so `inl-okta:prom-admins` and `partner-entra:prom-admins` are different groups; accounts are linked only through an explicit, verified step; the data model needs a per-IdP `trusted_for_tags` setting.
- **Tags are compartmented and owned upstream.** PPLT-34 §5.3: eligibility for `ec:<id>` and `cui:<category>` comes from an IdP that is authoritative for that tag, one tag maps to one group or attribute with no wildcards, eligibility for one tag grants nothing for another, and eligibility doesn't mix across IdPs. §5.3.5: the platform doesn't keep its own record of who holds which EC access.
- **Provision in bulk, enforce per person.** PPLT-34 P11 and §9.1: access is granted through IdP groups mapped at org or project level, and direct per-person grants are the exception (Q-6). P7: fail closed.
- **One IdP per org.** PPLT-40, as built: every org has one `oidc_provider_id`. PPLT-40, as designed and not yet built: an org member must sign in through that IdP, and SysAdmin is a `users.is_sys_admin` flag, not a role ([`database_schema.md`](../design/database_schema.md)). Today the only admin signal is `users.role == "admin"`. Roles carry no scope; the table they are granted through sets the scope.

### Two kinds of IdP

The story names two sources of claims, and they differ in what they can be trusted for.

- **The front-door IdP** authenticates the user. It is the org's `oidc_provider_id`, and its claims arrive in the ID token at every login. It is the natural source for org membership, group membership and roles, because the org already trusts it to say who its members are.
- **A linked IdP** doesn't log the user in to Prometheus. The user links it later, usually because the [Credential Plane](../design/credential-plane.md) needs it to derive a service credential (`idp_derived`) or to hold a consent (`oauth_link`). Its groups can still carry real authority. An HPC IdP's `ec-bison-users` group, for example, says the user may run an export-controlled code, which should decide whether the user can see the agent that runs it. Its claims arrive only when the user links it and when the platform refreshes the stored token.

### The tension this ADR resolves

PPLT-34 says the platform keeps no eligibility record of its own and checks eligibility live. ADR-007 §9.3 stores mapping results. PPLT-40 adds admin-made tag grants with expiry. Calling the IdP on every request is not an option: it adds latency to every PDP check, and with P7 an IdP outage would lock every user out. The resolution is the distinction between an **assertion** and a **determination**. The platform stores what an IdP said and when it last said it, and never stores its own conclusion that a user is eligible. The conclusion is computed at every check from fresh assertions and the current mappings. An assertion past its IdP's maximum age counts as absent.

## Decision

### Rules

| # | Rule |
| --- | --- |
| M-1 | **Map, never pass through.** Raw claim values stay in the backend. They never enter a token, an A2A message, an agent-visible API or a log line other than the audit log (`identity_audit`, under "Who manages mappings"; ADR-007 J-5, PPLT-34 §6). Today this holds because the backend's `identity.mint_for_user` takes only a user ID and nothing passes `extra_claims` to the SDK's `mint_user_token` (`sdk/prometheus_api/agent/identity.py`). Those two, and ADR-007's agent-token minting that replaces them, are the places a role, group or tag would leak into a token, so reviews of PPLT-38 check them. |
| M-2 | **Store assertions, compute grants.** An assertion is "provider P said that identity I had value V for claim C, most recently at time T" (`idp_assertions`). Grants that come from assertions are computed when the PDP checks them, by joining fresh assertions to the current mappings. They are never written into `organization_users`, `group_users`, `organization_user_roles` or the tag grant tables. |
| M-3 | **Each provider declares a claim profile:** which claims it reads, whether it calls userinfo, whether it is used for login, linking or both, whether it is trusted for tags, how its assertions stay fresh, and their maximum age (new `oidc_providers` columns). |
| M-4 | **Mappings are exact.** A mapping row matches one provider, one claim and one exact value, and points at one target. Claim values are opaque strings: no wildcards, prefixes, regular expressions or case folding. One value may have several mapping rows (a group can make a user an org member and a group member). A tag has at most one mapping per provider (PPLT-34 §5.3.2), so "who is eligible for `ec:bison` through the HPC IdP" always has a single answer. |
| M-5 | **Four target types:** org membership, platform group membership, org role, and sensitivity tag eligibility. Project roles come through groups, by way of `project_group_roles`, so one IdP group stands for one project team (PPLT-34 P11). No mapping can produce `is_sys_admin`. |
| M-6 | **Only the org's own IdP maps into the org.** Membership, group and role mappings in org O must name O's `oidc_provider_id`. A linked IdP can feed tag eligibility only. This keeps PPLT-40's rule that an org member signs in through the org's IdP. |
| M-7 | **Tags declare where eligibility comes from.** A tag with `eligibility_source = idp` (EC, CUI and proprietary tags) counts only through a fresh assertion that matches that tag's mapping on a provider with `trusted_for_tags = true`. It can't be granted directly, and the `sensitivity_tag.bypass` permission never covers it. A tag with `eligibility_source = platform` (team tags an org defines itself) accepts direct grants as well as mappings. Every tag mapping, of either kind, requires a provider with `trusted_for_tags = true`. |
| M-8 | **Stale means absent.** An assertion counts only while `now − last_asserted_at ≤ max_assertion_age_seconds` of its provider, and only while the provider is enabled. This is ADR-007 §9.3's rule, and the defaults are under "Freshness". A provider that is trusted for tags can't use `login_only`. |
| M-9 | **A sync replaces the whole value set.** Each assertion event (a login, a link, a re-check or a SCIM push) replaces the stored values of each configured claim for that identity, in one transaction per identity, so a check never sees a half-written set. Two events for the same identity (a login during a re-check) are serialized with a row lock on the `user_identities` row, and the later one wins. A value the IdP no longer sends is deleted, and a configured claim missing from the response counts as an empty set. A definitive refusal from the IdP (`invalid_grant`, or a disabled account) deletes all of that identity's assertions at once. A transient failure deletes nothing, and the values age out under M-8. |
| M-10 | **Linking is explicit.** A linked identity is created only while the user is signed in, through an authorization-code flow with PKCE against that provider, and never by matching an email (PPLT-34 §5.4). Unlinking deletes the identity, its assertions and its stored upstream tokens. |
| M-11 | **Grants only add up.** Effective authority is the union of direct grants and grants derived from fresh assertions. There are no deny mappings, and losing access comes from losing an assertion. Admins can't edit derived grants: they change the mapping, or the IdP group changes. A sync never touches direct grants. |
| M-12 | **Every effective grant says why.** The PDP reads effective membership, groups, roles and tags through one set of views. Each row carries its source: `direct`, or the mapping and assertion that produced it. A PDP decision can therefore name the rule that allowed it, for example "member of `thermal` through inl-okta group `prom-thermal-team`, asserted at 09:12". |
| M-13 | **Mapping changes take effect at once.** Because grants are computed, adding or removing a mapping changes every affected user's access at their next PDP check, with no re-login and no batch job. Every change to a mapping or a claim profile is audited. |

### Claim profile on `oidc_providers`

| Column | Values | Meaning |
| --- | --- | --- |
| `usage` | `login`, `linked`, `both` | `login` providers appear on the sign-in page and back orgs. `linked` providers appear only in Connected accounts. `both` allows either |
| `claim_paths` | List of strings, for example `["groups"]` or `["realm_access.roles"]` | The claims stored as assertions. A dotted path reads a nested claim. A value that isn't a string or a list of strings is ignored and logged with the provider and the claim name only, never the value. An empty list means no claims are stored and no mapping can match |
| `use_userinfo` | boolean, default `false` | Read the claims from the userinfo endpoint instead of the ID token, for IdPs that leave groups out of the ID token or out of refreshed ID tokens |
| `trusted_for_tags` | boolean, default `false` | Whether tag mappings may use this provider (M-7). `false` makes it authentication-only, which is ADR-007 Q-3 and PPLT-34 Q-15 as configuration. Setting it to `true` needs the classification authority's approval (PPLT-34 §9.2). The API refuses the change without an `approval_ref` (the approval's ticket or record ID), which is stored on the `identity_audit` row |
| `freshness_mode` | `login_only`, `refresh_recheck`, `scim` | How assertions are refreshed ("Freshness" below) |
| `recheck_interval_seconds` | integer | `refresh_recheck` only: how often the backend refreshes the stored upstream token and reads the claims again |
| `max_assertion_age_seconds` | integer, required | The age past which this provider's assertions stop counting (M-8) |

`users.role` and `oidc_providers.default_role` become legacy. A login no longer assigns any role from the provider. Authority comes from mappings and direct grants, and platform administration comes from `users.is_sys_admin`, which only a sys admin can set.

### New and changed tables

Shown as DBML, extending [`database_schema.dbml`](../design/database_schema.dbml).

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

`NULLS NOT DISTINCT` needs Postgres 15 or later. `admin-db` is pinned to Postgres 18 in `docker-compose.yml`, and a deployment on an older server needs a unique expression index with `COALESCE` instead.

The existing grant tables don't change. Derived grants live in no table, so their keys never conflict with direct grants and a stale assertion can never leave a row behind.

### Effective grants

The PDP reads these views (or functions with the same results) and nothing else. "Fresh" is short for `a.last_asserted_at > now() - p.max_assertion_age_seconds AND p.is_enabled`, over `idp_assertions a` joined to `user_identities` and `oidc_providers p`.

| View | Direct part | Derived part |
| --- | --- | --- |
| `effective_organization_members` | `organization_users` | Fresh assertions matching `organization_member`, `group` or `organization_role` mappings of that org (a group or role mapping implies membership) |
| `effective_group_members` | `group_users` | Fresh assertions matching `group` mappings |
| `effective_organization_roles` | `organization_user_roles` | Fresh assertions matching `organization_role` mappings |
| `effective_project_roles` | `project_user_roles` | `project_group_roles` over `effective_group_members`, plus org roles applied to every project of the org (PPLT-40) |
| `effective_tag_eligibility` | Active, unexpired rows of `sensitivity_tag_user_grants` and `sensitivity_tag_group_grants` (the group grants over `effective_group_members`), for `platform` tags only | Fresh assertions matching `sensitivity_tag` mappings |

Each row carries `source` (`direct` or `idp`) and, for derived rows, `idp_claim_mapping_id` and `last_asserted_at` (M-12). `member_scope`, `visible_organization` and `visible_project` in `rbac.py` move to `effective_organization_members`, so that a member provisioned by the IdP sees the org's projects.

A direct grant still needs a direct membership row, because the grant tables have foreign keys to `organization_users`. An admin who gives an IdP-provisioned user a direct project role therefore also creates a direct membership for them. Under PPLT-34 Q-6 that should be rare, and the admin UI says that the user now has access that doesn't depend on the IdP.

### Flows

#### Login, and linking a second IdP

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

The link callback attaches the identity to the user who started the flow, which the `state` parameter (bound to that session) proves. If `(hpc, sub)` already belongs to another user, the link is refused and audited, and an admin resolves it. One linked identity serves both this ADR and the Credential Plane: an `idp_derived` service instance that names the provider uses the same identity and the same stored refresh token, and unlinking removes both.

The stored upstream refresh token follows the Credential Plane's [Plane 1 token retention](../design/credential-plane.md#plane-1-token-retention-for-idp_derived) rules, at one path per provider: `secret/data/idp/<provider_id>/{sub}`, where `sub` is the platform user ID (ADR-007 J-9). It never goes into a cookie, a token, Valkey or a log.

#### Re-check, and a decision

A `refresh_recheck` provider has a backend job that, every `recheck_interval_seconds` and for each identity at that provider, refreshes the stored token, reads `claim_paths` from the new ID token (or from userinfo), and replaces the assertions (M-9). An `invalid_grant` or a disabled account deletes the identity's assertions and its stored token, and sets `last_sync_error`, so Connected accounts asks the user to link again. A network error or a 5xx deletes nothing, and the assertions age out after `max_assertion_age_seconds`.

At every PEP (ADR-007 §9.1), the PDP reads the effective views for the user and the org or project in question, and decides. For agent visibility, which is the case in the story, a user may see and invoke an agent only if a role that applies in the project grants `agent.invoke` and the user's effective tag eligibility holds every tag on the agent's card that applies in that org and project (the PPLT-40 tag check). When a run is created, ADR-007's run record takes `tag_ceiling` from `effective_tag_eligibility`. At each refresh, ADR-007 §6 step 7 drops tags that are no longer in it.

### Freshness (ADR-007 Q-2)

| Mode | How assertions are refreshed | Proposed default `max_assertion_age_seconds` | Allowed with `trusted_for_tags` |
| --- | --- | --- | --- |
| `login_only` | Each login (front door) or each re-link (linked IdP) | `BACKEND_TOKEN_TTL_SECONDS` (86400 s today, `backend/app/config.py`), so assertions last as long as the session they came with. The default is read from that setting, not copied, so a change to the session length moves it too | No |
| `refresh_recheck` | The re-check job, every `recheck_interval_seconds` (proposed 900 s), using the stored refresh token | 3600 s, so a few failed re-checks in a row deny, and an IdP outage longer than an hour denies | Yes |
| `scim` | The IdP pushes user and group changes to a SCIM 2.0 endpoint, and the backend reconciles everything at least once a day | 93600 s (26 h: one daily reconcile plus margin). Removals arrive by push, so the age only bounds missed pushes | Yes |

The values are proposals for the approver and, for tag-trusted providers, the classification authority. They are per-provider configuration, so a deployment changes them without amending this ADR. `login_only` is what the code can support first, because it needs no stored token and no job. Its cost is that a user removed from an IdP group keeps the derived access until their next login or until the session ends. For that reason it is not allowed for tags.

### Who manages mappings

| Mapping | Who may create or delete it | Checked against |
| --- | --- | --- |
| Membership, group or role mapping in org O | A sys admin, or a holder of `idp_mapping.manage` in O (part of `org_admin` once PPLT-489 lands) | The provider is O's `oidc_provider_id` (M-6). The caller holds every permission of a role they map (PPLT-40: you can only grant roles whose permissions you hold) |
| Tag mapping for a `platform` tag of org O | As above, plus `sensitivity_tag.manage` in O | The provider has `trusted_for_tags` |
| Tag mapping for an `idp` tag | A sys admin only. The API refuses the request without an `approval_ref` naming the classification authority's approval, which is stored on the `identity_audit` row | The provider has `trusted_for_tags`, and the tag has no other mapping on that provider |
| A provider's claim profile, `trusted_for_tags` | A sys admin | — |

The admin API is new (none of these routes exist yet) and sits next to the provider routes ([`routers/admin_oidc.py`](../../backend/app/routers/admin_oidc.py)): `GET`, `POST` and `DELETE /api/admin/oidc-providers/{id}/mappings`, and `POST /api/admin/oidc-providers/{id}/mappings/preview`, which takes a sample claim set and returns the targets it would produce without storing anything. To help admins find real claim values, the mapping page lists the values seen in `idp_assertions` for that provider and claim, with a count of users. Mappings are edited only through this API, never through agents.

Audit events: `idp.mapping_created`, `idp.mapping_deleted`, `idp.profile_changed`, `idp.link_created`, `idp.link_removed`, `idp.recheck_failed`, and `group.sync_delta` (PPLT-34 §8.1), which records the values added and removed for an identity. Claim values are recorded only in the audit log, which is where an EC eligibility change has to be traceable.

No audit log exists in the backend yet. These events go to a new append-only admin-db table, `identity_audit` (`ts`, `event`, `actor_user_id`, `user_id`, `oidc_provider_id`, `idp_claim_mapping_id`, `detail` as JSON). The backend's database role gets `INSERT` and `SELECT` on it, and no `UPDATE` or `DELETE`. It follows the pattern of the Credential Plane's `credential_audit`, and like that table it is an interim outbox for the ADR-002 Immutable Audit Log: when ADR-002 is built, both forward to it. Claim values never go to the process logger (`logging`, `print`) or to an HTTP error body. Log lines name the provider, the claim and the identity ID, never a value. A test for each new code path checks this by asserting that a sentinel group name appears in `identity_audit` and nowhere in the captured logs.

### Worked example

This example is illustrative. Whether INL's HPC IdP sends groups and issues refresh tokens is a spike (Open questions).

- **Providers.** `inl-okta` has `usage = login`, `claim_paths = ["groups"]`, `login_only`, and `trusted_for_tags = false`. `inl-hpc` has `usage = linked`, `claim_paths = ["groups"]`, `refresh_recheck` every 900 s, a maximum age of 3600 s, and `trusted_for_tags = true`.
- **Org and tag.** Org `INL` uses `inl-okta`. Its tag `ec:bison` has `eligibility_source = idp`.
- **Mappings.**
  - `inl-okta` `groups` = `prom-users` → `organization_member` of `INL`.
  - `inl-okta` `groups` = `prom-thermal-team` → `group` `thermal`, which holds `project_member` on project Thermal through `project_group_roles`.
  - `inl-okta` `groups` = `prom-inl-admins` → `organization_role` `org_admin`.
  - `inl-hpc` `groups` = `ec-bison-users` → `sensitivity_tag` `ec:bison`.

The steps:

1. A user signs in through `inl-okta`, and the ID token says `groups: ["prom-users", "prom-thermal-team"]`. Without any admin action, the user is an INL member, is in `thermal`, and is a `project_member` of Thermal. The agent list in Thermal shows the agents that `project_member` may invoke and that carry no tags.
2. The user links `inl-hpc` in Connected accounts, and its token says `groups: ["ec-bison-users"]`. `effective_tag_eligibility` now contains `ec:bison` through mapping 4, so the `bison-agent`, whose card lists `ec:bison` as a sensitivity tag (the card field is Q-5), becomes visible in Thermal.
3. HPC removes the user from `ec-bison-users`. Within 900 s, the next re-check deletes that assertion. The agent disappears from the list, the next exchange or refresh for a run that needs `ec:bison` is refused (ADR-007 §6 step 7), and the user's org and project access, which comes from `inl-okta`, is unaffected.
4. If the HPC IdP is down instead, the re-checks fail, and `ec:bison` drops out 3600 s after the last successful re-check. The design fails closed without any job deleting anything.
5. If Okta removes the user from `prom-thermal-team`, the change shows at their next login, or at the latest when the 86400 s session-length assertion runs out, because `inl-okta` is `login_only`. Switching `inl-okta` to `refresh_recheck` shortens that.

In every case, a change takes effect at the next PDP check, not in the middle of a call. For a run already in progress, that is the next dispatch or agent-token refresh, which ADR-007 §5.2 makes a check point and which happens at least every 10 minutes. A tool call already running finishes with the token it has.

### Options considered

**Pass IdP groups through to agents.** Rejected by PPLT-34 §6: every agent would have to understand every IdP's group names and interpret EC groups correctly, and agents would learn more than they need. ADR-007 J-5 rules out the groups in tokens as well.

**Write derived grants into the existing grant tables,** with a `source = idp` column and a sync that adds and removes rows, as the PPLT-40 early draft (`user_roles.source = idp_sync`) did. Rejected for three reasons. A stale row keeps granting until a job removes it, so a stopped job fails open. A mapping change needs every affected user re-synced. And the existing primary keys (for example `group_users`) would have to include `source` so that a direct and a derived grant could coexist. Computing derived grants makes freshness a filter, so it fails closed, and makes mapping changes take effect at once. The cost is a join on every PDP check, which the `(claim, value)` index and request-scoped caching keep small at this platform's scale. If it ever isn't, the views can become materialized views refreshed on assertion and mapping writes, without changing the PEPs.

**Ask the IdP on every check.** Rejected: it adds an IdP round trip to every PEP, and many IdPs have no API for it. Under P7, an IdP outage would also become a platform outage for everyone, rather than for one IdP's assertions after their maximum age.

**SCIM only.** Rejected as the baseline. It gives the fastest removals, but many IdPs, and especially partner and HPC IdPs, can't push to the platform. It stays available as a `freshness_mode` for IdPs that can.

**Let linked IdPs grant org membership and roles.** Rejected, because it would break PPLT-40's rule that an org member signs in through the org's IdP, and would let a second org's IdP administrators place users in another org. A linked IdP's authority is the thing it owns upstream, such as EC eligibility for its codes, and that is what tags model.

**Pattern mappings** (prefixes such as `prom-proj-*`, or regular expressions). Rejected: PPLT-34 §5.3.2 rules out one group granting a family of tags, and an exact match is the only form an auditor can check from the mapping table alone. Deployments with many projects create one mapping per project group, which the admin API can do in bulk.

**Store only the claim values that some mapping uses.** Considered, because it stores less about the user. Rejected because a new mapping would then only take effect at each user's next login or re-check, and the admin page couldn't show real values. Storage is limited to the configured `claim_paths`, so a provider that sends a large or sensitive claim the platform doesn't need is configured not to store it.

## Consequences

### Positive

- Users are provisioned by their IdP groups at org and project level, as PPLT-34 P11 asks, and admins configure mappings instead of adding people one at a time.
- EC and CUI eligibility stays owned upstream. The platform holds only time-limited assertions, which age out by themselves, so PPLT-34 §5.3.5 and ADR-007 §9.3 both hold.
- An authentication-only IdP is one setting (`trusted_for_tags = false`), so the answer to Q-3 and Q-15 is configuration, as PPLT-34 asked.
- A secondary IdP's authority, such as the HPC example, can decide agent visibility without becoming a login path and without touching org membership.
- Every effective grant names its source, so the PDP can explain a decision and an auditor can trace one from the mapping table and the audit log.
- Mapping changes, IdP removals and IdP outages all take effect without a batch job, and the outage case fails closed.

### Negative

- Every PDP check joins assertions, mappings and providers. Caching is needed, and it must be request-scoped or kept in Valkey, never a module-level dict, so `BACKEND_WORKERS` > 1 stays correct ([`backend/README.md`](../../backend/README.md), "Multi-worker"). A Valkey cache is invalidated on every assertion and mapping write, and an entry lives no longer than the shortest `max_assertion_age_seconds` it depends on. The views also have to be written once and used everywhere: a PEP that reads `organization_users` directly would miss derived members.
- `login_only` providers keep a removed group's access for up to a session length. Shorter windows need `refresh_recheck`, which means requesting `offline_access`, storing a refresh token per identity in Vault, and running a re-check job, none of which exist today.
- Claim values are opaque and IdP-specific. Entra sends group object IDs, and Keycloak nests roles under `realm_access`. Admins need the "values seen" list and the preview to write mappings correctly. An IdP that truncates large group lists (the Entra "groups overage" claim) produces an empty set under M-9: access fails closed, and `last_sync_error` has to make it visible.
- `user_identities` has to be built, and `users.provider`, `users.external_subject` and `users.role` migrated, before any of this works. This adds to ADR-007's `sub` migration.
- A user with direct grants needs a direct membership row, so an IdP-provisioned user who is also given a direct role keeps their membership after the IdP removes them, until an admin removes it. The admin UI has to show that.

### Follow-on work

A possible build order for PPLT-38:

1. **Identities and the admin flag.** Build `user_identities`, move `provider` and `external_subject` to it, and enforce the org's IdP on membership (today `add_member` doesn't check it). Add `users.is_sys_admin`, backfilled from `role == "admin"`, and move every admin check to it in one change: `require_admin` and `is_platform_admin` in `security.py`, and `isPlatformAdmin` (`frontend/src/features/auth/roles.ts`) and the header's role display in the frontend. Until then `users.role` stays the admin signal. Then retire `users.role`, `oidc_providers.default_role`, its `_ROLES` validation in `admin_oidc.py`, and the "Default role for new accounts" field in `AdminOidcProviders.tsx`, so no admin is left thinking a provider still assigns authority.
2. **Assertions at login.** The claim profile columns, `idp_assertions`, capture of `claim_paths` at login, and `group.sync_delta`, with `login_only` only. In the frontend, the claim profile fields on the provider form in `AdminOidcProviders.tsx` and in `lib/api/types.ts`.
3. **Mappings and effective views.** Membership, group and org role mappings, the effective views, moving `rbac.py` visibility to them, and the admin API with preview. This depends on PPLT-538's role grants and PPLT-489's org admins for the role targets. In the frontend, a mappings section per provider: the mapping list with each mapping's target, the "values seen" list, the preview, and a way to add and delete mappings.
4. **Tags.** Build the sensitivity tables (non-MVP today, PPLT-51), `eligibility_source`, tag mappings, and the agent-visibility check. In the frontend, the agent list shows an agent that is unavailable because of a missing tag as unavailable, with that reason (PPLT-34 §9.1).
5. **Linked IdPs.** The Connected accounts link flow, refresh token storage per provider, and the `refresh_recheck` job, shared with the Credential Plane's `idp_derived` mode. In the frontend, the Connected accounts page, which doesn't exist yet: each linked IdP with its `last_synced_at`, a "link again" prompt when `last_sync_error` is set, and unlink. It is the same page the Credential Plane's [Connected accounts](../design/credential-plane.md#connected-accounts) design describes, so the two are built as one.
6. **SCIM,** if an IdP that needs it appears.

Documents to update:

- [Database schema](../design/database_schema.md) gets the new tables and columns when they are built.
- [`backend/CONTRACT.md`](../../backend/CONTRACT.md) and `frontend/src/lib/api/types.ts` get the mapping, preview, claim profile and Connected accounts routes as each step adds them.
- The [Credential Plane](../design/credential-plane.md) Plane 1 retention section already uses the per-provider Vault path and says that a linked identity's stored token is shared with this ADR. ADR-007's token inventory and [DeepLynx User Credentials](../design/deeplynx-user-auth.md) still show `secret/data/idp/{sub}`, which that section defines as meaning the per-provider path.
- [Adding agents](../docs/dev-docs/adding-agents.md) and [`agent-template/TUTORIAL.md`](../../../agent-template/TUTORIAL.md) say how an agent declares its sensitivity tags, once Q-5 decides the card field, in the same change as step 4.
- PPLT-40's open item on IdP mapping is closed here.
- ADR-007 needs no amendment. This ADR supplies the "IdP profile" and freshness rule that §9.3 refers to. For linked IdPs, "the user has to log in again" in §9.3 means linking that IdP again.

### Open questions

| # | Question | Who decides |
| --- | --- | --- |
| Q-1 | Accept this ADR. | Daniel Schwen |
| Q-2 | The freshness defaults (900 s re-check, 3600 s and 86400 s maximum ages), and whether any tag needs a shorter window than its provider's. | Approver, and the classification authority for tag-trusted providers |
| Q-3 | Which IdPs are `trusted_for_tags`, and for which tags. | Classification authority (PPLT-34 §9.2) |
| Q-4 | Can a group hold an org-level role (`organization_group_roles`)? Until it can, the org-role target maps straight from a claim value to the role. | PPLT-40 owners |
| Q-5 | How an agent card names a tag, given that tag names are unique only within an org or project (PPLT-40 Decision 4). This ADR's agent-visibility check depends on it. One constraint for the answer: sensitivity tags go in their own card field (ADR-007 already names `accepts_tags`), never in the card's `tags`, which the orchestrator already uses for routing (`scope:<domain>`, `prometheus:orchestrator`, `capability_cache.get_by_tag`). Otherwise adding `ec:bison` for visibility could also change which calls reach the agent. | PPLT-40 / PPLT-51 owners |
| Q-6 | Must direct grants carry an expiry (PPLT-34 Q-6)? The model allows direct grants; this is policy. | PPLT-34 owners |
| Q-7 | Spike: does INL's HPC IdP (or the Okta org behind `slurm`'s `idp_derived` mode) send a groups claim, include it in refreshed ID tokens or in userinfo, and allow `offline_access`? It joins the Credential Plane spikes. | PPLT-38 developer |
| Q-8 | Should `org_admin` be mappable from an IdP group, or only granted directly, so that an IdP administrator can't make someone an org admin? This ADR allows it, subject to the "only grant what you hold" check. | Approver |
| Q-9 | `approval_ref` makes the classification authority's approval traceable, but a sys admin still enters it alone. Is that enough, or must the approval be a record the classification authority creates in the platform (a second person)? | Classification authority |

[adr-001]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/34866090
[adr-003]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/34866140
[adr-005]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/43319553
[pplt-34]: https://nstinl.atlassian-us-gov-mod.net/wiki/spaces/Prometheus/pages/35127425
