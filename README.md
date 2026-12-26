# Locked In

Fitness accountability PWA for exactly two people. Vite + React, Supabase, Vercel.

Visual reference: `design/` (open the HTML in a browser).

## Build plan

1. Schema and RLS policies ← **done**
2. Sign-in and pairing
3. Log with photo upload
4. Dashboard and feed
5. Calendar
6. Profile and themes
7. PWA manifest, icons and offline shell
8. Web push for nudges and new check-ins

## Supabase setup (step 1)

1. Create a Supabase project.
2. Run `supabase/migrations/20261226000000_init.sql`, either by pasting it into
   **SQL Editor** and clicking Run, or with the CLI:
   ```bash
   supabase link --project-ref <your-ref>
   supabase db push
   ```
3. Allow sign-ups for your two email addresses only (SQL Editor):
   ```sql
   insert into private.allowed_signups (email)
   values ('you@example.com'), ('friend@example.com');
   ```
   Any other email gets "Sign-ups are closed".

### What's in the schema

| Table | Who can read | Who can write |
| --- | --- | --- |
| `profiles` | you + partner | you (name, bio, avatar, theme, timezone only) |
| `pairs` | members | members (wager, treat only); created/joined via `create_pair()` / `join_pair(code)` |
| `pair_members` | members | RPCs only, max 2 per pair, 1 pair per person |
| `weekly_goals` | members | `set_weekly_goal(n)` only |
| `checkins` | members | you, into your pair; day set by server; edit note/type; delete today's only |
| `hypes` | members | you, on your partner's check-ins only |
| `replies` | members | you, on check-ins in your pair |
| `nudges` | members | you → partner, once per hour |
| `push_subscriptions` | you | you |
| `private.*` | nobody (not exposed by the API) | triggers/RPCs only |

Storage bucket `photos` is private (jpg/webp, 3 MB max). Paths are
`{user_id}/checkins/{uuid}.jpg` and `{user_id}/avatar/{uuid}.jpg`. You can read
your own and your partner's folder; you can only upload new files to your own.

### Running the policy tests

The tests run on plain Postgres 16 using a small stand-in for Supabase's `auth`
and `storage` schemas (`supabase/tests/supabase_stub.sql`):

```bash
PGHOST=localhost PGUSER=postgres supabase/tests/run.sh
```
