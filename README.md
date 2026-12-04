# LaPlanner

Multi-tenant event and wedding planning app (Angular + Supabase).

## Database

- `supabase/migrations/20261203000000_foundation.sql`: organizations, members, events, guests, invitations and RSVPs, with row level security on every table and the `anon` role locked out.
- `supabase/tests/rls_isolation.test.sql`: pgTAP checks for tenant isolation and roles.

Run locally:

```sh
supabase start
supabase db reset
supabase test db
```
