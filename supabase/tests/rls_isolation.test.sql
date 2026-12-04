-- pgTAP: cross-tenant isolation and role checks for the foundation migration.
-- Run with: supabase test db   (file goes in supabase/tests/)
begin;
create extension if not exists pgtap with schema extensions;
select plan(23);

-- Fixtures (run as the postgres superuser, so RLS does not apply)
--   a: owner of Org A          b: owner of Org B
--   c: Org A member, no event  d: Org A member, viewer on Event A
--   e: former Org A member who created Event E
--   f: admin in both Org A and Org B
insert into auth.users (id, email) values
  ('00000000-0000-0000-0000-00000000000a', 'owner-a@example.com'),
  ('00000000-0000-0000-0000-00000000000b', 'owner-b@example.com'),
  ('00000000-0000-0000-0000-00000000000c', 'member-a@example.com'),
  ('00000000-0000-0000-0000-00000000000d', 'viewer-a@example.com'),
  ('00000000-0000-0000-0000-00000000000e', 'former-a@example.com'),
  ('00000000-0000-0000-0000-00000000000f', 'admin-ab@example.com');

insert into public.organizations (id, name, slug) values
  ('11111111-1111-1111-1111-11111111111a', 'Org A', 'org-a'),
  ('11111111-1111-1111-1111-11111111111b', 'Org B', 'org-b');

insert into public.organization_members (org_id, user_id, role) values
  ('11111111-1111-1111-1111-11111111111a', '00000000-0000-0000-0000-00000000000a', 'owner'),
  ('11111111-1111-1111-1111-11111111111b', '00000000-0000-0000-0000-00000000000b', 'owner'),
  ('11111111-1111-1111-1111-11111111111a', '00000000-0000-0000-0000-00000000000c', 'member'),
  ('11111111-1111-1111-1111-11111111111a', '00000000-0000-0000-0000-00000000000d', 'member'),
  ('11111111-1111-1111-1111-11111111111a', '00000000-0000-0000-0000-00000000000e', 'member'),
  ('11111111-1111-1111-1111-11111111111a', '00000000-0000-0000-0000-00000000000f', 'admin'),
  ('11111111-1111-1111-1111-11111111111b', '00000000-0000-0000-0000-00000000000f', 'admin');

insert into public.events (id, org_id, name, created_by) values
  ('22222222-2222-2222-2222-22222222222a', '11111111-1111-1111-1111-11111111111a', 'Event A', '00000000-0000-0000-0000-00000000000a'),
  ('22222222-2222-2222-2222-22222222222b', '11111111-1111-1111-1111-11111111111b', 'Event B', '00000000-0000-0000-0000-00000000000b'),
  ('22222222-2222-2222-2222-22222222222e', '11111111-1111-1111-1111-11111111111a', 'Event E', '00000000-0000-0000-0000-00000000000e');

-- e leaves Org A after creating Event E (their event_members row stays behind)
delete from public.organization_members
where org_id = '11111111-1111-1111-1111-11111111111a'
  and user_id = '00000000-0000-0000-0000-00000000000e';

insert into public.guests (id, event_id, name) values
  ('33333333-3333-3333-3333-33333333333a', '22222222-2222-2222-2222-22222222222a', 'Guest A'),
  ('33333333-3333-3333-3333-33333333333b', '22222222-2222-2222-2222-22222222222b', 'Guest B');

-- viewer-a is a viewer on Event A; member-a has no event role
insert into public.event_members (event_id, user_id, role) values
  ('22222222-2222-2222-2222-22222222222a', '00000000-0000-0000-0000-00000000000d', 'viewer');

-- ---- Owner of Org A ------------------------------------------------------
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000a', 'role', 'authenticated')::text, true);

select is((select count(*) from public.events where org_id = '11111111-1111-1111-1111-11111111111b'), 0::bigint,
  'Org A owner sees no Org B events');

select is((select count(*) from public.events), 2::bigint,
  'Org A owner sees every Org A event');

select is((select count(*) from public.guests where event_id = '22222222-2222-2222-2222-22222222222b'), 0::bigint,
  'Org A owner cannot read Org B guests');

select throws_ok(
  $$ insert into public.events (org_id, name, created_by)
     values ('11111111-1111-1111-1111-11111111111b', 'Hack', '00000000-0000-0000-0000-00000000000a') $$,
  '42501', null, 'Org A owner cannot create events in Org B');

select is_empty(
  $$ update public.events set name = 'Hacked' where id = '22222222-2222-2222-2222-22222222222b' returning id $$,
  'Org A owner cannot update Org B events');

select throws_ok(
  $$ insert into public.organization_members (org_id, user_id, role)
     values ('11111111-1111-1111-1111-11111111111b', '00000000-0000-0000-0000-00000000000a', 'owner') $$,
  '42501', null, 'Org A owner cannot add themselves to Org B');

select throws_ok(
  $$ update public.organizations set stripe_customer_id = 'cus_fake'
     where id = '11111111-1111-1111-1111-11111111111a' $$,
  '42501', null, 'Clients cannot write billing columns');

select set_config('test.token', public.create_invitation('33333333-3333-3333-3333-33333333333a'), true);

select matches(current_setting('test.token'), '^[0-9a-f]{64}$',
  'create_invitation returns a 64-character raw token');

select is(
  (select count(*) from public.invitations
   where token_hash = encode(extensions.digest(current_setting('test.token'), 'sha256'), 'hex')),
  1::bigint, 'The invitation stores the SHA-256 hash of the token');

select is(
  (select count(*) from public.invitations where token_hash = current_setting('test.token')),
  0::bigint, 'The raw token is not stored');

select throws_ok($$ truncate public.events $$, '42501', null,
  'Clients cannot truncate tables');

select throws_ok(
  $$ delete from public.organization_members
     where org_id = '11111111-1111-1111-1111-11111111111a'
       and user_id = '00000000-0000-0000-0000-00000000000a' $$,
  'P0001', 'an organization must keep at least one owner',
  'The last owner cannot leave the organization');

-- ---- Org member with no event role --------------------------------------
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000c', 'role', 'authenticated')::text, true);

select is((select count(*) from public.events), 0::bigint,
  'Org member without an event role sees no events');

-- ---- Event viewer ---------------------------------------------------------
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000d', 'role', 'authenticated')::text, true);

select is((select count(*) from public.events), 1::bigint,
  'Event viewer sees the event they were added to');

select throws_ok(
  $$ insert into public.guests (event_id, name)
     values ('22222222-2222-2222-2222-22222222222a', 'Sneaky') $$,
  '42501', null, 'Event viewer cannot add guests');

-- ---- Former member ----------------------------------------------------------
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000e', 'role', 'authenticated')::text, true);

select is((select count(*) from public.events), 0::bigint,
  'A removed member no longer sees events they created');

-- ---- Admin in two orgs ----------------------------------------------------
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000f', 'role', 'authenticated')::text, true);

select throws_ok(
  $$ update public.guests set event_id = '22222222-2222-2222-2222-22222222222b'
     where id = '33333333-3333-3333-3333-33333333333a' $$,
  'P0001', 'event_id cannot be changed',
  'A guest cannot be moved to another org''s event');

select throws_ok(
  $$ update public.organization_members set role = 'owner'
     where org_id = '11111111-1111-1111-1111-11111111111a'
       and user_id = '00000000-0000-0000-0000-00000000000c' $$,
  '42501', null, 'An admin cannot promote someone to owner');

-- ---- Owner of Org B -------------------------------------------------------
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000b', 'role', 'authenticated')::text, true);

select is((select count(*) from public.guests), 1::bigint,
  'Org B owner sees only Org B guests');

-- ---- Anonymous ------------------------------------------------------------
reset role;
set local role anon;

select throws_ok($$ select * from public.events $$, '42501', null,
  'anon has no access to events');

select throws_ok(
  $$ select public.create_invitation('33333333-3333-3333-3333-33333333333a') $$,
  '42501', null, 'anon cannot call create_invitation');

-- ---- Org creation is not open to ordinary users ---------------------------
reset role;
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', '00000000-0000-0000-0000-00000000000a', 'role', 'authenticated')::text, true);

select throws_ok(
  $$ select public.create_organization_for('X', 'x', '00000000-0000-0000-0000-00000000000a') $$,
  'P0001', 'not allowed',
  'Ordinary users cannot create organizations');

-- ---- The service role can create an org -----------------------------------
reset role;
set local role service_role;
select set_config('request.jwt.claims',
  json_build_object('role', 'service_role')::text, true);

select lives_ok(
  $$ select public.create_organization_for('Org C', 'org-c', '00000000-0000-0000-0000-00000000000c') $$,
  'The service role can create an organization');

reset role;
select * from finish();
rollback;
