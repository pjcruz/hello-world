-- LaPlanner foundation migration
-- Multi-tenant core: organizations, members, events, guests, invitations, rsvps.
-- Goal: everything locked by default. Tenant isolation is enforced by RLS.
-- Public RSVP pages never touch these tables directly; they go through
-- Edge Functions using the service role.

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------
create type public.org_role as enum ('owner', 'admin', 'member');
create type public.event_role as enum ('owner', 'editor', 'viewer');
create type public.rsvp_response as enum ('yes', 'no', 'maybe');
create type public.invitation_status as enum ('pending', 'sent', 'delivered', 'failed', 'responded');

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------
create table public.organizations (
  id                 uuid primary key default gen_random_uuid(),
  name               text not null check (length(trim(name)) > 0),
  slug               text not null unique check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  plan               text not null default 'free',
  stripe_customer_id text,          -- reserved for the billing phase
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now()
);

create table public.organization_members (
  org_id     uuid not null references public.organizations (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  role       public.org_role not null default 'member',
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);
create index organization_members_user_idx on public.organization_members (user_id);

-- App owner(s). No policies on purpose: only the service role can touch it.
create table public.platform_admins (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.events (
  id          uuid primary key default gen_random_uuid(),
  org_id      uuid not null references public.organizations (id) on delete cascade,
  name        text not null check (length(trim(name)) > 0),
  description text,
  starts_at   timestamptz,
  ends_at     timestamptz,
  time_zone   text not null default 'America/Puerto_Rico', -- IANA name
  location    text,
  status      text not null default 'draft'
              check (status in ('draft', 'published', 'cancelled', 'completed')),
  created_by  uuid references auth.users (id) on delete set null default auth.uid(),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  check (ends_at is null or starts_at is null or ends_at >= starts_at)
);
create index events_org_idx on public.events (org_id);
create index events_org_starts_idx on public.events (org_id, starts_at);
create index events_created_by_idx on public.events (created_by);

-- People who work on an event (have logins). Separate from guests.
create table public.event_members (
  event_id   uuid not null references public.events (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  org_id     uuid not null references public.organizations (id) on delete cascade, -- set by trigger
  role       public.event_role not null default 'viewer',
  created_at timestamptz not null default now(),
  primary key (event_id, user_id)
);
create index event_members_user_idx on public.event_members (user_id);
create index event_members_org_idx on public.event_members (org_id);

create table public.guests (
  id         uuid primary key default gen_random_uuid(),
  org_id     uuid not null references public.organizations (id) on delete cascade, -- set by trigger
  event_id   uuid not null references public.events (id) on delete cascade,
  name       text not null check (length(trim(name)) > 0),
  phone      text,
  email      text,
  notes      text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index guests_event_idx on public.guests (event_id);
create index guests_org_idx on public.guests (org_id);

-- Only a SHA-256 hash of the invite token is stored. The raw token is returned
-- once by create_invitation() and goes into the SMS link. To resend, create a
-- new invitation (the raw token cannot be recovered).
create table public.invitations (
  id                 uuid primary key default gen_random_uuid(),
  org_id             uuid not null references public.organizations (id) on delete cascade, -- set by trigger
  event_id           uuid not null references public.events (id) on delete cascade,        -- set by trigger
  guest_id           uuid not null references public.guests (id) on delete cascade,
  token_hash         text not null unique,
  status             public.invitation_status not null default 'pending',
  channel            text not null default 'sms',
  twilio_message_sid text,
  sent_at            timestamptz,
  responded_at       timestamptz,
  expires_at         timestamptz,
  created_at         timestamptz not null default now()
);
create index invitations_event_idx on public.invitations (event_id);
create index invitations_guest_idx on public.invitations (guest_id);
create index invitations_org_idx on public.invitations (org_id);

create table public.rsvps (
  invitation_id uuid primary key references public.invitations (id) on delete cascade,
  org_id        uuid not null references public.organizations (id) on delete cascade, -- set by trigger
  event_id      uuid not null references public.events (id) on delete cascade,        -- set by trigger
  response      public.rsvp_response not null,
  party_size    int not null default 1 check (party_size between 0 and 20),
  message       text,
  responded_at  timestamptz not null default now()
);
create index rsvps_event_idx on public.rsvps (event_id);
create index rsvps_org_idx on public.rsvps (org_id);

-- ---------------------------------------------------------------------------
-- Helper functions (SECURITY DEFINER so policies never recurse through RLS)
-- ---------------------------------------------------------------------------
create or replace function public.is_platform_admin()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.platform_admins where user_id = auth.uid());
$$;

create or replace function public.is_org_member(p_org uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.organization_members
    where org_id = p_org and user_id = auth.uid()
  );
$$;

create or replace function public.has_org_role(p_org uuid, p_roles public.org_role[])
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.organization_members
    where org_id = p_org and user_id = auth.uid() and role = any (p_roles)
  );
$$;

create or replace function public.event_role_rank(r public.event_role)
returns int
language sql immutable set search_path = ''
as $$
  select case r when 'viewer' then 1 when 'editor' then 2 when 'owner' then 3 end;
$$;

-- Org owners/admins can act on every event in their org.
-- Other org members need an event_members row with at least p_min.
create or replace function public.has_event_access(p_event uuid, p_min public.event_role)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1
    from public.events e
    join public.organization_members om
      on om.org_id = e.org_id and om.user_id = auth.uid()
    where e.id = p_event
      and (
        om.role in ('owner', 'admin')
        or exists (
          select 1 from public.event_members em
          where em.event_id = e.id
            and em.user_id = auth.uid()
            and public.event_role_rank(em.role) >= public.event_role_rank(p_min)
        )
      )
  );
$$;

revoke execute on function public.is_platform_admin() from public, anon;
revoke execute on function public.is_org_member(uuid) from public, anon;
revoke execute on function public.has_org_role(uuid, public.org_role[]) from public, anon;
revoke execute on function public.has_event_access(uuid, public.event_role) from public, anon;
grant execute on function public.is_platform_admin() to authenticated;
grant execute on function public.is_org_member(uuid) to authenticated;
grant execute on function public.has_org_role(uuid, public.org_role[]) to authenticated;
grant execute on function public.has_event_access(uuid, public.event_role) to authenticated;

-- ---------------------------------------------------------------------------
-- Trigger functions
-- ---------------------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger language plpgsql set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- Scope columns (org_id, event_id, guest_id, ...) are fixed after insert.
-- The columns to protect are passed as trigger arguments. Without this, a
-- user with rights in two orgs could move a row to the other org's event
-- while its org_id stayed behind, breaking tenant isolation.
create or replace function public.forbid_scope_change()
returns trigger language plpgsql set search_path = ''
as $$
declare
  v_col text;
  v_new jsonb := to_jsonb(new);
  v_old jsonb := to_jsonb(old);
begin
  foreach v_col in array tg_argv loop
    if v_new -> v_col is distinct from v_old -> v_col then
      raise exception '% cannot be changed', v_col;
    end if;
  end loop;
  return new;
end;
$$;

-- Guests: copy org_id from the parent event so clients can never mismatch it.
create or replace function public.guests_set_org()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  select org_id into new.org_id from public.events where id = new.event_id;
  if new.org_id is null then
    raise exception 'event not found';
  end if;
  return new;
end;
$$;

-- Invitations: derive event_id and org_id from the guest.
create or replace function public.invitations_set_scope()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  select g.event_id, g.org_id into new.event_id, new.org_id
  from public.guests g where g.id = new.guest_id;
  if new.event_id is null then
    raise exception 'guest not found';
  end if;
  return new;
end;
$$;

-- RSVPs: derive event_id and org_id from the invitation.
create or replace function public.rsvps_set_scope()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  select i.event_id, i.org_id into new.event_id, new.org_id
  from public.invitations i where i.id = new.invitation_id;
  if new.event_id is null then
    raise exception 'invitation not found';
  end if;
  return new;
end;
$$;

-- Event members: take org_id from the event and require org membership.
create or replace function public.event_members_validate()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  select org_id into new.org_id from public.events where id = new.event_id;
  if new.org_id is null then
    raise exception 'event not found';
  end if;
  if not exists (
    select 1 from public.organization_members
    where org_id = new.org_id and user_id = new.user_id
  ) then
    raise exception 'user is not a member of this organization';
  end if;
  return new;
end;
$$;

-- The creator of an event becomes its owner.
create or replace function public.events_add_creator()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if new.created_by is not null then
    insert into public.event_members (event_id, user_id, role)
    values (new.id, new.created_by, 'owner')
    on conflict do nothing;
  end if;
  return new;
end;
$$;

-- Never leave an organization without an owner (deleting the org itself is fine).
create or replace function public.org_members_keep_owner()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if old.role = 'owner'
     and (tg_op = 'DELETE' or new.role <> 'owner')
     and exists (select 1 from public.organizations where id = old.org_id)
     and not exists (
       select 1 from public.organization_members
       where org_id = old.org_id and role = 'owner' and user_id <> old.user_id
     )
  then
    raise exception 'an organization must keep at least one owner';
  end if;
  if tg_op = 'DELETE' then
    return old;
  end if;
  return new;
end;
$$;

-- ---------------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------------
create trigger organizations_updated before update on public.organizations
  for each row execute function public.set_updated_at();
create trigger events_updated before update on public.events
  for each row execute function public.set_updated_at();
create trigger guests_updated before update on public.guests
  for each row execute function public.set_updated_at();

create trigger organization_members_scope_immutable before update on public.organization_members
  for each row execute function public.forbid_scope_change('org_id', 'user_id');
create trigger events_scope_immutable before update on public.events
  for each row execute function public.forbid_scope_change('org_id', 'created_by');
create trigger event_members_scope_immutable before update on public.event_members
  for each row execute function public.forbid_scope_change('org_id', 'event_id', 'user_id');
create trigger guests_scope_immutable before update on public.guests
  for each row execute function public.forbid_scope_change('org_id', 'event_id');
create trigger invitations_scope_immutable before update on public.invitations
  for each row execute function public.forbid_scope_change('org_id', 'event_id', 'guest_id');
create trigger rsvps_scope_immutable before update on public.rsvps
  for each row execute function public.forbid_scope_change('org_id', 'event_id', 'invitation_id');

create trigger guests_scope before insert on public.guests
  for each row execute function public.guests_set_org();
create trigger invitations_scope before insert on public.invitations
  for each row execute function public.invitations_set_scope();
create trigger rsvps_scope before insert on public.rsvps
  for each row execute function public.rsvps_set_scope();
create trigger event_members_validate before insert on public.event_members
  for each row execute function public.event_members_validate();
create trigger events_creator_owner after insert on public.events
  for each row execute function public.events_add_creator();
create trigger org_members_keep_owner before update or delete on public.organization_members
  for each row execute function public.org_members_keep_owner();

-- ---------------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------------
alter table public.organizations        enable row level security;
alter table public.organization_members enable row level security;
alter table public.platform_admins      enable row level security;
alter table public.events               enable row level security;
alter table public.event_members        enable row level security;
alter table public.guests               enable row level security;
alter table public.invitations          enable row level security;
alter table public.rsvps                enable row level security;

-- organizations: members can read; only owners/admins can rename.
-- No insert/delete policies: orgs are created with create_organization_for().
create policy organizations_select on public.organizations
  for select to authenticated
  using (public.is_org_member(id) or public.is_platform_admin());

create policy organizations_update on public.organizations
  for update to authenticated
  using (public.has_org_role(id, array['owner', 'admin']::public.org_role[]))
  with check (public.has_org_role(id, array['owner', 'admin']::public.org_role[]));

-- organization_members: teammates are visible; owners/admins manage;
-- only owners can create or remove other owners.
create policy org_members_select on public.organization_members
  for select to authenticated
  using (public.is_org_member(org_id));

create policy org_members_insert on public.organization_members
  for insert to authenticated
  with check (
    public.has_org_role(org_id, array['owner', 'admin']::public.org_role[])
    and (role <> 'owner' or public.has_org_role(org_id, array['owner']::public.org_role[]))
  );

create policy org_members_update on public.organization_members
  for update to authenticated
  using (
    public.has_org_role(org_id, array['owner', 'admin']::public.org_role[])
    and (role <> 'owner' or public.has_org_role(org_id, array['owner']::public.org_role[]))
  )
  with check (
    public.has_org_role(org_id, array['owner', 'admin']::public.org_role[])
    and (role <> 'owner' or public.has_org_role(org_id, array['owner']::public.org_role[]))
  );

create policy org_members_delete on public.organization_members
  for delete to authenticated
  using (
    public.has_org_role(org_id, array['owner', 'admin']::public.org_role[])
    and (role <> 'owner' or public.has_org_role(org_id, array['owner']::public.org_role[]))
  );

-- events
-- The created_by branch lets INSERT ... RETURNING work before the creator's
-- event_members row exists. It is tied to current org membership so someone
-- removed from the org stops seeing the events they created.
create policy events_select on public.events
  for select to authenticated
  using (
    (created_by = (select auth.uid()) and public.is_org_member(org_id))
    or public.has_event_access(id, 'viewer')
  );

create policy events_insert on public.events
  for insert to authenticated
  with check (public.is_org_member(org_id) and created_by = (select auth.uid()));

create policy events_update on public.events
  for update to authenticated
  using (public.has_event_access(id, 'editor'))
  with check (public.has_event_access(id, 'editor'));

create policy events_delete on public.events
  for delete to authenticated
  using (public.has_event_access(id, 'owner'));

-- event_members
create policy event_members_select on public.event_members
  for select to authenticated
  using (public.has_event_access(event_id, 'viewer'));

create policy event_members_insert on public.event_members
  for insert to authenticated
  with check (public.has_event_access(event_id, 'owner'));

create policy event_members_update on public.event_members
  for update to authenticated
  using (public.has_event_access(event_id, 'owner'))
  with check (public.has_event_access(event_id, 'owner'));

create policy event_members_delete on public.event_members
  for delete to authenticated
  using (public.has_event_access(event_id, 'owner'));

-- guests
create policy guests_select on public.guests
  for select to authenticated
  using (public.has_event_access(event_id, 'viewer'));

create policy guests_insert on public.guests
  for insert to authenticated
  with check (public.has_event_access(event_id, 'editor'));

create policy guests_update on public.guests
  for update to authenticated
  using (public.has_event_access(event_id, 'editor'))
  with check (public.has_event_access(event_id, 'editor'));

create policy guests_delete on public.guests
  for delete to authenticated
  using (public.has_event_access(event_id, 'editor'));

-- invitations
create policy invitations_select on public.invitations
  for select to authenticated
  using (public.has_event_access(event_id, 'viewer'));

create policy invitations_insert on public.invitations
  for insert to authenticated
  with check (public.has_event_access(event_id, 'editor'));

create policy invitations_update on public.invitations
  for update to authenticated
  using (public.has_event_access(event_id, 'editor'))
  with check (public.has_event_access(event_id, 'editor'));

create policy invitations_delete on public.invitations
  for delete to authenticated
  using (public.has_event_access(event_id, 'editor'));

-- rsvps (guests write theirs through the service-role Edge Function)
create policy rsvps_select on public.rsvps
  for select to authenticated
  using (public.has_event_access(event_id, 'viewer'));

create policy rsvps_insert on public.rsvps
  for insert to authenticated
  with check (public.has_event_access(event_id, 'editor'));

create policy rsvps_update on public.rsvps
  for update to authenticated
  using (public.has_event_access(event_id, 'editor'))
  with check (public.has_event_access(event_id, 'editor'));

create policy rsvps_delete on public.rsvps
  for delete to authenticated
  using (public.has_event_access(event_id, 'editor'));

-- ---------------------------------------------------------------------------
-- Privileges: the anon role gets nothing; clients can only rename an org.
-- ---------------------------------------------------------------------------
revoke all on all tables in schema public from anon;
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke all on sequences from anon;
alter default privileges in schema public revoke all on functions from anon;

-- Supabase grants ALL to authenticated by default. TRUNCATE skips RLS, so
-- take it away along with the other privileges clients never need.
revoke truncate, references, trigger on all tables in schema public from authenticated;

revoke all on public.platform_admins from authenticated;
revoke insert, update, delete, truncate on public.organizations from authenticated;
grant update (name) on public.organizations to authenticated;

-- ---------------------------------------------------------------------------
-- RPCs
-- ---------------------------------------------------------------------------

-- Creates an invitation and returns the RAW token (shown once). RLS applies:
-- the caller must be an editor of the guest's event.
create or replace function public.create_invitation(
  p_guest_id uuid,
  p_expires_at timestamptz default null
)
returns text
language plpgsql security invoker set search_path = ''
as $$
declare
  v_token text;
begin
  v_token := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.invitations (guest_id, token_hash, expires_at)
  values (p_guest_id, encode(extensions.digest(v_token, 'sha256'), 'hex'), p_expires_at);
  return v_token;
end;
$$;

-- Invite-only onboarding: only the service role or a platform admin can create an org.
create or replace function public.create_organization_for(
  p_name text,
  p_slug text,
  p_owner uuid
)
returns uuid
language plpgsql security definer set search_path = ''
as $$
declare
  v_org uuid;
begin
  if not (coalesce(auth.jwt() ->> 'role', '') = 'service_role' or public.is_platform_admin()) then
    raise exception 'not allowed';
  end if;
  insert into public.organizations (name, slug) values (p_name, p_slug) returning id into v_org;
  insert into public.organization_members (org_id, user_id, role) values (v_org, p_owner, 'owner');
  return v_org;
end;
$$;

revoke execute on function public.create_invitation(uuid, timestamptz) from public, anon;
revoke execute on function public.create_organization_for(text, text, uuid) from public, anon;
grant execute on function public.create_invitation(uuid, timestamptz) to authenticated;
grant execute on function public.create_organization_for(text, text, uuid) to authenticated, service_role;
