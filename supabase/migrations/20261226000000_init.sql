-- =============================================================================
-- Locked In: initial schema, row level security and storage
--
-- Model
--   profiles        one row per auth user (name, bio, avatar, theme, timezone)
--   pairs           the shared space for two people (join code, wager, treat)
--   pair_members    who is in which pair (max 2, one pair per user)
--   weekly_goals    goal history, so past weeks are scored against the goal
--                   that applied then (lowering a goal only starts next week)
--   checkins        one per user per local day, with a required photo
--   hypes, replies  reactions to check-ins
--   nudges          "go train" pokes (rate limited), read by web push later
--   push_subscriptions  web push endpoints, owner only
--
-- Weeks run Monday to Sunday in each person's own timezone.
-- =============================================================================

create schema if not exists private;
revoke all on schema private from public;

create type public.theme as enum ('earth', 'blossom', 'ember');

-- -----------------------------------------------------------------------------
-- Sign-up allowlist: only the two emails listed here can create an account.
-- Lives in the "private" schema, which the API does not expose.
-- Add both emails once, from the SQL editor:
--   insert into private.allowed_signups (email) values ('you@x.com'), ('friend@y.com');
-- -----------------------------------------------------------------------------
create table private.allowed_signups (
  email text primary key check (email = lower(email))
);

-- -----------------------------------------------------------------------------
-- Tables
-- -----------------------------------------------------------------------------
create table public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 30),
  bio          text not null default '' check (char_length(bio) <= 160),
  avatar_path  text check (avatar_path ~ ('^' || id::text || '/avatar/[0-9a-f-]{36}\.(jpg|webp)$')),
  theme        public.theme not null default 'earth',
  timezone     text not null default 'UTC',
  created_at   timestamptz not null default now()
);

create table public.pairs (
  id              uuid primary key default gen_random_uuid(),
  -- 5 characters, no I/O/0/1 so it's easy to read out loud
  code            text unique check (code ~ '^[A-HJ-NP-Z2-9]{5}$'),
  code_expires_at timestamptz,
  wager           text not null default '' check (char_length(wager) <= 60),
  treat           text not null default '' check (char_length(treat) <= 60),
  created_by      uuid not null references auth.users (id) on delete cascade,
  created_at      timestamptz not null default now()
);

create table public.pair_members (
  user_id   uuid primary key references auth.users (id) on delete cascade, -- one pair per user
  pair_id   uuid not null references public.pairs (id) on delete cascade,
  joined_at timestamptz not null default now()
);
create index pair_members_pair_id_idx on public.pair_members (pair_id);

create table public.weekly_goals (
  pair_id    uuid not null references public.pairs (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  week_start date not null check (extract(isodow from week_start) = 1),
  goal       smallint not null check (goal between 1 and 7),
  created_at timestamptz not null default now(),
  primary key (pair_id, user_id, week_start)
);

create table public.checkins (
  id         uuid primary key default gen_random_uuid(),
  pair_id    uuid not null references public.pairs (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  day        date not null, -- set by trigger from the user's timezone
  day_type   text not null check (char_length(day_type) between 1 and 24),
  note       text not null default '' check (char_length(note) <= 280),
  photo_path text not null,
  created_at timestamptz not null default now(),
  unique (user_id, day),
  check (photo_path ~ ('^' || user_id::text || '/checkins/[0-9a-f-]{36}\.(jpg|webp)$'))
);
create index checkins_pair_day_idx on public.checkins (pair_id, day desc);

create table public.hypes (
  checkin_id uuid not null references public.checkins (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  pair_id    uuid not null references public.pairs (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (checkin_id, user_id)
);
create index hypes_pair_idx on public.hypes (pair_id);

create table public.replies (
  id         uuid primary key default gen_random_uuid(),
  checkin_id uuid not null references public.checkins (id) on delete cascade,
  user_id    uuid not null references auth.users (id) on delete cascade,
  pair_id    uuid not null references public.pairs (id) on delete cascade,
  body       text not null check (char_length(btrim(body)) between 1 and 280),
  created_at timestamptz not null default now()
);
create index replies_checkin_idx on public.replies (checkin_id, created_at);
create index replies_pair_idx on public.replies (pair_id);

create table public.nudges (
  id         uuid primary key default gen_random_uuid(),
  pair_id    uuid not null references public.pairs (id) on delete cascade,
  from_user  uuid not null references auth.users (id) on delete cascade,
  to_user    uuid not null references auth.users (id) on delete cascade,
  created_at timestamptz not null default now(),
  check (from_user <> to_user)
);
create index nudges_pair_idx on public.nudges (pair_id, created_at desc);

create table public.push_subscriptions (
  id         uuid primary key default gen_random_uuid(),
  user_id    uuid not null default auth.uid() references auth.users (id) on delete cascade,
  endpoint   text not null check (endpoint ~ '^https://' and char_length(endpoint) <= 1000),
  p256dh     text not null check (char_length(p256dh) <= 200),
  auth       text not null check (char_length(auth) <= 100),
  created_at timestamptz not null default now(),
  unique (user_id, endpoint)
);

-- Failed join attempts, for rate limiting code guesses. No API access at all.
create table private.join_attempts (
  user_id      uuid not null,
  attempted_at timestamptz not null default now()
);
create index join_attempts_idx on private.join_attempts (user_id, attempted_at);

-- -----------------------------------------------------------------------------
-- Helpers used by the policies. SECURITY DEFINER so they can read
-- pair_members without recursing into its own RLS policy.
-- -----------------------------------------------------------------------------
create function public.my_pair_id()
returns uuid language sql stable security definer set search_path = '' as $$
  select pair_id from public.pair_members where user_id = auth.uid()
$$;

create function public.partner_id()
returns uuid language sql stable security definer set search_path = '' as $$
  select other.user_id
  from public.pair_members me
  join public.pair_members other
    on other.pair_id = me.pair_id and other.user_id <> me.user_id
  where me.user_id = auth.uid()
$$;

-- The caller's local date, from their profile timezone.
create function public.my_local_date()
returns date language sql stable security definer set search_path = '' as $$
  select (now() at time zone coalesce(
            (select timezone from public.profiles where id = auth.uid()), 'UTC'))::date
$$;

-- -----------------------------------------------------------------------------
-- Triggers
-- -----------------------------------------------------------------------------

-- Reject sign-ups that are not on the allowlist; create the profile row.
create function private.check_signup_allowed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from private.allowed_signups where email = lower(new.email)) then
    raise exception 'Sign-ups are closed' using errcode = '42501';
  end if;
  return new;
end $$;

create trigger before_auth_user_created
  before insert on auth.users
  for each row execute function private.check_signup_allowed();

create function private.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, left(coalesce(new.raw_user_meta_data ->> 'display_name', ''), 30));
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.handle_new_user();

-- Timezone must be a real IANA name (this raises if it is not).
create function private.validate_timezone()
returns trigger language plpgsql set search_path = '' as $$
begin
  perform now() at time zone new.timezone;
  return new;
end $$;

create trigger profiles_validate_timezone
  before insert or update of timezone on public.profiles
  for each row execute function private.validate_timezone();

-- Check-ins: the day is always "today" in the user's timezone (no backdating),
-- and the photo must already be uploaded to their folder.
create function private.prepare_checkin()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  new.day := (now() at time zone coalesce(
                (select timezone from public.profiles where id = new.user_id), 'UTC'))::date;
  new.created_at := now();
  if not exists (
    select 1 from storage.objects
    where bucket_id = 'photos' and name = new.photo_path
  ) then
    raise exception 'Progress pic not found, upload it first' using errcode = '23514';
  end if;
  return new;
end $$;

create trigger checkins_prepare
  before insert on public.checkins
  for each row execute function private.prepare_checkin();

-- Nudges: at most one per hour from each person.
create function private.rate_limit_nudge()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if exists (
    select 1 from public.nudges
    where from_user = new.from_user and created_at > now() - interval '1 hour'
  ) then
    raise exception 'You already nudged in the last hour' using errcode = 'P0001';
  end if;
  new.created_at := now();
  return new;
end $$;

create trigger nudges_rate_limit
  before insert on public.nudges
  for each row execute function private.rate_limit_nudge();

-- Defense in depth: a pair can never have more than two members.
create function private.enforce_pair_size()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  perform 1 from public.pairs where id = new.pair_id for update;
  if (select count(*) from public.pair_members where pair_id = new.pair_id) >= 2 then
    raise exception 'This pair is already full' using errcode = 'P0001';
  end if;
  return new;
end $$;

create trigger pair_members_max_two
  before insert on public.pair_members
  for each row execute function private.enforce_pair_size();

-- -----------------------------------------------------------------------------
-- RPCs (the only way to create/join a pair or set a goal)
-- -----------------------------------------------------------------------------

-- Random 5-character code from a 32-symbol alphabet (256 % 32 = 0, so no bias).
create function private.new_pair_code()
returns text language plpgsql volatile set search_path = '' as $$
declare
  alphabet constant text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  bytes bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
  result text := '';
begin
  -- byte 6 and 8 of a v4 UUID carry version/variant bits, so use bytes 0-4
  for i in 0..4 loop
    result := result || substr(alphabet, (get_byte(bytes, i) % 32) + 1, 1);
  end loop;
  return result;
end $$;

-- Create a pair (or, if you're alone in one, get a fresh code). Code lasts 24h.
create function public.create_pair()
returns table (pair_id uuid, code text, code_expires_at timestamptz)
language plpgsql volatile security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  existing uuid;
  new_code text;
begin
  if uid is null then raise exception 'Not signed in' using errcode = '42501'; end if;

  select m.pair_id into existing from public.pair_members m where m.user_id = uid;
  if existing is not null
     and (select count(*) from public.pair_members m where m.pair_id = existing) >= 2 then
    raise exception 'You are already paired' using errcode = 'P0001';
  end if;

  loop
    new_code := private.new_pair_code();
    exit when not exists (select 1 from public.pairs p where p.code = new_code);
  end loop;

  if existing is null then
    insert into public.pairs (code, code_expires_at, created_by)
    values (new_code, now() + interval '24 hours', uid)
    returning id into existing;
    insert into public.pair_members (user_id, pair_id) values (uid, existing);
  else
    update public.pairs p
    set code = new_code, code_expires_at = now() + interval '24 hours'
    where p.id = existing;
  end if;

  return query
    select p.id, p.code, p.code_expires_at from public.pairs p where p.id = existing;
end $$;

-- Join with a friend's code. Returns the pair id, or null if the code is wrong
-- or expired. 10 wrong guesses per hour, then locked out.
create function public.join_pair(p_code text)
returns uuid
language plpgsql volatile security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  target uuid;
  normalized text := upper(btrim(coalesce(p_code, '')));
begin
  if uid is null then raise exception 'Not signed in' using errcode = '42501'; end if;

  if (select count(*) from private.join_attempts a
      where a.user_id = uid and a.attempted_at > now() - interval '1 hour') >= 10 then
    raise exception 'Too many tries, wait an hour' using errcode = 'P0001';
  end if;

  if exists (select 1 from public.pair_members m where m.user_id = uid) then
    raise exception 'You are already in a pair' using errcode = 'P0001';
  end if;

  select p.id into target
  from public.pairs p
  where p.code = normalized and p.code_expires_at > now()
  for update;

  if target is null then
    -- Return null instead of raising, so this attempt is not rolled back.
    insert into private.join_attempts (user_id) values (uid);
    return null;
  end if;

  insert into public.pair_members (user_id, pair_id) values (uid, target);
  update public.pairs p set code = null, code_expires_at = null where p.id = target;
  return target;
end $$;

-- Set your weekly goal.
--   First week, or raising the goal: applies to this week.
--   Lowering it: applies from next Monday (no dodging this week's wager).
-- Returns the Monday it takes effect.
create function public.set_weekly_goal(p_goal int)
returns date
language plpgsql volatile security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  pid uuid := public.my_pair_id();
  this_monday date := date_trunc('week', public.my_local_date())::date;
  first_week date;
  current_goal int;
  effective date;
begin
  if pid is null then raise exception 'Pair up first' using errcode = 'P0001'; end if;
  if p_goal is null or p_goal not between 1 and 7 then
    raise exception 'Goal must be 1 to 7 days' using errcode = '22023';
  end if;

  select min(g.week_start) into first_week
  from public.weekly_goals g where g.pair_id = pid and g.user_id = uid;

  select g.goal into current_goal
  from public.weekly_goals g
  where g.pair_id = pid and g.user_id = uid and g.week_start <= this_monday
  order by g.week_start desc limit 1;

  if first_week is null or first_week >= this_monday or p_goal >= current_goal then
    effective := this_monday;
    delete from public.weekly_goals g
    where g.pair_id = pid and g.user_id = uid and g.week_start > this_monday;
  else
    effective := this_monday + 7;
  end if;

  insert into public.weekly_goals (pair_id, user_id, week_start, goal)
  values (pid, uid, effective, p_goal)
  on conflict (pair_id, user_id, week_start)
  do update set goal = excluded.goal, created_at = now();

  return effective;
end $$;

-- Every scored week for the pair, per person: goal, days logged, hit or not.
-- Weeks start when both people have a goal. RLS applies (SECURITY INVOKER).
create function public.pair_weeks()
returns table (week_start date, user_id uuid, goal int, days int, hit boolean, complete boolean)
language sql stable security invoker set search_path = '' as $$
  with members as (
    select m.user_id,
           date_trunc('week', (now() at time zone pr.timezone)::date)::date as this_monday,
           (select min(g.week_start) from public.weekly_goals g
             where g.pair_id = m.pair_id and g.user_id = m.user_id) as first_week
    from public.pair_members m
    join public.profiles pr on pr.id = m.user_id
    where m.pair_id = public.my_pair_id()
  ),
  span as (
    select max(first_week) as start_week, max(this_monday) as end_week
    from members having count(*) = 2 and count(first_week) = 2
  ),
  weeks as (
    select gs::date as week_start
    from span, generate_series(span.start_week, span.end_week, interval '7 days') gs
  )
  select w.week_start,
         m.user_id,
         gl.goal,
         coalesce(c.days, 0)::int,
         coalesce(c.days, 0) >= gl.goal,
         w.week_start < m.this_monday
  from weeks w
  cross join members m
  cross join lateral (
    select g.goal::int from public.weekly_goals g
    where g.pair_id = public.my_pair_id() and g.user_id = m.user_id and g.week_start <= w.week_start
    order by g.week_start desc limit 1
  ) gl
  left join lateral (
    select count(*) as days from public.checkins c
    where c.user_id = m.user_id
      and c.day >= w.week_start and c.day < w.week_start + 7
  ) c on true
  where w.week_start <= m.this_monday
  order by w.week_start, m.user_id
$$;

-- -----------------------------------------------------------------------------
-- Privileges. Nothing for anon. Authenticated gets only what each screen needs;
-- column lists stop people editing fields like user_id or day after the fact.
-- -----------------------------------------------------------------------------
revoke all on all tables in schema public from anon, authenticated;
revoke all on all functions in schema public from public, anon, authenticated;
revoke all on all functions in schema private from public, anon, authenticated;

grant select on public.profiles to authenticated;
grant update (display_name, bio, avatar_path, theme, timezone) on public.profiles to authenticated;

grant select on public.pairs to authenticated;
grant update (wager, treat) on public.pairs to authenticated;

grant select on public.pair_members to authenticated;
grant select on public.weekly_goals to authenticated;

grant select, delete on public.checkins to authenticated;
grant insert (pair_id, user_id, day_type, note, photo_path) on public.checkins to authenticated;
grant update (day_type, note) on public.checkins to authenticated;

grant select, delete on public.hypes to authenticated;
grant insert (checkin_id, user_id, pair_id) on public.hypes to authenticated;

grant select, delete on public.replies to authenticated;
grant insert (checkin_id, user_id, pair_id, body) on public.replies to authenticated;

grant select on public.nudges to authenticated;
grant insert (pair_id, from_user, to_user) on public.nudges to authenticated;

grant select, insert, delete on public.push_subscriptions to authenticated;

grant execute on function
  public.my_pair_id(), public.partner_id(), public.my_local_date(),
  public.create_pair(), public.join_pair(text), public.set_weekly_goal(int),
  public.pair_weeks()
to authenticated;

-- -----------------------------------------------------------------------------
-- Row level security
-- -----------------------------------------------------------------------------
alter table public.profiles           enable row level security;
alter table public.pairs              enable row level security;
alter table public.pair_members       enable row level security;
alter table public.weekly_goals       enable row level security;
alter table public.checkins           enable row level security;
alter table public.hypes              enable row level security;
alter table public.replies            enable row level security;
alter table public.nudges             enable row level security;
alter table public.push_subscriptions enable row level security;
alter table private.allowed_signups   enable row level security; -- no policies: no access
alter table private.join_attempts     enable row level security; -- no policies: no access

-- profiles: you and your partner can see each other; you edit only yourself.
create policy "profiles: read self and partner" on public.profiles
  for select to authenticated
  using (id = auth.uid() or id = public.partner_id());

create policy "profiles: update self" on public.profiles
  for update to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

-- pairs: members only. Created/joined via RPC; members can edit the stakes.
create policy "pairs: members read" on public.pairs
  for select to authenticated
  using (id = public.my_pair_id());

create policy "pairs: members update stakes" on public.pairs
  for update to authenticated
  using (id = public.my_pair_id())
  with check (id = public.my_pair_id());

-- pair_members: see who is in your pair. Joining goes through join_pair().
create policy "pair_members: read own pair" on public.pair_members
  for select to authenticated
  using (pair_id = public.my_pair_id());

-- weekly_goals: read both goals. Writes go through set_weekly_goal().
create policy "weekly_goals: read own pair" on public.weekly_goals
  for select to authenticated
  using (pair_id = public.my_pair_id());

-- checkins: both can read; you write only your own, into your own pair.
create policy "checkins: read own pair" on public.checkins
  for select to authenticated
  using (pair_id = public.my_pair_id());

create policy "checkins: insert own" on public.checkins
  for insert to authenticated
  with check (user_id = auth.uid() and pair_id = public.my_pair_id());

create policy "checkins: edit own" on public.checkins
  for update to authenticated
  using (user_id = auth.uid() and pair_id = public.my_pair_id())
  with check (user_id = auth.uid() and pair_id = public.my_pair_id());

create policy "checkins: delete own from today" on public.checkins
  for delete to authenticated
  using (user_id = auth.uid() and day = public.my_local_date());

-- hypes: read in pair; hype your partner's check-ins only; un-hype your own.
create policy "hypes: read own pair" on public.hypes
  for select to authenticated
  using (pair_id = public.my_pair_id());

create policy "hypes: hype partner" on public.hypes
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and pair_id = public.my_pair_id()
    and exists (
      select 1 from public.checkins c
      where c.id = checkin_id and c.pair_id = hypes.pair_id and c.user_id <> auth.uid()
    )
  );

create policy "hypes: remove own" on public.hypes
  for delete to authenticated
  using (user_id = auth.uid());

-- replies: read in pair; reply to any check-in in your pair; delete your own.
create policy "replies: read own pair" on public.replies
  for select to authenticated
  using (pair_id = public.my_pair_id());

create policy "replies: insert own" on public.replies
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and pair_id = public.my_pair_id()
    and exists (
      select 1 from public.checkins c
      where c.id = checkin_id and c.pair_id = replies.pair_id
    )
  );

create policy "replies: delete own" on public.replies
  for delete to authenticated
  using (user_id = auth.uid());

-- nudges: only between the two of you, from you to your partner.
create policy "nudges: read own pair" on public.nudges
  for select to authenticated
  using (pair_id = public.my_pair_id());

create policy "nudges: send to partner" on public.nudges
  for insert to authenticated
  with check (
    from_user = auth.uid()
    and to_user = public.partner_id()
    and pair_id = public.my_pair_id()
  );

-- push_subscriptions: strictly your own. The Edge Function reads them with the
-- service role key, which stays server-side.
create policy "push_subscriptions: own" on public.push_subscriptions
  for all to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

-- -----------------------------------------------------------------------------
-- Storage: private "photos" bucket.
--   {user_id}/checkins/{uuid}.jpg   progress pics
--   {user_id}/avatar/{uuid}.jpg     profile pics
-- Read: your folder and your partner's (signed URLs need this too).
-- Write: your own folder only, new files only (no overwrite), jpg/webp, <= 3 MB.
-- -----------------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', false, 3145728, array['image/jpeg', 'image/webp'])
on conflict (id) do update
  set public = false,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

create policy "photos: read self and partner" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'photos'
    and (storage.foldername(name))[1] in (auth.uid()::text, public.partner_id()::text)
  );

create policy "photos: upload to own folder" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'photos'
    and (storage.foldername(name))[1] = auth.uid()::text
    and name ~ '^[0-9a-f-]{36}/(checkins|avatar)/[0-9a-f-]{36}\.(jpg|webp)$'
  );

create policy "photos: delete own" on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'photos'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

-- -----------------------------------------------------------------------------
-- Realtime for the feed (Realtime respects the RLS policies above).
-- -----------------------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    alter publication supabase_realtime
      add table public.checkins, public.hypes, public.replies, public.nudges,
                public.weekly_goals, public.pairs, public.profiles;
  end if;
end $$;
