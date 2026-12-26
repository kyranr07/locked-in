-- RLS / security tests. Run with: supabase/tests/run.sh
-- A and B are a pair. C and D are a different pair (the "outsiders").
\set ON_ERROR_STOP 1
\set QUIET 1
set client_min_messages = notice;
\o /dev/null

create schema test;
grant usage on schema test to anon, authenticated, supabase_auth_admin;
create function test.ok(cond boolean, msg text) returns void language plpgsql as $$
begin
  if cond is not true then raise exception 'FAIL: %', msg; end if;
  raise notice 'ok - %', msg;
end $$;
create function test.throws(q text, msg text) returns void language plpgsql as $$
declare failed boolean := false; err text;
begin
  begin execute q; exception when others then failed := true; err := sqlerrm; end;
  if not failed then raise exception 'FAIL (expected an error): %', msg; end if;
  raise notice 'ok - % [%]', msg, err;
end $$;
create function test.n(q text) returns int language plpgsql as $$
declare c int; begin execute q; get diagnostics c = row_count; return c; end $$;
grant execute on all functions in schema test to anon, authenticated, supabase_auth_admin;

\set A '''aaaaaaaa-0000-4000-8000-00000000000a'''
\set B '''bbbbbbbb-0000-4000-8000-00000000000b'''
\set C '''cccccccc-0000-4000-8000-00000000000c'''
\set D '''dddddddd-0000-4000-8000-00000000000d'''
\set X '''eeeeeeee-0000-4000-8000-00000000000e'''

-- ---------------------------------------------------------------- sign-up
insert into private.allowed_signups values ('a@x.com'), ('b@x.com'), ('c@x.com'), ('d@x.com'), ('x@x.com');
set role supabase_auth_admin;
insert into auth.users (id, email, raw_user_meta_data) values
  (:A, 'A@x.com', '{"display_name":"Kyran"}'), (:B, 'b@x.com', '{"display_name":"Friend"}'),
  (:C, 'c@x.com', '{}'), (:D, 'd@x.com', '{}'), (:X, 'x@x.com', '{}');
select test.throws($$insert into auth.users (email) values ('stranger@evil.com')$$, 'sign-up blocked for emails not on the allowlist');
reset role;
select test.ok((select count(*) from public.profiles) = 5, 'profiles auto-created on sign-up');
select test.ok((select display_name from public.profiles where id = :A) = 'Kyran', 'display name copied from sign-up metadata');

-- ---------------------------------------------------------------- anon
set role anon;
select test.throws('select * from public.profiles', 'anon cannot read profiles');
select test.throws('select * from public.checkins', 'anon cannot read checkins');
select test.throws('select public.create_pair()', 'anon cannot create a pair');
select test.ok(test.n($$select 1 from storage.objects$$) = 0, 'anon sees no photos');
reset role;

-- ---------------------------------------------------------------- pairing
set role authenticated;
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select code as code_a, pair_id as pair_a from public.create_pair() \gset
select test.ok(:'code_a' ~ '^[A-HJ-NP-Z2-9]{5}$', 'create_pair returns a 5-character code');
select test.throws(format('select public.join_pair(%L)', :'code_a'), 'cannot join a pair while already in one');
select code as code_a2 from public.create_pair() \gset
select test.ok(:'code_a2' <> :'code_a', 'create_pair while alone gives a fresh code');
\set code_a :code_a2

select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(test.n('select 1 from public.pairs') = 0, 'outsider sees no pairs before pairing');
select test.ok(public.join_pair('ZZZZZ') is null, 'wrong code returns null');

select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
select test.ok(public.join_pair(lower(' ' || :'code_a' || ' ')) = :'pair_a', 'B joins with the code (case and spaces ignored)');

select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(public.join_pair(:'code_a') is null, 'used code no longer works (pair is full)');
select code as code_c, pair_id as pair_c from public.create_pair() \gset
select set_config('request.jwt.claims', json_build_object('sub', :D)::text, false);
select test.ok(public.join_pair(:'code_c') = :'pair_c', 'D joins C (second pair, used as outsiders)');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.throws('select public.create_pair()', 'cannot create a pair once paired');
reset role;
select test.throws(format('insert into public.pair_members (user_id, pair_id) values (%L, %L)', :X, :'pair_a'), 'a third member is rejected even by direct insert');

-- brute force: 10 wrong guesses per hour (attempts must persist)
set role authenticated;
select set_config('request.jwt.claims', json_build_object('sub', :X)::text, false);
select public.join_pair('ZZZZ' || i) from generate_series(2, 9) i;
select public.join_pair('ZZZZA'), public.join_pair('ZZZZB');
select test.throws($$select public.join_pair('ZZZZC')$$, 'code guessing locked after 10 wrong tries');
reset role;
select test.ok((select count(*) from private.join_attempts where user_id = :X) = 10, 'failed attempts are recorded');

-- direct writes that must go through RPCs
set role authenticated;
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.throws(format('insert into public.pair_members (user_id, pair_id) values (%L, %L)', :C, :'pair_a'), 'cannot insert yourself into a pair');
select test.throws(format('insert into public.pairs (created_by) values (%L)', :C), 'cannot insert pairs directly');
select test.throws(format('insert into public.weekly_goals values (%L, %L, current_date, 1)', :'pair_c', :C), 'cannot insert goals directly');
select test.throws('select * from private.allowed_signups', 'allowlist is not readable');

-- ---------------------------------------------------------------- goals
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select test.ok(public.set_weekly_goal(4) = date_trunc('week', current_date)::date, 'first goal applies this week');
select test.throws('select public.set_weekly_goal(8)', 'goal over 7 rejected');
select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
select public.set_weekly_goal(4);
select test.ok(test.n('select 1 from public.weekly_goals') = 2, 'B sees both goals in the pair');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select public.set_weekly_goal(3);
select test.ok(test.n('select 1 from public.weekly_goals') = 1, 'outsider sees only their own pair''s goals');

reset role;
update public.weekly_goals set week_start = week_start - 14 where user_id = :A; -- pretend A started 2 weeks ago
set role authenticated;
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select test.ok(public.set_weekly_goal(3) = date_trunc('week', current_date)::date + 7, 'lowering a goal only applies from next Monday');
select test.ok(public.set_weekly_goal(5) = date_trunc('week', current_date)::date, 'raising a goal applies this week');
select test.ok(test.n(format('select 1 from public.weekly_goals where user_id = %L and week_start > current_date', :A)) = 0, 'raising clears a pending lower goal');
select public.set_weekly_goal(4);

-- ---------------------------------------------------------------- storage
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
\set photo_a '''aaaaaaaa-0000-4000-8000-00000000000a/checkins/0e0e0e0e-0000-4000-8000-000000000001.jpg'''
insert into storage.objects (bucket_id, name) values ('photos', :photo_a);
select test.throws(format('insert into storage.objects (bucket_id, name) values (%L, %L)', 'photos', :B || '/checkins/0e0e0e0e-0000-4000-8000-000000000009.jpg'), 'cannot upload into partner''s folder');
select test.throws(format('insert into storage.objects (bucket_id, name) values (%L, %L)', 'photos', :A || '/checkins/evil.png'), 'cannot upload a non-uuid / non-jpg name');
select test.throws(format('insert into storage.objects (bucket_id, name) values (%L, %L)', 'photos', :A || '/other/0e0e0e0e-0000-4000-8000-000000000002.jpg'), 'cannot upload outside checkins/ and avatar/');
select test.throws(format('insert into storage.objects (bucket_id, name) values (%L, %L)', 'other', :A || '/checkins/0e0e0e0e-0000-4000-8000-000000000003.jpg'), 'cannot upload to another bucket');
select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
select test.ok(test.n('select 1 from storage.objects') = 1, 'partner can see (and so sign URLs for) A''s photo');
select test.ok(test.n('with d as (delete from storage.objects returning 1) select * from d') = 0, 'partner cannot delete A''s photo');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(test.n('select 1 from storage.objects') = 0, 'outsider cannot see A''s photo');
reset role;
select test.ok((select public from storage.buckets where id = 'photos') = false, 'photos bucket is private');

-- ---------------------------------------------------------------- checkins
set role authenticated;
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
insert into public.checkins (pair_id, user_id, day_type, note, photo_path)
values (:'pair_a', :A, 'Chest', 'New bench PR', :photo_a)
returning id as checkin_a, day as day_a \gset
select test.ok(:'day_a'::date = current_date, 'check-in day is set by the server');
select test.throws(format($$insert into public.checkins (pair_id, user_id, day_type, photo_path) values (%L, %L, 'Back', %L)$$, :'pair_a', :A, :photo_a), 'only one check-in per day');
select test.throws(format($$insert into public.checkins (pair_id, user_id, day, day_type, photo_path) values (%L, %L, '2020-01-01', 'Back', %L)$$, :'pair_a', :A, :photo_a), 'cannot backdate a check-in');
select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
select test.throws(format($$insert into public.checkins (pair_id, user_id, day_type, photo_path) values (%L, %L, 'Back', %L)$$, :'pair_a', :B, :B || '/checkins/0e0e0e0e-0000-4000-8000-00000000000f.jpg'), 'check-in requires the photo to be uploaded');
select test.throws(format($$insert into public.checkins (pair_id, user_id, day_type, photo_path) values (%L, %L, 'Back', %L)$$, :'pair_a', :B, :photo_a), 'cannot use someone else''s photo');
select test.throws(format($$insert into public.checkins (pair_id, user_id, day_type, photo_path) values (%L, %L, 'Back', %L)$$, :'pair_a', :A, :photo_a), 'cannot check in as your partner');
select test.ok(test.n('select 1 from public.checkins') = 1, 'partner sees A''s check-in');
select test.ok(test.n(format($$with u as (update public.checkins set note = 'hacked' where id = %L returning 1) select * from u$$, :'checkin_a')) = 0, 'partner cannot edit A''s check-in');
select test.ok(test.n(format($$with d as (delete from public.checkins where id = %L returning 1) select * from d$$, :'checkin_a')) = 0, 'partner cannot delete A''s check-in');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(test.n('select 1 from public.checkins') = 0, 'outsider sees no check-ins');
select test.throws(format($$insert into public.checkins (pair_id, user_id, day_type, photo_path) values (%L, %L, 'Back', %L)$$, :'pair_a', :C, :photo_a), 'outsider cannot post into the pair');
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select test.ok(test.n(format($$with u as (update public.checkins set note = 'Bench PR!' where id = %L returning 1) select * from u$$, :'checkin_a')) = 1, 'A can edit own note');
select test.throws(format($$update public.checkins set day = '2020-01-01' where id = %L$$, :'checkin_a'), 'cannot change the day afterwards');
select test.throws(format($$update public.checkins set user_id = %L where id = %L$$, :B, :'checkin_a'), 'cannot reassign a check-in');

-- ---------------------------------------------------------------- hypes / replies
select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
insert into public.hypes (checkin_id, user_id, pair_id) values (:'checkin_a', :B, :'pair_a');
insert into public.replies (checkin_id, user_id, pair_id, body) values (:'checkin_a', :B, :'pair_a', 'lets gooo');
select test.ok(true, 'partner can hype and reply');
select test.throws(format('insert into public.replies (checkin_id, user_id, pair_id, body) values (%L, %L, %L, %L)', :'checkin_a', :B, :'pair_a', '   '), 'empty reply rejected');
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select test.throws(format('insert into public.hypes (checkin_id, user_id, pair_id) values (%L, %L, %L)', :'checkin_a', :A, :'pair_a'), 'cannot hype your own check-in');
select test.ok(test.n('with d as (delete from public.hypes returning 1) select * from d') = 0, 'cannot remove partner''s hype');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.throws(format('insert into public.hypes (checkin_id, user_id, pair_id) values (%L, %L, %L)', :'checkin_a', :C, :'pair_c'), 'outsider cannot hype (own pair id)');
select test.throws(format('insert into public.hypes (checkin_id, user_id, pair_id) values (%L, %L, %L)', :'checkin_a', :C, :'pair_a'), 'outsider cannot hype (target pair id)');
select test.throws(format('insert into public.replies (checkin_id, user_id, pair_id, body) values (%L, %L, %L, %L)', :'checkin_a', :C, :'pair_c', 'hi'), 'outsider cannot reply');
select test.ok(test.n('select 1 from public.hypes union all select 1 from public.replies') = 0, 'outsider sees no hypes or replies');

-- ---------------------------------------------------------------- nudges
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
insert into public.nudges (pair_id, from_user, to_user) values (:'pair_a', :A, :B);
select test.ok(true, 'A can nudge B');
select test.throws(format('insert into public.nudges (pair_id, from_user, to_user) values (%L, %L, %L)', :'pair_a', :A, :B), 'nudges limited to one per hour');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.throws(format('insert into public.nudges (pair_id, from_user, to_user) values (%L, %L, %L)', :'pair_c', :C, :A), 'outsider cannot nudge A');
select test.throws(format('insert into public.nudges (pair_id, from_user, to_user) values (%L, %L, %L)', :'pair_c', :D, :C), 'cannot nudge pretending to be someone else');

-- ---------------------------------------------------------------- profiles & stakes
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
select test.ok(test.n('select 1 from public.profiles') = 2, 'A sees own and partner profile only');
select test.ok(test.n(format($$with u as (update public.profiles set bio = 'hacked' where id = %L returning 1) select * from u$$, :B)) = 0, 'cannot edit partner profile');
update public.profiles set theme = 'ember', bio = 'locked in', timezone = 'America/New_York' where id = :A;
select test.ok(true, 'can edit own theme, bio, timezone');
select test.throws(format($$update public.profiles set timezone = 'Not/AZone' where id = %L$$, :A), 'invalid timezone rejected');
select test.throws(format($$update public.profiles set id = %L where id = %L$$, :X, :A), 'cannot change profile id');
select test.throws(format($$update public.profiles set avatar_path = %L where id = %L$$, :B || '/avatar/0e0e0e0e-0000-4000-8000-000000000001.jpg', :A), 'avatar must be in your own folder');
update public.pairs set wager = 'Owe 1 coffee', treat = 'Sushi night' where id = :'pair_a';
select test.ok((select wager from public.pairs) = 'Owe 1 coffee', 'members can set the stakes');
select test.throws(format($$update public.pairs set code = 'AAAAA' where id = %L$$, :'pair_a'), 'cannot set a pair code directly');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(test.n('select 1 from public.profiles') = 2, 'outsider sees only their own pair''s profiles');
select test.ok(test.n(format($$with u as (update public.pairs set wager = 'x' where id = %L returning 1) select * from u$$, :'pair_a')) = 0, 'outsider cannot edit stakes');

-- ---------------------------------------------------------------- push subscriptions
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
insert into public.push_subscriptions (endpoint, p256dh, auth) values ('https://push.example/abc', 'k', 'a');
select test.throws(format($$insert into public.push_subscriptions (user_id, endpoint, p256dh, auth) values (%L, 'https://push.example/x', 'k', 'a')$$, :B), 'cannot register a push endpoint for someone else');
select set_config('request.jwt.claims', json_build_object('sub', :B)::text, false);
select test.ok(test.n('select 1 from public.push_subscriptions') = 0, 'partner cannot see your push endpoints');

-- ---------------------------------------------------------------- weekly scoring
select test.ok(test.n('select 1 from public.pair_weeks()') = 2, 'pair_weeks: one row per person for this week');
select test.ok((select days from public.pair_weeks() where user_id = :A) = 1, 'pair_weeks: counts A''s check-in');
select set_config('request.jwt.claims', json_build_object('sub', :C)::text, false);
select test.ok(test.n(format('select 1 from public.pair_weeks() where user_id in (%L, %L)', :A, :B)) = 0, 'outsider gets nothing about A and B from pair_weeks');

-- ---------------------------------------------------------------- delete
select set_config('request.jwt.claims', json_build_object('sub', :A)::text, false);
-- "today" follows your current timezone; A moved to New York above, so move back
update public.profiles set timezone = 'UTC' where id = :A;
select test.ok(test.n(format($$with d as (delete from public.checkins where id = %L returning 1) select * from d$$, :'checkin_a')) = 1, 'A can delete own check-in from today');
reset role;

-- ---------------------------------------------------------------- catalog checks
select test.ok(not exists (
  select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname in ('public', 'private') and c.relkind = 'r' and not c.relrowsecurity
), 'every table in public and private has RLS enabled');
select test.ok(not exists (
  select 1 from information_schema.role_table_grants
  where grantee = 'anon' and table_schema in ('public', 'private')
), 'anon has no table privileges');
select test.ok((select count(*) from pg_publication_tables where pubname = 'supabase_realtime') = 7, 'feed tables are in the realtime publication');

\echo 'ALL TESTS PASSED'
