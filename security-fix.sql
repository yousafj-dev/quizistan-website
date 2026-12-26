-- ============================================================
-- Pakistan Job Updates — SECURITY FIX (26 Dec 2026 audit)
-- Run ONCE, whole file, in Supabase Dashboard -> SQL Editor -> Run.
-- Safe to run again (idempotent): policies/triggers are dropped and
-- recreated, columns use IF NOT EXISTS.
-- Everything runs in ONE transaction: if any line errors, NOTHING
-- is applied (no half-fixed state). Fix the error and run again.
--
-- What this closes (audit findings 1, 7, 8, 11):
--  1. A normal user making themselves admin (profiles.is_admin /
--     role='admin') on INSERT or UPDATE.
--  2. An employer approving their own job, or editing an approved
--     job's content without re-review. Employer pause/resume of a
--     previously admin-approved job still works (was_approved flag).
--  3. An employer marking their company verified or giving
--     themselves a paid plan (is_verified / plan / plan_expires_at).
--  4. Any logged-in user deleting/replacing another employer's job
--     poster. Posters now: only the owning employer (or admin),
--     images only, max 5 MB (same limit the website already shows).
--  5. Every logged-in user reading every profile incl. phone
--     numbers. Profiles now readable only by: the owner, an admin,
--     or an employer reading a candidate who applied to their job
--     (exactly what the website's screens actually use).
--  6. New tables automatically getting public API grants
--     (default privileges revoked — future tables need explicit
--     grants + RLS policies, on purpose).
--  7. Small extras, same pattern: payments/applications/reports/
--     contact messages cannot be inserted pre-approved/pre-closed;
--     job views/is_featured cannot be inflated by the employer;
--     CV bucket limited to PDF, max 5 MB (matches the website).
--
-- What this does NOT break (checked against website code):
--  - Public reading of approved jobs / verified companies /
--    categories (unchanged policies + grants).
--  - Admin approval flow: admins (is_admin=true) can still set any
--    job status, verify companies, activate plans after payment.
--  - Employer flow: create draft/pending job, edit (goes back to
--    pending_review for re-approval, as the form already does),
--    pause an approved job, resume a paused approved job, close.
--  - Signup profile creation (role candidate/employer, is_admin
--    false — exactly what lib/profile.ts inserts).
--  - Job view counter RPC (security-definer, runs as postgres —
--    the guards trust that caller, see is_trusted_caller below).
--
-- BEFORE RUNNING (optional but recommended): run the PRE-FLIGHT
-- queries at the very bottom of this file first and eyeball who is
-- currently admin / which companies are verified — if an attacker
-- already used these holes, this fix stops new abuse but does not
-- undo existing rows.
-- ============================================================

begin;

-- ------------------------------------------------------------
-- 0. Columns the guards reference (in case a migration was missed)
-- ------------------------------------------------------------
alter table public.jobs      add column if not exists poster_url      text;
alter table public.jobs      add column if not exists contact_info    text;
alter table public.employers add column if not exists plan_expires_at timestamptz;
-- Remembers "an admin approved this job at least once and it has not
-- gone back for re-review since". This is what lets an employer
-- legitimately Resume (paused -> approved) without letting them
-- approve a never-reviewed job (pending -> paused -> approved).
alter table public.jobs add column if not exists was_approved boolean not null default false;
-- Backfill ONLY currently-approved jobs. Currently-paused jobs are
-- deliberately NOT backfilled (a paused job might never have been
-- approved); if a legit paused job cannot Resume after this fix,
-- an admin approves it once from /admin and Resume works again.
update public.jobs set was_approved = true
 where status = 'approved' and was_approved = false;

-- ------------------------------------------------------------
-- 1. Caller helpers
-- ------------------------------------------------------------
-- Trusted = NOT coming through the public API as anon/authenticated:
-- the SQL editor (postgres), the service_role key, and
-- security-definer functions owned by postgres (increment_job_view).
-- Direct API calls always run as 'anon' or 'authenticated', so a
-- normal user can never fake this. IMPORTANT: guard functions below
-- are SECURITY INVOKER (the default) on purpose — if they were
-- SECURITY DEFINER, current_user would always be the owner and
-- every caller would look trusted.
create or replace function public.is_trusted_caller()
returns boolean
language sql
stable
as $$
  select current_user not in ('anon', 'authenticated');
$$;

-- Same is_admin() as before, plus a fixed search_path (definer
-- functions should never resolve names through the caller's path).
create or replace function public.is_admin()
returns boolean
language sql
security definer
stable
set search_path = public, pg_temp
as $$
  select coalesce(
    (select is_admin from public.profiles where id = auth.uid()),
    false
  );
$$;

-- View counter: same behaviour, fixed search_path.
create or replace function public.increment_job_view(jid uuid)
returns void
language sql
security definer
set search_path = public, pg_temp
as $$
  update public.jobs set views = views + 1
   where id = jid and status = 'approved';
$$;

-- ------------------------------------------------------------
-- 2. profiles guard — nobody grants themselves admin
-- ------------------------------------------------------------
create or replace function public.guard_profiles()
returns trigger
language plpgsql
as $$
begin
  if public.is_trusted_caller() or public.is_admin() then
    return new;  -- dashboard / service_role / a real admin
  end if;

  if tg_op = 'INSERT' then
    if new.is_admin or new.role = 'admin' then
      raise exception 'profiles: is_admin/role=admin can only be set by an admin';
    end if;
  else  -- UPDATE
    if new.id is distinct from old.id then
      raise exception 'profiles: id cannot be changed';
    end if;
    if new.is_admin is distinct from old.is_admin then
      raise exception 'profiles: is_admin can only be changed by an admin';
    end if;
    -- candidate <-> employer stays allowed (not a privilege);
    -- becoming or leaving 'admin' does not.
    if (new.role = 'admin') is distinct from (old.role = 'admin') then
      raise exception 'profiles: role=admin can only be set by an admin';
    end if;
  end if;

  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists guard_profiles_trg on public.profiles;
create trigger guard_profiles_trg
  before insert or update on public.profiles
  for each row execute function public.guard_profiles();

-- ------------------------------------------------------------
-- 3. employers guard — verified / paid plan is admin-only
-- ------------------------------------------------------------
create or replace function public.guard_employers()
returns trigger
language plpgsql
as $$
begin
  if public.is_trusted_caller() or public.is_admin() then
    return new;
  end if;

  if tg_op = 'INSERT' then
    if new.is_verified or new.plan <> 'free' or new.plan_expires_at is not null then
      raise exception 'employers: is_verified/plan can only be set by an admin';
    end if;
  else
    if new.owner_id        is distinct from old.owner_id
       or new.is_verified  is distinct from old.is_verified
       or new.plan         is distinct from old.plan
       or new.plan_expires_at is distinct from old.plan_expires_at then
      raise exception 'employers: owner_id/is_verified/plan can only be changed by an admin';
    end if;
  end if;

  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists guard_employers_trg on public.employers;
create trigger guard_employers_trg
  before insert or update on public.employers
  for each row execute function public.guard_employers();

-- ------------------------------------------------------------
-- 4. jobs guard — approval is admin-only; content edits of a live
--    job go back for re-review
-- ------------------------------------------------------------
create or replace function public.guard_jobs()
returns trigger
language plpgsql
as $$
declare
  content_changed boolean;
begin
  if public.is_trusted_caller() or public.is_admin() then
    -- Keep was_approved truthful on admin actions too.
    if new.status = 'approved' then
      new.was_approved := true;
    elsif new.status in ('draft', 'pending_review', 'rejected') then
      new.was_approved := false;
    end if;
    return new;
  end if;

  -- ---- normal employer ----
  if tg_op = 'INSERT' then
    if new.status not in ('draft', 'pending_review') then
      raise exception 'jobs: a new job must start as draft or pending_review';
    end if;
    if new.is_featured or new.views <> 0 or new.was_approved then
      raise exception 'jobs: is_featured/views/was_approved cannot be set by an employer';
    end if;
    return new;
  end if;

  -- UPDATE
  if new.employer_id is distinct from old.employer_id then
    raise exception 'jobs: employer_id cannot be changed';
  end if;
  if new.is_featured is distinct from old.is_featured
     or new.views is distinct from old.views then
    raise exception 'jobs: is_featured/views cannot be changed by an employer';
  end if;
  new.was_approved := old.was_approved;  -- never employer-controlled

  -- Allowed employer status transitions (matches the website UI):
  --   same status | -> draft/pending_review (submit / re-review)
  --   approved -> paused | paused -> approved ONLY if admin-approved
  --   before | anything -> closed.  Never -> rejected/expired.
  if new.status is distinct from old.status then
    if new.status in ('draft', 'pending_review', 'closed') then
      null;  -- always safe: hidden until an admin approves
    elsif old.status = 'approved' and new.status = 'paused' then
      null;
    elsif old.status = 'paused' and new.status = 'approved' and old.was_approved then
      null;  -- Resume of a job an admin had approved
    else
      raise exception 'jobs: employer cannot change status from % to %',
        old.status, new.status;
    end if;
  end if;

  -- Editing the CONTENT of a live (approved/paused) job while
  -- keeping it live would bypass admin review — send it back to
  -- pending_review instead. (The website edit form already does
  -- this; this stops direct-API edits.) Pause/Resume buttons only
  -- change status, so they are unaffected.
  content_changed :=
       new.title            is distinct from old.title
    or new.description      is distinct from old.description
    or new.responsibilities is distinct from old.responsibilities
    or new.requirements     is distinct from old.requirements
    or new.contact_info     is distinct from old.contact_info
    or new.poster_url       is distinct from old.poster_url
    or new.city             is distinct from old.city
    or new.province         is distinct from old.province
    or new.category_slug    is distinct from old.category_slug
    or new.job_type         is distinct from old.job_type
    or new.arrangement      is distinct from old.arrangement
    or new.experience       is distinct from old.experience
    or new.education        is distinct from old.education
    or new.salary_min       is distinct from old.salary_min
    or new.salary_max       is distinct from old.salary_max
    or new.deadline         is distinct from old.deadline;

  if content_changed
     and old.status in ('approved', 'paused')
     and new.status in ('approved', 'paused') then
    new.status := 'pending_review';
  end if;

  -- Going back for review (or to draft) clears the approval memory,
  -- so Resume can never resurrect an unreviewed version.
  if new.status in ('draft', 'pending_review') then
    new.was_approved := false;
  end if;

  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists guard_jobs_trg on public.jobs;
create trigger guard_jobs_trg
  before insert or update on public.jobs
  for each row execute function public.guard_jobs();

-- ------------------------------------------------------------
-- 5. Small insert guards: nothing arrives pre-approved
-- ------------------------------------------------------------
create or replace function public.guard_payments()
returns trigger
language plpgsql
as $$
begin
  if public.is_trusted_caller() or public.is_admin() then
    return new;
  end if;
  if tg_op = 'INSERT' and (new.status <> 'pending' or new.reviewed_at is not null) then
    raise exception 'payments: a new payment request must start as pending';
  end if;
  if tg_op = 'UPDATE' then
    raise exception 'payments: only an admin can update a payment request';
  end if;
  return new;
end;
$$;

drop trigger if exists guard_payments_trg on public.payments;
create trigger guard_payments_trg
  before insert or update on public.payments
  for each row execute function public.guard_payments();

create or replace function public.guard_applications()
returns trigger
language plpgsql
as $$
begin
  if public.is_trusted_caller() or public.is_admin() then
    return new;
  end if;
  if tg_op = 'INSERT' and (new.status <> 'submitted' or new.employer_note is not null) then
    raise exception 'applications: a new application must start as submitted';
  end if;
  if tg_op = 'UPDATE'
     and (new.candidate_id is distinct from old.candidate_id
          or new.job_id   is distinct from old.job_id) then
    raise exception 'applications: candidate_id/job_id cannot be changed';
  end if;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists guard_applications_trg on public.applications;
create trigger guard_applications_trg
  before insert or update on public.applications
  for each row execute function public.guard_applications();

create or replace function public.guard_reports()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'INSERT'
     and not (public.is_trusted_caller() or public.is_admin())
     and new.status <> 'open' then
    raise exception 'reports: a new report must start as open';
  end if;
  return new;
end;
$$;

drop trigger if exists guard_reports_trg on public.reports;
create trigger guard_reports_trg
  before insert or update on public.reports
  for each row execute function public.guard_reports();

create or replace function public.guard_contact_messages()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'INSERT'
     and not (public.is_trusted_caller() or public.is_admin())
     and new.status <> 'new' then
    raise exception 'contact_messages: a new message must start as new';
  end if;
  return new;
end;
$$;

drop trigger if exists guard_contact_messages_trg on public.contact_messages;
create trigger guard_contact_messages_trg
  before insert or update on public.contact_messages
  for each row execute function public.guard_contact_messages();

-- ------------------------------------------------------------
-- 6. RLS policy tightening
-- ------------------------------------------------------------
-- profiles: was "anyone can read" (phone numbers included).
-- Now: own row, admin, or an employer reading their own applicant.
-- (Website check: other users' profiles are read only for names in
-- ApplicantsList — covered — and in admin screens — covered.)
drop policy if exists "profiles readable" on public.profiles;
create policy "profiles readable" on public.profiles
  for select using (
    auth.uid() = id
    or public.is_admin()
    or exists (
      select 1 from public.applications a
      join public.jobs j      on j.id = a.job_id
      join public.employers e on e.id = j.employer_id
      where a.candidate_id = profiles.id
        and e.owner_id = auth.uid()
    )
  );

-- Update policies get WITH CHECK too (USING alone lets a row be
-- moved out of the owner's scope in the same update).
drop policy if exists "profiles own update" on public.profiles;
create policy "profiles own update" on public.profiles
  for update using (auth.uid() = id or public.is_admin())
  with check (auth.uid() = id or public.is_admin());

drop policy if exists "employers owner update" on public.employers;
create policy "employers owner update" on public.employers
  for update using (auth.uid() = owner_id or public.is_admin())
  with check (auth.uid() = owner_id or public.is_admin());

drop policy if exists "jobs employer update" on public.jobs;
create policy "jobs employer update" on public.jobs
  for update using (
    exists (select 1 from public.employers e
            where e.id = jobs.employer_id and e.owner_id = auth.uid())
    or public.is_admin()
  )
  with check (
    exists (select 1 from public.employers e
            where e.id = jobs.employer_id and e.owner_id = auth.uid())
    or public.is_admin()
  );

drop policy if exists "applications employer update" on public.applications;
create policy "applications employer update" on public.applications
  for update using (
    exists (select 1 from public.jobs j
            join public.employers e on e.id = j.employer_id
            where j.id = applications.job_id and e.owner_id = auth.uid())
    or public.is_admin()
  )
  with check (
    exists (select 1 from public.jobs j
            join public.employers e on e.id = j.employer_id
            where j.id = applications.job_id and e.owner_id = auth.uid())
    or public.is_admin()
  );

-- ------------------------------------------------------------
-- 7. Grants: trim what the API roles never need
-- ------------------------------------------------------------
-- anon (logged-out) keeps ONLY: read categories/jobs/employers
-- (RLS limits rows) + insert contact messages.
revoke all on public.profiles, public.candidate_profiles,
              public.applications, public.saved_jobs, public.reports,
              public.notifications, public.admin_audit_logs,
              public.payments
  from anon;

-- No website screen deletes jobs/companies/profiles, and the audit
-- log must be append-only.
revoke delete on public.jobs, public.employers, public.profiles
  from authenticated;
revoke update, delete on public.admin_audit_logs from authenticated;

-- ------------------------------------------------------------
-- 8. Default privileges: future tables/sequences/functions get
--    NO automatic API access. Each new table must be granted +
--    given RLS policies deliberately (like the schema file does).
--    NOTE: a future RPC function will need an explicit
--    "grant execute on function ... to anon, authenticated;".
-- ------------------------------------------------------------
alter default privileges in schema public
  revoke select, insert, update, delete on tables from anon, authenticated;
alter default privileges in schema public
  revoke usage, select on sequences from anon, authenticated;
alter default privileges in schema public
  revoke execute on functions from public;

-- ------------------------------------------------------------
-- 9. Job posters storage: owner-only write, image + size limits
--    Poster path format (JobForm.tsx): <employer_id>/<timestamp>.<ext>
--    so the first folder IS the employer id — check its owner.
-- ------------------------------------------------------------
insert into storage.buckets (id, name, public)
values ('job-posters', 'job-posters', true)
on conflict (id) do nothing;

update storage.buckets
   set file_size_limit = 5242880,  -- 5 MB, same as the website check
       allowed_mime_types = array['image/jpeg', 'image/png',
                                  'image/webp', 'image/gif']
 where id = 'job-posters';
-- NOTE: SVG/BMP/HEIC posters will now be refused by storage (the
-- form shows the error). SVG is excluded on purpose: a scripted
-- SVG on a public bucket is an XSS risk. JPG/PNG/WebP/GIF cover
-- normal hiring posters.

drop policy if exists "job posters public read" on storage.objects;
create policy "job posters public read" on storage.objects
  for select using (bucket_id = 'job-posters');

drop policy if exists "job posters employer upload" on storage.objects;
create policy "job posters employer upload" on storage.objects
  for insert with check (
    bucket_id = 'job-posters'
    and (
      public.is_admin()
      or exists (select 1 from public.employers e
                 where e.id::text = (storage.foldername(name))[1]
                   and e.owner_id = auth.uid())
    )
  );

drop policy if exists "job posters employer replace" on storage.objects;
create policy "job posters employer replace" on storage.objects
  for update using (
    bucket_id = 'job-posters'
    and (
      public.is_admin()
      or exists (select 1 from public.employers e
                 where e.id::text = (storage.foldername(name))[1]
                   and e.owner_id = auth.uid())
    )
  ) with check (
    bucket_id = 'job-posters'
    and (
      public.is_admin()
      or exists (select 1 from public.employers e
                 where e.id::text = (storage.foldername(name))[1]
                   and e.owner_id = auth.uid())
    )
  );

drop policy if exists "job posters employer delete" on storage.objects;
create policy "job posters employer delete" on storage.objects
  for delete using (
    bucket_id = 'job-posters'
    and (
      public.is_admin()
      or exists (select 1 from public.employers e
                 where e.id::text = (storage.foldername(name))[1]
                   and e.owner_id = auth.uid())
    )
  );

-- CV bucket: PDF only, 5 MB — exactly what CvUpload.tsx enforces.
update storage.buckets
   set file_size_limit = 5242880,
       allowed_mime_types = array['application/pdf']
 where id = 'resumes';

commit;

-- ============================================================
-- PRE-FLIGHT queries (run BEFORE the fix, eyeball the results —
-- this fix stops new abuse; it does not undo existing rows):
--
--   -- Who is admin right now? Should be only you (+ 2nd admin).
--   select id, full_name, role, is_admin, created_at
--     from public.profiles where is_admin or role = 'admin';
--
--   -- Verified companies / paid plans: all of these legit?
--   select company_name, is_verified, plan, plan_expires_at
--     from public.employers where is_verified or plan <> 'free';
--
--   -- Approved/paused jobs: all of these really approved by you?
--   select title, status, is_featured, views, created_at
--     from public.jobs where status in ('approved', 'paused')
--    order by created_at desc;
--
-- ============================================================
-- VERIFICATION queries (run AFTER the fix):
--
--   -- 1. Guard triggers exist (expect 7 rows):
--   select event_object_table, trigger_name
--     from information_schema.triggers
--    where trigger_schema = 'public' and trigger_name like 'guard_%'
--    order by 1;
--
--   -- 2. Profiles policy no longer "true" (expect the new qual):
--   select policyname, cmd, qual, with_check from pg_policies
--    where schemaname = 'public' and tablename = 'profiles';
--
--   -- 3. Poster policies mention employers/owner (expect 4 rows):
--   select policyname, cmd, qual, with_check from pg_policies
--    where schemaname = 'storage' and policyname like 'job posters%';
--
--   -- 4. Bucket limits (expect 5242880 + mime lists):
--   select id, public, file_size_limit, allowed_mime_types
--     from storage.buckets where id in ('job-posters', 'resumes');
--
--   -- 5. anon has no grants on sensitive tables (expect 0 rows):
--   select table_name, privilege_type
--     from information_schema.role_table_grants
--    where grantee = 'anon'
--      and table_name in ('profiles','applications','payments',
--                         'admin_audit_logs','notifications');
--
--   -- 6. Default privileges cleared (expect no anon/authenticated
--   --    table grants in defaclacl for schema public):
--   select defaclacl from pg_default_acl
--    where defaclnamespace = 'public'::regnamespace;
--
--   -- 7. Website smoke test (phone/browser, 2 minutes):
--   --    a. Logged out: homepage + an approved job page open.
--   --    b. Employer login: edit a job -> saves, status pending.
--   --       Pause an approved job -> Resume -> approved again.
--   --       Upload a poster photo -> shows on the job.
--   --    c. Admin login: approve the pending job, verify a
--   --       company, approve a payment -> plan activates.
--   --    d. Candidate login: profile page shows own phone;
--   --       apply to a job; employer sees applicant name.
--
-- ============================================================
-- ROLLBACK (only if something breaks badly — reopens the holes;
-- run the whole block, then tell Muse what broke):
--
--   begin;
--   drop trigger if exists guard_profiles_trg         on public.profiles;
--   drop trigger if exists guard_employers_trg        on public.employers;
--   drop trigger if exists guard_jobs_trg             on public.jobs;
--   drop trigger if exists guard_payments_trg         on public.payments;
--   drop trigger if exists guard_applications_trg     on public.applications;
--   drop trigger if exists guard_reports_trg          on public.reports;
--   drop trigger if exists guard_contact_messages_trg on public.contact_messages;
--   drop policy if exists "profiles readable" on public.profiles;
--   create policy "profiles readable" on public.profiles
--     for select using (true);
--   -- poster policies: re-run docs/job-posters-storage.sql
--   -- bucket limits:
--   update storage.buckets set file_size_limit = null,
--          allowed_mime_types = null
--    where id in ('job-posters', 'resumes');
--   -- default privileges (original schema behaviour):
--   alter default privileges in schema public
--     grant select, insert, update, delete on tables to authenticated;
--   alter default privileges in schema public
--     grant select on tables to anon;
--   commit;
--   -- jobs.was_approved column can stay; it harms nothing.
-- ============================================================
