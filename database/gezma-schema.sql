create schema if not exists gezma_private;
revoke all on schema gezma_private from public, anon, authenticated;
grant usage on schema gezma_private to authenticated;

create table public.staff_members (
 email text primary key check (email=lower(email) and length(email) between 3 and 254 and position('@' in email)>1),
 role text not null check (role in ('owner','staff')),
 created_at timestamptz not null default now()
);
alter table public.staff_members enable row level security;
revoke all on public.staff_members from anon, authenticated;
grant select, delete on public.staff_members to authenticated;
grant insert(email,role) on public.staff_members to authenticated;

create function gezma_private.staff_role() returns text language sql stable security definer set search_path='' as $$
 select s.role from public.staff_members s join auth.users u on lower(u.email)=s.email
 where u.id=(select auth.uid()) and u.email_confirmed_at is not null and u.is_anonymous is not true
$$;
revoke all on function gezma_private.staff_role() from public,anon,authenticated;
grant execute on function gezma_private.staff_role() to authenticated;

create policy staff_read on public.staff_members for select to authenticated using (
 (select gezma_private.staff_role())='owner' or ((select gezma_private.staff_role())='staff' and email=lower((select auth.jwt())->>'email')));
create policy owner_add_staff on public.staff_members for insert to authenticated with check ((select gezma_private.staff_role())='owner' and role='staff');
create policy owner_remove_staff on public.staff_members for delete to authenticated using ((select gezma_private.staff_role())='owner' and role='staff');

create table public.vehicles (
 id text primary key check (length(id) between 1 and 80 and id ~ '^[a-z0-9-]+$'),
 make text not null check (length(make) between 1 and 80),
 model text not null check (length(model) between 1 and 120),
 year integer not null check (year between 1900 and 2100),
 price numeric(12,2) not null check (price>=0),
 mileage integer not null check (mileage>=0),
 mileage_display text check (length(mileage_display)<=60),
 transmission text not null default 'Not specified' check (length(transmission)<=100),
 engine text not null default 'Not specified' check (length(engine)<=100),
 body text not null default 'Not specified' check (length(body)<=100),
 colour text not null default 'Not specified' check (length(colour)<=100),
 status text not null default 'Available' check (status in ('Available','Reserved','Sold')),
 summary text not null default '' check (length(summary)<=3000),
 photos jsonb not null default '[]'::jsonb check (jsonb_typeof(photos)='array' and jsonb_array_length(photos) between 1 and 20),
 features text[] not null default '{}' check (cardinality(features)<=80),
 archived boolean not null default false,
 published_order integer not null default 0,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
alter table public.vehicles enable row level security;
revoke all on public.vehicles from anon, authenticated;
grant select on public.vehicles to anon, authenticated;
grant insert (id,make,model,year,price,mileage,mileage_display,transmission,engine,body,colour,status,summary,photos,features,archived,published_order) on public.vehicles to authenticated;
grant update (make,model,year,price,mileage,mileage_display,transmission,engine,body,colour,status,summary,photos,features,archived,published_order) on public.vehicles to authenticated;
create policy public_read_vehicles on public.vehicles for select to anon,authenticated using (not archived);
create policy owner_read_archived on public.vehicles for select to authenticated using ((select gezma_private.staff_role())='owner');
create policy staff_add_vehicles on public.vehicles for insert to authenticated with check ((select gezma_private.staff_role()) in ('owner','staff') and not archived);
create policy staff_update_vehicles on public.vehicles for update to authenticated using ((select gezma_private.staff_role())='staff' and not archived) with check ((select gezma_private.staff_role())='staff' and not archived);
create policy owner_update_vehicles on public.vehicles for update to authenticated using ((select gezma_private.staff_role())='owner') with check ((select gezma_private.staff_role())='owner');

create table public.vehicle_history (
 event_id bigint generated always as identity primary key,
 vehicle_id text not null references public.vehicles(id),
 event text not null check (event in ('created','updated','status_changed','archived','restored')),
 previous_status text, new_status text,
 actor_email text,
 happened_at timestamptz not null default now()
);
alter table public.vehicle_history enable row level security;
revoke all on public.vehicle_history from anon,authenticated;
grant select on public.vehicle_history to authenticated;
create policy staff_history on public.vehicle_history for select to authenticated using ((select gezma_private.staff_role()) in ('owner','staff'));
create index vehicle_history_vehicle_idx on public.vehicle_history(vehicle_id,happened_at desc);
create index vehicle_history_time_idx on public.vehicle_history(happened_at desc);
create function gezma_private.touch_vehicle() returns trigger language plpgsql set search_path='' as $$
begin new.updated_at=clock_timestamp(); return new; end $$;
revoke all on function gezma_private.touch_vehicle() from public,anon,authenticated;
create trigger vehicle_touch before update on public.vehicles for each row execute function gezma_private.touch_vehicle();

create function gezma_private.log_vehicle() returns trigger language plpgsql security definer set search_path='' as $$
declare action text; old_status text; actor text;
begin
 select email into actor from auth.users where id=(select auth.uid());
 if tg_op='INSERT' then action='created'; old_status=null;
 elsif new.archived<>old.archived then action=case when new.archived then 'archived' else 'restored' end; old_status=old.status;
 elsif new.status<>old.status then action='status_changed'; old_status=old.status;
 else action='updated'; old_status=old.status;
 end if;
 insert into public.vehicle_history(vehicle_id,event,previous_status,new_status,actor_email) values(new.id,action,old_status,new.status,actor);
 return new;
end $$;
revoke all on function gezma_private.log_vehicle() from public,anon,authenticated;
create trigger vehicle_log after insert or update on public.vehicles for each row execute function gezma_private.log_vehicle();

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('vehicle-photos','vehicle-photos',true,3145728,array['image/jpeg','image/png','image/webp']);
create policy staff_upload_vehicle_photos on storage.objects for insert to authenticated with check (
 bucket_id='vehicle-photos' and (select gezma_private.staff_role()) in ('owner','staff') and (storage.foldername(name))[1]=(select auth.uid())::text
);
create policy staff_read_vehicle_photos on storage.objects for select to authenticated using (bucket_id='vehicle-photos' and (select gezma_private.staff_role()) in ('owner','staff'));
create policy own_cleanup_photos on storage.objects for delete to authenticated using (bucket_id='vehicle-photos' and (select gezma_private.staff_role()) in ('owner','staff') and (storage.foldername(name))[1]=(select auth.uid())::text);

alter table public.staff_members add column user_id uuid unique references auth.users(id) on delete set null, add column active boolean not null default true, add column must_change_password boolean not null default false;
revoke insert,delete,update on public.staff_members from authenticated;
drop policy owner_add_staff on public.staff_members;
drop policy owner_remove_staff on public.staff_members;
drop policy staff_read on public.staff_members;
create policy staff_read on public.staff_members for select to authenticated using (user_id=(select auth.uid()) or (select gezma_private.staff_role())='owner');
create or replace function gezma_private.staff_role() returns text language sql stable security definer set search_path='' as $$
 select s.role from public.staff_members s join auth.users u on u.id=s.user_id
 where s.user_id=(select auth.uid()) and s.active and not s.must_change_password and u.email_confirmed_at is not null and u.is_anonymous is not true
$$;
create table gezma_private.owner_setup (singleton boolean primary key check(singleton), token_hash text not null, expires_at timestamptz not null, consumed_at timestamptz);
alter table gezma_private.owner_setup enable row level security;
revoke all on gezma_private.owner_setup from public,anon,authenticated;
create function public.claim_gezma_owner_setup(setup_code text) returns text language plpgsql security definer set search_path='' as $$
declare claimed boolean; owner_email text;
begin
 update gezma_private.owner_setup set consumed_at=clock_timestamp() where singleton and consumed_at is null and expires_at>clock_timestamp() and token_hash=encode(sha256(convert_to(setup_code,'UTF8')),'hex') returning singleton into claimed;
 if claimed is distinct from true then return null; end if;
 select email into owner_email from public.staff_members where role='owner' and user_id is null;
 return owner_email;
end $$;
revoke all on function public.claim_gezma_owner_setup(text) from public,anon,authenticated;
grant execute on function public.claim_gezma_owner_setup(text) to service_role;

drop policy public_read_vehicles on public.vehicles;
drop policy owner_read_archived on public.vehicles;
drop policy staff_update_vehicles on public.vehicles;
drop policy owner_update_vehicles on public.vehicles;
create policy guest_read_vehicles on public.vehicles for select to anon using (not archived);
create policy authenticated_read_vehicles on public.vehicles for select to authenticated using (not archived or (select gezma_private.staff_role())='owner');
create policy authorised_update_vehicles on public.vehicles for update to authenticated using ((select gezma_private.staff_role())='owner' or ((select gezma_private.staff_role())='staff' and not archived)) with check ((select gezma_private.staff_role())='owner' or ((select gezma_private.staff_role())='staff' and not archived));
