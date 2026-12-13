-- ========== PORTAL SECURITY LAYER (ADDITIVE — ยังไม่ล็อกอะไร) ==========

-- 1) ตารางลับเก็บรหัส (anon อ่านไม่ได้)
create table if not exists public.portal_auth (
  id int primary key default 1,
  admin_pass text,
  officer_pass text,
  access_codes jsonb default '[]'::jsonb,
  constraint portal_auth_single check (id = 1)
);
alter table public.portal_auth enable row level security;
revoke all on public.portal_auth from anon, authenticated;

-- 2) ย้ายรหัสจาก siteConfig เข้าตารางลับ (seed) — ยังไม่ลบออกจาก siteConfig
insert into public.portal_auth (id, admin_pass, officer_pass, access_codes)
select 1, data->>'adminPass', data->>'officerPass', coalesce(data->'accessCodes','[]'::jsonb)
from public.dalisi_portal_state where key='siteConfig'
on conflict (id) do update set
  admin_pass=excluded.admin_pass, officer_pass=excluded.officer_pass, access_codes=excluded.access_codes;

-- 3) RPC: ล็อกอิน (เช็ครหัสฝั่งเซิร์ฟเวอร์)
create or replace function public.portal_login(p_code text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare a public.portal_auth; c jsonb;
begin
  if p_code is null or length(p_code)=0 then return null; end if;
  select * into a from public.portal_auth where id=1;
  if p_code = a.admin_pass then return jsonb_build_object('role','admin','label','ผู้ดูแลระบบ'); end if;
  for c in select value from jsonb_array_elements(a.access_codes) loop
    if (c->>'code') = p_code then
      if coalesce((c->>'active')::boolean,true)=false then
        return jsonb_build_object('role','suspended','label',c->>'label','codeId',c->>'id');
      end if;
      return jsonb_build_object('role','custom','codeId',c->>'id','label',c->>'label','permissions',c->'permissions');
    end if;
  end loop;
  if p_code = a.officer_pass then return jsonb_build_object('role','officer','label','เจ้าหน้าที่'); end if;
  return null;
end $$;

-- 4) helper: หา role จากรหัส
create or replace function public._portal_role(p_code text)
returns text language plpgsql security definer set search_path=public as $$
declare a public.portal_auth; c jsonb;
begin
  select * into a from public.portal_auth where id=1;
  if p_code = a.admin_pass then return 'admin'; end if;
  if p_code = a.officer_pass then return 'officer'; end if;
  for c in select value from jsonb_array_elements(a.access_codes) loop
    if (c->>'code')=p_code and coalesce((c->>'active')::boolean,true) then return 'custom'; end if;
  end loop;
  return null;
end $$;

-- 5) RPC: บันทึกข้อมูล (ตรวจสิทธิ์ก่อนเขียน)
create or replace function public.portal_save(p_code text, p_key text, p_data jsonb)
returns boolean language plpgsql security definer set search_path=public as $$
declare role text; merged jsonb;
begin
  role := public._portal_role(p_code);
  if role is null then raise exception 'unauthorized'; end if;

  if p_key='siteConfig' then
    if role<>'admin' then raise exception 'admin only'; end if;
    if p_data ? 'adminPass' or p_data ? 'officerPass' or p_data ? 'accessCodes' then
      update public.portal_auth set
        admin_pass=coalesce(nullif(p_data->>'adminPass',''),admin_pass),
        officer_pass=coalesce(nullif(p_data->>'officerPass',''),officer_pass),
        access_codes=coalesce(p_data->'accessCodes',access_codes)
      where id=1;
    end if;
    merged := (p_data - 'adminPass' - 'officerPass' - 'accessCodes');
    insert into public.dalisi_portal_state(key,data,updated_at) values('siteConfig',merged,now())
      on conflict(key) do update set data=excluded.data, updated_at=now();
    return true;
  elsif p_key in ('cases','auditLogs') then
    insert into public.dalisi_portal_state(key,data,updated_at) values(p_key,p_data,now())
      on conflict(key) do update set data=excluded.data, updated_at=now();
    return true;
  else
    raise exception 'invalid key %', p_key;
  end if;
end $$;

-- 6) RPC: ดึงรหัส/access code สำหรับหน้าแอดมิน (เฉพาะ admin)
create or replace function public.portal_get_auth(p_code text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare a public.portal_auth;
begin
  if public._portal_role(p_code) <> 'admin' then raise exception 'admin only'; end if;
  select * into a from public.portal_auth where id=1;
  return jsonb_build_object('adminPass',a.admin_pass,'officerPass',a.officer_pass,'accessCodes',a.access_codes);
end $$;

-- 7) RPC: ประชาชนแจ้งความ (เพิ่มได้อย่างเดียว ลบ/ทับไม่ได้)
create or replace function public.portal_submit_report(p_case jsonb)
returns jsonb language plpgsql security definer set search_path=public as $$
declare cur jsonb; cnt int; newid text; rec jsonb;
begin
  select coalesce(data,'[]'::jsonb) into cur from public.dalisi_portal_state where key='cases';
  if cur is null then cur:='[]'::jsonb; end if;
  cnt := jsonb_array_length(cur);
  if cnt > 50000 then raise exception 'capacity'; end if;
  newid := 'CRIM-2026-' || lpad((cnt+1)::text,3,'0');
  rec := (p_case - 'id') || jsonb_build_object('id',newid,'status',coalesce(nullif(p_case->>'status',''),'รอดำเนินการ'));
  cur := jsonb_build_array(rec) || cur;
  insert into public.dalisi_portal_state(key,data,updated_at) values('cases',cur,now())
    on conflict(key) do update set data=excluded.data, updated_at=now();
  return jsonb_build_object('id',newid);
end $$;

-- 8) ให้ anon เรียก RPC ได้ (แต่ตารางลับยังเข้าไม่ได้)
grant execute on function public.portal_login(text) to anon, authenticated;
grant execute on function public.portal_save(text,text,jsonb) to anon, authenticated;
grant execute on function public.portal_get_auth(text) to anon, authenticated;
grant execute on function public.portal_submit_report(jsonb) to anon, authenticated;
revoke execute on function public._portal_role(text) from anon, authenticated;
