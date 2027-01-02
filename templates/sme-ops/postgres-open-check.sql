-- 데이터베이스(DB)에서 남에게 열려 있는 것을 찾습니다. 읽기만 하고 아무것도 바꾸지 않습니다.
-- 시험: PostgreSQL 17에 Supabase와 비슷한 역할, 표, 규칙, 뷰, 함수를 좋은 것과 나쁜 것으로 만들고, 그 역할로 실제로 읽고 고쳐 본 결과와 견줬습니다. 진짜 Supabase와 15, 16에서는 시험하지 못했습니다.
-- 쓰는 법: Supabase의 SQL Editor에 이 파일을 모두 붙여 넣고 Run을 누릅니다. 다른 PostgreSQL에서는 psql -f 로 실행합니다.
-- 표의 내용은 읽지 않습니다. 표의 이름, 권한, 규칙만 봅니다.
-- 설명서: APP_BEFORE_RELEASE.md
--
-- anon은 로그인하지 않은 사람, authenticated는 로그인한 사람을 뜻하는 DB 역할입니다.
-- RLS는 표의 어느 줄을 누가 볼 수 있는지 정하는 규칙입니다.
-- 결과에는 표와 규칙의 이름만 나옵니다. 그대로 복사해 만드는 사람이나 AI에게 보여 줘도 됩니다.
-- 끝줄이 "점검 범위"가 아니면 결과가 잘린 것입니다. 잘렸으면 "No limit"을 고르고 다시 실행합니다.

-- 1. 표, 규칙, 뷰, 함수
with recursive
subjects as (
  select rolname as who, case rolname when 'anon' then 1 else 2 end as rank, rolsuper or rolbypassrls as skips_rls
  from pg_roles where rolname in ('anon', 'authenticated')
  union all  -- 두 역할이 없으면 모든 계정(PUBLIC)에 열린 것만 봅니다
  select 'public', 0, false where not exists (select from pg_roles where rolname in ('anon', 'authenticated'))
),
phrases (rank, phrase) as (
  values (0, '이 DB의 모든 계정이'), (1, '로그인하지 않은 사람도'), (2, '가입한 사람이면 누구나')
),
spaces as (
  select n.oid, n.nspname as name,
    to_regrole('supabase_admin') is not null and n.nspname in (  -- Supabase가 스스로 관리하는 곳
      'auth', 'storage', 'realtime', '_realtime', 'vault', 'extensions', 'graphql', 'graphql_public', 'net', 'cron',
      'pgbouncer', 'pgsodium', 'pgsodium_masks', 'pgtle', 'supabase_functions', 'supabase_migrations',
      '_analytics', '_supavisor', 'repack', 'tiger', 'topology') as managed
  from pg_namespace n
  where n.nspname !~ '^pg_' and n.nspname <> 'information_schema'
),
relations as (
  select c.oid, c.relkind as kind, c.relrowsecurity as rls, c.relforcerowsecurity as forced, c.relowner as owner, s.oid as space, s.name || '.' || c.relname as name,
    exists (select from pg_options_to_table(c.reloptions) where option_name = 'security_invoker' and option_value::boolean) as invoker
  from pg_class c join spaces s on s.oid = c.relnamespace and not s.managed
  where c.relkind in ('r', 'p', 'v', 'm', 'f')
    and not exists (select from pg_depend d where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'e')
),
ops (op, cmd, label, bit) as (
  values (1, 'r', '읽기', 0), (2, 'a', '넣기', 8), (3, 'w', '고치기', 4), (4, 'd', '지우기', 16)
),
access as (  -- 누가 무엇을 할 권한을 받았나
  select r.oid, s.who, s.rank, o.op, o.cmd, o.label
  from relations r cross join subjects s cross join ops o
  where has_schema_privilege(s.who, r.space, 'USAGE')
    and case when o.bit > 0 and r.kind in ('v', 'm') then pg_relation_is_updatable(r.oid, true) & o.bit <> 0 else true end
    and case o.op
      when 1 then has_any_column_privilege(s.who, r.oid, 'SELECT')
      when 2 then has_any_column_privilege(s.who, r.oid, 'INSERT')
      when 3 then has_any_column_privilege(s.who, r.oid, 'UPDATE')
      else has_table_privilege(s.who, r.oid, 'DELETE') end
),
rules as (  -- 사람과 할 일마다 들어맞는 규칙과 그 조건
  select p.oid as policy, p.polname, p.polrelid, p.polpermissive, c.op, c.label, a.rank, c.condition,
    exists (select from pg_depend d where d.classid = 'pg_policy'::regclass and d.objid = p.oid
      and d.refclassid = 'pg_class'::regclass and d.refobjid = p.polrelid and d.refobjsubid > 0) as looks_at_row
  from pg_policy p
  join relations r on r.oid = p.polrelid and r.rls
  join access a on a.oid = p.polrelid and p.polcmd in ('*', a.cmd)
  cross join lateral (
    select a.op, a.label, pg_get_expr(case when a.op = 2 then coalesce(p.polwithcheck, p.polqual) else p.polqual end, p.polrelid)
    union all  -- 고친 뒤의 줄에 거는 조건이 느슨하면 내 줄을 남의 이름으로 바꿔 넣을 수 있습니다
    select 2, '내 줄을 남의 이름으로 바꿔 넣기', pg_get_expr(p.polwithcheck, p.polrelid) where p.polcmd = 'w'
  ) as c (op, label, condition)
  where c.condition is not null
    and (p.polroles = '{0}' or case when a.rank > 0 then exists (
      select from unnest(p.polroles) as t (role) where t.role <> 0 and pg_has_role(a.who, t.role, 'USAGE')) end)
),
helpers as (  -- 규칙이 부르는 우리 함수. 부른 사람을 묻는 함수와, 괄호가 빈 함수는 사람을 묻는 것으로 봅니다
  select d.objid as policy, string_agg(regexp_replace(f.proname, '(\W)', '\\\1', 'g')
      || case when pg_get_functiondef(f.oid) ~* 'auth\.(uid|jwt|role|email)|request\.jwt|current_setting|current_user|session_user' then '"?(?=\()' else '"?\(\)' end, '|') as calls
  from pg_depend d join pg_proc f on f.oid = d.refobjid and f.prokind = 'f' and f.pronamespace is distinct from to_regnamespace('auth')
  where d.classid = 'pg_policy'::regclass and d.refclassid = 'pg_proc'::regclass
  group by d.objid
),
-- 조건을 안쪽 괄호부터 한 글자로 줄입니다. ∀ 늘 참, ≒ 줄만 보고 사람은 묻지 않음, § 사람을 물음(¶ 역할을 물음).
-- OR는 가장 느슨한 쪽, AND는 가장 엄한 쪽을 따릅니다. to_all은 모두에게, to_anon과 to_member는 그 사람에게만 다르게 쓸 글자입니다.
steps (n, pattern, to_all, to_anon, to_member) as (
  values (1, '''([^''()&|\s]*)(?:[^'']|'''')*''', '''\1''', null, null),  -- 글자 값과 이름 속의 괄호와 빈칸
    (2, '"([^"()&|\s]*)[^"]*"', '"\1"', null, null),
    (3, '::(?:character varying|double precision|time(?:stamp)? with(?:out)? time zone|[^\s()\[\],]+)(?:\([\d,]+\))?(?:\[\])?', '', null, null),
    (4, '[&|]+', '#', null, null),
    (5, '(?:\( SELECT )?(?:auth\.jwt\(\)|current_setting\(''request\.jwt\.claims''[^()]*\))(?: AS \w+\))? IS NOT NULL', '∀', null, null),  -- 로그인하지 않아도 값이 있습니다
    (6, '(auth\.\w+\(\)) = \1', '§ IS NOT NULL', null, null),
    (7, 'auth\.role\(\)|current_setting\(''request\.jwt\.claim\.role''[^()]*\)', '¶', null, null),
    (8, 'auth\.(?:uid|jwt|email)\(\)|current_setting\([^()]*\)|\m(?:CURRENT_USER|SESSION_USER|CURRENT_ROLE|USER)\M', '§', null, null),
    (9, '\((?: SELECT )?([§¶])(?: AS [^()]+)?\)', '\1', null, null),
    (10, '(?:\(\(§ ->>? ''is_anonymous''\)\)|\(§ ->>? ''is_anonymous''\)) (?:IS FALSE|IS NOT TRUE|= false|= ''false'')', '§', null, '∀'),
    (11, '\(§ ->>? ''role''\)', '¶', null, null),
    (12, '\(§ ->>? ''[^'']*''\)', '§', null, null),
    (13, '\((?: SELECT )?([§¶])(?: AS [^()]+)?\)', '\1', null, null),
    (14, '¶ = ANY \((?:ARRAY\[|''\{)[^()]*\mauthenticated\M[^()]*\)', null, null, '∀'),
    (15, '¶ = ANY \((?:ARRAY\[|''\{)[^()]*\manon\M[^()]*\)', null, '∀', null),
    (16, ' AND ', '&', null, null),
    (17, ' OR ', '|', null, null),
    (18, '\mtrue\M', '∀', null, null),
    -- 여기부터는 괄호가 없어질 때까지 되풀이합니다. 가장 안쪽 괄호를 〈〉로 바꾸고 그것만 줄입니다
    (19, '\(([^()]*)\)', '〈\1〉', null, null),
    (20, '〈(?:[^〈〉&|<>=]*§[^〈〉&|<>=]* IS NOT NULL|[§¶] <> ''''|¶ = ''authenticated''|''authenticated'' = ¶|¶ <> ''anon'')〉', '§', null, '∀'),
    (21, '〈(?:[§¶] IS NULL|¶ = ''anon''|''anon'' = ¶|¶ <> ''authenticated'')〉', '§', '∀', null),
    (22, '〈(?:NOT false|¶ IS NOT NULL|([^〈〉&|§¶]+) = \1|∀(?:&∀)*|(?:[^〈〉]*\|)?∀(?:\|[^〈〉]*)?)〉', '∀', null, null),
    (23, '([〈&|])false(?=[〉&|])', '\1§', null, null),
    (24, '〈\d+ = \d+〉|〈([§¶])〉', '§', null, null),
    (25, '〈(?:NOT [^〈〉&|]*|[^〈〉&|]* <> [^〈〉&|]*|[^〈〉]*, ∀|[^〈〉&|]* IS NOT (?:TRUE|FALSE)|[^〈〉]* ELSE ∀ END|(?:[^〈〉]*\|)?[^〈〉|§¶]*(?:\|[^〈〉]*)?)〉', '≒', null, null),
    (26, '〈[^〈〉]*〉', '§', null, null)
),
reduced (policy, rank, condition, n, turn, rest) as (
  select r.policy, r.rank, r.condition, 1, 1,
    '(' || case when h.calls is null then r.condition else regexp_replace(r.condition, h.calls, '§', 'g') end || ')'
  from (select distinct policy, rank, condition from rules) as r left join helpers h using (policy)
  union all
  select policy, rank, condition, case when n = 26 then 19 else n + 1 end, turn + 1, case
      when coalesce(case rank when 1 then to_anon when 2 then to_member end, to_all) is null then rest
      else regexp_replace(rest, pattern, coalesce(case rank when 1 then to_anon when 2 then to_member end, to_all), 'g') end
  from reduced join steps using (n)
  where turn < 600 and (n < 19 or rest ~ '[()〈〉]')
),
meanings as (
  select distinct on (policy, rank, condition) policy, rank, condition, rest from reduced order by policy, rank, condition, turn desc
),
judged as (
  select r.*, case
      when r.condition ~ 'user_meta_?data' then 'self'
      when m.rest = '∀' then case when r.rank < 2 then 'open' else 'login' end
      when m.rest = '≒' then 'nobody'
      when m.rest !~ '^[§¶]$' then 'unread'
      when regexp_replace(r.condition, '::\w+', '', 'g') ~ '\(([^()]*[^()\s]) = \1\)' then 'odd'
      when not r.looks_at_row and r.condition !~ '^(false|\(\d+ = \d+\))$' then 'whole' end as verdict,
    exists (  -- 줄의 주인까지 묻는 restrictive 규칙만 구멍을 좁힙니다
      select from rules q join meanings w using (policy, rank, condition)
      where q.polrelid = r.polrelid and q.op = r.op and q.rank = r.rank and not q.polpermissive and q.looks_at_row and w.rest ~ '^[§¶]$') as narrowed
  from rules r join meanings m using (policy, rank, condition)
  where r.polpermissive
),
reads (top, rel) as (  -- 뷰가 읽는 표. 뷰 안의 뷰도 따라갑니다
  select r.oid, r.oid from relations r where r.kind in ('v', 'm')
  union
  select reads.top, d.refobjid
  from reads
  join pg_rewrite w on w.ev_class = reads.rel
  join pg_depend d on d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_class'::regclass
),
detours as (  -- security_invoker를 켠 뷰라도, 닫힌 스키마에 있는 열린 것을 읽으면 그것을 밖으로 내보냅니다
  select r.oid, string_agg(distinct i.name, ', ') as through
  from relations r
  join access a on a.oid = r.oid and a.op = 1
  join reads on reads.top = r.oid
  cross join lateral (
    select c.relnamespace as space, n.nspname || '.' || c.relname as name
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.oid = reads.rel and has_any_column_privilege(a.who, c.oid, 'SELECT')
      and (c.relkind in ('m', 'f') or c.relkind in ('r', 'p') and not c.relrowsecurity
        or c.relkind = 'v' and not exists (select from pg_options_to_table(c.reloptions) where option_name = 'security_invoker' and option_value::boolean))
    union all
    select f.pronamespace, n.nspname || '.' || f.proname || '()'
    from pg_rewrite w
    join pg_depend d on d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_proc'::regclass
    join pg_proc f on f.oid = d.refobjid and f.prosecdef
    join pg_namespace n on n.oid = f.pronamespace
    where w.ev_class = reads.rel and has_function_privilege(a.who, f.oid, 'EXECUTE')
  ) as i
  where r.kind = 'v' and r.invoker and not has_schema_privilege(a.who, i.space, 'USAGE')
  group by r.oid
),
functions as (  -- 만든 사람의 권한으로 움직이는 함수(SECURITY DEFINER)
  select s.name || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' as name, min(b.rank) as rank,
    regexp_replace(pg_get_functiondef(p.oid), '--[^\n]*|/\*(?:[^*]|\*+[^*/])*\*+/', '', 'g') ~* 'auth\.(uid|jwt|role|email)|request\.jwt|current_setting' as asks_who
  from pg_proc p
  join spaces s on s.oid = p.pronamespace and not s.managed
  join subjects b on has_schema_privilege(b.who, s.oid, 'USAGE') and has_function_privilege(b.who, p.oid, 'EXECUTE')
  where p.prosecdef and p.prokind in ('f', 'p') and p.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype)
    and not exists (select from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e')
  group by s.name, p.proname, p.oid
),
allowed as (  -- 표마다 "누가 무엇을 할 수 있습니다"
  select oid, bool_or(op > 1) as changes, min(rank) as best, string_agg(phrase || ' ' || labels || '를 할 수 있습니다.', ' ' order by rank) as sentence
  from (
    select oid, rank, max(op) as op, string_agg(label, ', ' order by op) as labels
    from (select oid, op, label, min(rank) as rank from access group by oid, op, label) as first_who
    group by oid, rank
  ) as per_who join phrases using (rank)
  group by oid
),
picked as (  -- 규칙과 할 일마다 가장 나쁜 판정 하나만 남깁니다
  select distinct on (policy, op) * from judged where verdict is not null
  order by policy, op, array_position(array['self', 'open', 'login', 'nobody', 'odd', 'unread', 'whole'], verdict), rank
),
allowed_by_rule as (
  select policy, polname, polrelid, verdict, max(op) as op, bool_and(narrowed) as narrowed,
    string_agg(phrase || ' ' || labels || '를 할 수 있습니다.', ' ' order by rank) as sentence, string_agg(labels, ', ' order by rank) as labels
  from (
    select policy, polname, polrelid, verdict, rank, max(op) as op, bool_and(narrowed) as narrowed, string_agg(label, ', ' order by op) as labels
    from picked group by policy, polname, polrelid, verdict, rank
  ) as per_who join phrases using (rank)
  group by policy, polname, polrelid, verdict
),
findings (level, kind, name, advice) as (
  select '위험', '역할', who::text, '이 역할은 RLS를 통째로 건너뜁니다. 모든 규칙이 소용없습니다. superuser와 bypassrls 속성을 떼세요.'
  from subjects where skips_rls
  union all
  select distinct '위험', '표의 주인이 된 역할', r.name, 'anon이나 authenticated가 이 표의 주인입니다. 주인에게는 RLS가 듣지 않습니다. 표의 주인을 postgres로 바꾸세요.'
  from relations r join access a using (oid)
  where a.rank > 0 and r.kind in ('r', 'p') and r.rls and not r.forced and pg_has_role(a.who, r.owner, 'USAGE')
  union all
  select '위험', case r.kind when 'f' then '바깥 표(foreign table)' else 'RLS가 꺼진 표' end, r.name, a.sentence || case
      when r.kind = 'f' then ' 이 종류의 표에는 RLS를 걸 수 없습니다. 권한을 거두세요.'
      when exists (select from pg_policy p where p.polrelid = r.oid) then ' 규칙은 적혀 있지만 RLS가 꺼져 있어 듣지 않습니다. RLS를 켜세요.'
      when a.best = 0 then ' 모든 계정에 준 권한(PUBLIC)을 거두고, 필요한 계정에만 주세요.'
      else ' RLS를 켜고, 주인만 자기 줄을 보는 규칙을 만드세요.' end
  from relations r join allowed a using (oid)
  where r.kind = 'f' or r.kind in ('r', 'p') and not r.rls
  union all
  select case when p.verdict = 'self' or p.verdict in ('open', 'login', 'nobody') and p.op > 2 and not p.narrowed then '위험' else '주의' end,
    case p.verdict when 'self' then '스스로 바꿀 수 있는 값을 믿는 규칙' when 'open' then '모두 통과하는 규칙'
      when 'login' then '로그인만 묻는 규칙' when 'nobody' then '누구인지 묻지 않는 규칙'
      when 'odd' then '늘 참인 비교가 든 규칙' when 'unread' then '다 읽지 못한 규칙' else '줄의 주인을 묻지 않는 규칙' end,
    r.name || ' / ' || p.polname,
    case p.verdict
      when 'self' then 'user_metadata는 가입한 사람이 스스로 고칠 수 있습니다. 관리자인지를 이 값으로 정하지 마세요. (' || p.labels || ')'
      when 'nobody' then p.sentence || ' 조건은 있지만 누구인지 확인하지 않는 길이 있습니다. 공지나 상품처럼 모두에게 열 줄만 통과하는지 확인하세요. 아니면 주인만 통과하게 고치세요.'
      when 'odd' then '앞뒤가 똑같은 비교가 들어 있어 그 부분은 아무도 막지 못합니다. 표 이름을 빠뜨렸는지 확인하세요. (' || p.labels || ')'
      when 'unread' then '조건이 복잡해 이 파일이 판정하지 못했습니다. 만드는 사람이 직접 읽어야 합니다. (' || p.labels || ')'
      when 'whole' then '이 규칙을 통과한 사람에게는 표의 모든 줄이 열립니다. 관리자만 통과하는지 직접 확인하세요. (' || p.labels || ')'
      else p.sentence || ' 줄의 주인을 확인하지 않습니다. 모두에게 열 표가 아니면 주인만 통과하게 고치세요.' end
    || case when p.narrowed then ' 더 좁히는 규칙(restrictive)이 따로 있으니 함께 읽으세요.' else '' end
  from allowed_by_rule p join relations r on r.oid = p.polrelid
  union all
  select case when a.changes or exists (
        select from reads join pg_class c on c.oid = reads.rel join spaces s on s.oid = c.relnamespace
        where reads.top = r.oid and (c.relrowsecurity or s.managed)) then '위험' else '주의' end,
    case r.kind when 'v' then 'RLS를 건너뛰는 뷰' else '저장해 둔 뷰(materialized view)' end, r.name,
    a.sentence || case r.kind
      when 'v' then ' 뷰는 만든 사람의 권한으로 표를 읽어 원본 표의 규칙을 건너뜁니다. security_invoker를 켜거나 권한을 거두세요.'
      else ' 이 종류의 뷰에는 RLS를 걸 수 없습니다. 권한을 거두세요.' end
  from relations r join allowed a using (oid)
  where r.kind = 'm' or r.kind = 'v' and not r.invoker
  union all
  select '위험', 'RLS를 건너뛰는 뷰', r.name, a.sentence || ' security_invoker는 켜져 있지만 ' || t.through || '을(를) 거쳐 원본 표의 규칙을 건너뜁니다. 안쪽 것의 권한을 거두세요.'
  from relations r join allowed a using (oid) join detours t using (oid)
  union all
  select case when f.asks_who then '주의' else '위험' end, 'RLS를 건너뛰는 함수', f.name,
    p.phrase || ' 실행할 수 있습니다. 만든 사람의 권한으로 움직입니다(SECURITY DEFINER). ' || case
      when f.asks_who then '부른 사람을 제대로 확인하는지 함수의 내용을 읽으세요.'
      else '부른 사람을 확인하는 글을 찾지 못했습니다. 필요 없으면 실행 권한을 거두세요.' end
  from functions f join phrases p using (rank)
  union all
  select '알림', '역할', 'anon, authenticated',
    '이 역할이 없습니다. Supabase가 아니거나 다른 DB에 연결했습니다. 모든 계정(PUBLIC)에 열린 것만 봤습니다. 앱이 쓰는 계정에 따로 준 권한은 보지 않았습니다.'
  from subjects where rank = 0
),
totals as (
  select count(*) filter (where kind in ('r', 'p')) as tables,
    count(*) filter (where kind in ('r', 'p') and not rls) as without_rls,
    count(*) filter (where kind in ('v', 'm', 'f')) as others
  from relations
)
select level as "수준", kind as "종류", name as "이름", advice as "할 일"
from (
  select 1 as place, findings.* from findings
  union all
  select 2, '점검 범위', '끝줄', current_database(),
    case when t.tables = 0 then '표를 하나도 찾지 못했습니다. 다른 프로젝트나 다른 DB에 연결했는지 확인하세요. ' else '' end
    || format('표 %s개(RLS가 꺼진 표 %s개), 뷰와 바깥 표 %s개, SECURITY DEFINER 함수 중 밖에서 부를 수 있는 것 %s개를 봤습니다. 위험 %s개, 주의 %s개입니다. ',
      t.tables, t.without_rls, t.others, (select count(*) from functions),
      (select count(*) from findings where level = '위험'), (select count(*) from findings where level = '주의'))
    || '본 역할: ' || (select string_agg(who, ', ' order by rank) from subjects) || '. '
    || '보지 않은 스키마(표를 담는 칸): ' || coalesce((select string_agg(name, ', ' order by name) from spaces where managed), '없음') || '. '
    || case when to_regclass('storage.buckets') is not null then '파일 창고는 보지 않았습니다. 이 파일의 2번을 따로 실행하세요. ' else '' end
    || '위에 아무것도 없어도 안전하다는 뜻이 아닙니다. 계정 두 개로 직접 시험하세요.'
  from totals t
) as result
order by place, array_position(array['알림', '위험', '주의'], level), kind, name;

-- 2. Supabase의 파일 창고(Storage). 1번과 따로 실행합니다.
--    SQL Editor의 새 창에 "여기부터"와 "여기까지" 사이만 붙여 넣고 Run을 누릅니다. Supabase가 아니면 건너뜁니다.
/* 여기부터
-- Supabase의 파일 창고에서 남에게 열려 있는 것. 읽기만 합니다.
with rules as (
  select p.polname, p.polcmd, c.condition,
    regexp_replace(c.condition, 'auth\.(uid|jwt|email)\(\)[^=(]* IS NOT NULL', '', 'g') as asks  -- 로그인만 묻는 말은 뺍니다
  from pg_policy p
  cross join lateral (select concat_ws(' OR ', pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid))) as c (condition)
  where p.polrelid = 'storage.objects'::regclass and p.polpermissive
    and (p.polroles = '{0}' or exists (
      select from pg_roles r where r.oid = any (p.polroles) and r.rolname in ('anon', 'authenticated')))
),
findings (level, kind, name, advice) as (
  select '주의', '공개 창고(Public bucket)', b.name::text,
    '파일 주소를 아는 사람은 로그인 없이 내려받습니다. 신분증, 영수증, 계약서가 있으면 창고를 Private으로 바꾸세요.'
  from storage.buckets b where b.public
  union all
  select '위험', 'RLS가 꺼진 창고', 'storage.objects', '파일 규칙이 하나도 듣지 않습니다. 이 표의 RLS를 켜세요.'
  from pg_class c where c.oid = 'storage.objects'::regclass and not c.relrowsecurity
  union all
  select '위험', '스스로 바꿀 수 있는 값을 믿는 규칙', r.polname::text, 'user_metadata는 가입한 사람이 스스로 고칠 수 있습니다. 이 값으로 파일을 열지 마세요.'
  from rules r where r.condition ~ 'user_meta_?data'
  union all
  select '주의', '파일의 주인을 묻지 않는 길이 있는 규칙', r.polname::text, '"또는"(OR)으로 이은 조건 중 하나가 주인을 묻지 않습니다. 남의 파일까지 통과하는지 직접 읽으세요.'
  from rules r
  where r.asks ~ 'auth\.(uid|jwt)|owner' and exists (select from regexp_split_to_table(r.asks, ' OR ') as part where part !~ 'auth\.(uid|jwt)|owner')
  union all
  select case when r.polcmd in ('w', 'd', '*') then '위험' else '주의' end, '파일의 주인을 묻지 않는 규칙', r.polname::text,
    case r.polcmd when 'r' then '통과한 사람은 남의 파일을 보고 목록도 받습니다.' when 'a' then '통과한 사람은 누구나 파일을 올립니다.'
      when 'w' then '통과한 사람은 남의 파일을 고칩니다.' when 'd' then '통과한 사람은 남의 파일을 지웁니다.'
      else '통과한 사람은 남의 파일을 보고 고치고 지웁니다.' end
    || ' 모두에게 열 파일이 아니면 파일 주인만 통과하게 고치세요.'
  from rules r
  where r.asks !~ 'auth\.(uid|jwt)|owner'
)
select level as "수준", kind as "종류", name as "이름", advice as "할 일"
from (
  select 1 as place, findings.* from findings
  union all
  select 2, '점검 범위', '끝줄', current_database(),
    format('창고 %s개를 봤습니다. 그중 공개 창고는 %s개이고, 파일 규칙은 %s개입니다. ',
      (select count(*) from storage.buckets), (select count(*) from storage.buckets where public), (select count(*) from rules))
    || case when row_security_active('storage.buckets') then '지금 계정에는 창고가 다 보이지 않을 수 있습니다. 역할을 postgres로 바꿔 다시 하세요. ' else '' end
    || '위에 아무것도 없어도 안전하다는 뜻이 아닙니다. 로그아웃한 브라우저로 파일 주소를 열어 보세요.'
) as result
order by place, level, kind, name;
여기까지 */
