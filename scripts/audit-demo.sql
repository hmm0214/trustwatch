-- Demo, scene 4: every ADS decision is explained and was enforced by the PEP.
--   make audit-demo                      (last 15 minutes)
--   make audit-demo MINUTES=60
-- Joins the ADS decision log with the PEP access log on request_id (Nginx $request_id,
-- passed to ADS as X-Request-Id).
\if :{?minutes}
\else
  \set minutes 15
\endif
\pset pager off
\pset null '-'

\echo
\echo '== 1. Phien co rui ro cao nhat trong khoang thoi gian (ung vien: phien bi tan cong)'
SELECT sid, username, max(risk_score) AS peak_risk, count(*) AS requests,
       count(*) FILTER (WHERE decision <> 'ALLOW') AS not_allowed,
       min(ts)::time(0) AS first, max(ts)::time(0) AS last
  FROM decisions
 WHERE ts > now() - make_interval(mins => :minutes) AND sid IS NOT NULL
 GROUP BY sid, username
 ORDER BY peak_risk DESC NULLS LAST
 LIMIT 5;

\echo '== 2. Tung request cua phien do: quyet dinh ADS <-> phan hoi PEP (noi qua request_id)'
WITH target AS (
    SELECT sid FROM decisions
     WHERE ts > now() - make_interval(mins => :minutes) AND sid IS NOT NULL
     ORDER BY risk_score DESC NULLS LAST LIMIT 1)
SELECT d.ts::time(0)           AS time,
       d.ip,
       d.resource,
       d.decision              AS ads_decision,
       p.status                AS pep_status,
       round(d.risk_score::numeric, 1) AS risk,
       round(d.r_eff::numeric, 1)      AS r_eff,
       array_to_string(d.reasons, ',') AS reasons,
       d.enforced,
       left(d.request_id, 8)   AS req
  FROM decisions d
  JOIN target t ON d.sid = t.sid
  LEFT JOIN pep_access p ON p.request_id = d.request_id
 ORDER BY d.ts;

\echo '== 3. Dong thoi gian cua phien: quyet dinh, cap nhat rui ro, thuc thi (view session_timeline)'
WITH target AS (
    SELECT sid FROM decisions
     WHERE ts > now() - make_interval(mins => :minutes) AND sid IS NOT NULL
     ORDER BY risk_score DESC NULLS LAST LIMIT 1)
SELECT s.ts::time(3) AS time, s.kind, s.what, s.detail, round(s.score::numeric, 1) AS score, s.reasons
  FROM session_timeline s JOIN target t ON s.sid = t.sid
 ORDER BY s.ts;

\echo '== 4. Kiem tra nhat quan: quyet dinh ADS khong khop voi ma HTTP cua PEP (ky vong 0 dong)'
SELECT d.decision AS ads_decision, p.status AS pep_status, count(*) AS n
  FROM decisions d JOIN pep_access p ON p.request_id = d.request_id
 WHERE d.ts > now() - make_interval(mins => :minutes)
   AND ((d.decision IN ('ALLOW', 'MONITOR') AND p.status NOT BETWEEN 200 AND 399)
     OR (d.decision NOT IN ('ALLOW', 'MONITOR') AND p.status BETWEEN 200 AND 399))
 GROUP BY 1, 2;

\echo '== 5. Request PEP khong co quyet dinh ADS tuong ung, hoac loi 5xx (ky vong 0)'
-- 400 = malformed URI (e.g. encoded path traversal) rejected by Nginx before the auth subrequest
SELECT count(*) FILTER (WHERE d.request_id IS NULL AND p.status <> 400) AS pep_without_ads,
       count(*) FILTER (WHERE d.request_id IS NULL AND p.status = 400) AS rejected_by_nginx,
       count(*) FILTER (WHERE p.status >= 500) AS http_5xx
  FROM pep_access p LEFT JOIN decisions d ON d.request_id = p.request_id
 WHERE p.ts > now() - make_interval(mins => :minutes);
