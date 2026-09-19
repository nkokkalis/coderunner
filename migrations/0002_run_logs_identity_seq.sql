-- run_logs.seq used to be assigned by the caller via
-- `coalesce((select max(seq) + 1 from run_logs where run_id = $1), 1)` on
-- every insert. For a run producing N log lines that's O(N) scans whose
-- cost grows with N (each insert's subquery scans more prior rows than
-- the last), so N lines in one run cost O(N^2) total DB work, and it was
-- unordered-safe only by accident: concurrent inserts computing that
-- subquery from a stale read could compute the same "next" value and
-- collide on the (run_id, seq) primary key.
--
-- A plain identity column removes the read-before-write entirely — the
-- database assigns a strictly increasing value with no query per insert.
--
-- Can't just `ALTER COLUMN seq ADD GENERATED ALWAYS AS IDENTITY` and
-- reuse the existing values as a primary key: the old scheme numbered
-- each run's lines starting at 1, so two *different* runs' first lines
-- both have seq=1 — a single-column primary key on the existing values
-- would fail outright on any database with real log data already in it
-- (caught by actually running this migration against a dev database with
-- a couple of existing rows, not by reasoning about it). Dropping and
-- re-adding the column sidesteps that: existing rows get fresh,
-- unique values assigned by the new identity sequence (in whatever order
-- Postgres backfills them — not necessarily their original per-run
-- order, a one-time wrinkle for historical rows only, going forward
-- ordering is exact).
alter table run_logs drop constraint run_logs_pkey;
alter table run_logs drop column seq;
alter table run_logs add column seq bigint generated always as identity;
alter table run_logs add primary key (seq);
create index run_logs_run_id_idx on run_logs (run_id, seq);
