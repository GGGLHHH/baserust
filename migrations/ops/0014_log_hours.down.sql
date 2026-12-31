drop trigger log_record_hour_truncate on log_record;
drop trigger log_record_hour_delete on log_record;
drop trigger log_record_hour_update on log_record;
drop trigger log_record_hour_insert on log_record;
drop function recount_log_hours();
drop function log_record_hour_change();
drop table log_record_hour;
drop index log_record_ts_id_idx;
create index log_record_ts_idx on log_record (ts desc);
