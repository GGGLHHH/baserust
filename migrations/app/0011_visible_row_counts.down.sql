-- 后来接入的表要先各自退回(删掉它们的触发器),否则 count_visible_rows 还被引用着,这里会报错、整个回滚。
drop trigger visible_rows_truncate on widgets;
drop trigger visible_rows_delete on widgets;
drop trigger visible_rows_update on widgets;
drop trigger visible_rows_insert on widgets;
drop function track_visible_rows(regclass);
drop function count_visible_rows();
drop function add_visible_rows(uuid, text, bigint);
drop table visible_row_counts;
