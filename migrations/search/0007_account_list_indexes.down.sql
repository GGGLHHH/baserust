drop index account_index_display_name_asc_idx;
drop index account_index_display_name_desc_idx;
drop index account_index_email_asc_idx;
drop index account_index_email_desc_idx;
drop index account_index_username_idx;
drop index account_index_account_updated_asc_idx;
drop index account_index_account_updated_desc_idx;
drop index account_index_created_asc_idx;
drop index account_index_created_desc_idx;
create index account_index_account_updated_idx
    on account_index (account_updated_at desc nulls last, user_id desc);
create index account_index_created_idx on account_index (created_at desc nulls last, user_id desc);
