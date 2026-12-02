CREATE TABLE purged_items (id TEXT PRIMARY KEY NOT NULL);

DELETE FROM local_meta WHERE key = 'pin_wrapped_user_key';

UPDATE local_meta SET value = 'password' WHERE key = 'preferred_unlock_method' AND value = 'pin';
