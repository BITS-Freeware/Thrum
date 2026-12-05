-- Thrum's one MLS ciphersuite is now the hybrid post-quantum one
-- (decision 0023). Every key package stored before this migration is of
-- the classical suite, which clients refuse and the server no longer
-- accepts, so none of them can be used: drop them, rather than hand them
-- out. Devices upload new packages on their next sync. Nothing else
-- carries over from the classical suite either: groups and queued
-- messages from before are unreadable to clients of this version, which
-- start over with fresh state.
DELETE FROM key_packages;
