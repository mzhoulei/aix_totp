-- H2 (MySQL mode) equivalent of the production V2 migration.
ALTER TABLE aix_instance
  ADD CONSTRAINT uk_aix_instance_order_id UNIQUE (platform_order_id);
