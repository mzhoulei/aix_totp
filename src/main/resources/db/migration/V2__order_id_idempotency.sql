-- Make the platform orderId a second idempotency identifier for PROVISION_INSTANCE.
-- MySQL/InnoDB allows multiple NULL values in a UNIQUE index, so pending entries
-- created from a signed entry (which has no orderId) remain valid.
ALTER TABLE aix_instance
  ADD UNIQUE KEY uk_aix_instance_order_id (platform_order_id);
