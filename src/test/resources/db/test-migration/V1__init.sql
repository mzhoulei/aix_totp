-- H2 (MySQL mode) equivalent of src/main/resources/db/migration/V1__init.sql for tests.
CREATE TABLE aix_instance (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  platform_order_no VARCHAR(128) NOT NULL,
  platform_order_id VARCHAR(128),
  platform_instance_id VARCHAR(128),
  platform_user_no VARCHAR(128) NOT NULL,
  app_id VARCHAR(128),
  app_name VARCHAR(255),
  instance_name VARCHAR(255),
  user_info_json CLOB,
  amount DECIMAL(18,2),
  expire_time BIGINT,
  status VARCHAR(32) NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  CONSTRAINT uk_aix_instance_order_no UNIQUE (platform_order_no),
  CONSTRAINT uk_aix_instance_platform_id UNIQUE (platform_instance_id)
);
CREATE INDEX idx_aix_instance_user ON aix_instance(platform_user_no);

CREATE TABLE aix_callback_event (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  event_type VARCHAR(64) NOT NULL,
  idempotency_key VARCHAR(512) NOT NULL,
  platform_instance_id VARCHAR(128),
  platform_order_no VARCHAR(128),
  platform_user_no VARCHAR(128),
  status VARCHAR(32) NOT NULL,
  payload_json CLOB,
  response_json CLOB,
  error_message VARCHAR(512),
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  CONSTRAINT uk_aix_event_idempotency UNIQUE (idempotency_key)
);
CREATE INDEX idx_aix_event_pending ON aix_callback_event(platform_instance_id, status);

CREATE TABLE aix_used_nonce (
  scope VARCHAR(32) NOT NULL,
  nonce VARCHAR(256) NOT NULL,
  used_at BIGINT NOT NULL,
  PRIMARY KEY (scope, nonce)
);
CREATE INDEX idx_aix_nonce_used_at ON aix_used_nonce(used_at);

CREATE TABLE aix_app_session (
  token_hash CHAR(64) NOT NULL PRIMARY KEY,
  platform_user_no VARCHAR(128) NOT NULL,
  instance_id BIGINT,
  role VARCHAR(16) NOT NULL,
  csrf_token CHAR(64) NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX idx_aix_session_user ON aix_app_session(platform_user_no);
CREATE INDEX idx_aix_session_expiry ON aix_app_session(expires_at);

CREATE TABLE aix_totp_account (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  instance_id BIGINT NOT NULL,
  account_uuid CHAR(36) NOT NULL,
  label VARCHAR(255) NOT NULL,
  issuer VARCHAR(255),
  secret_iv BLOB NOT NULL,
  secret_ciphertext BLOB NOT NULL,
  algorithm VARCHAR(16) NOT NULL,
  digits INT NOT NULL,
  period INT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  CONSTRAINT uk_aix_totp_uuid UNIQUE (account_uuid)
);
CREATE INDEX idx_aix_totp_instance ON aix_totp_account(instance_id);

CREATE TABLE aix_security_alert (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  kind VARCHAR(64) NOT NULL,
  detail VARCHAR(512),
  client_ip VARCHAR(64),
  created_at BIGINT NOT NULL
);
CREATE INDEX idx_aix_alert_created ON aix_security_alert(created_at);
