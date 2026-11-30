-- aix-totp initial schema. All timestamps are Unix epoch milliseconds (BIGINT).
-- Tenant isolation: every business row is reachable only through aix_instance.id,
-- and aix_instance.platform_user_no is the tenant identifier.

CREATE TABLE aix_instance (
  id                    BIGINT NOT NULL AUTO_INCREMENT,
  platform_order_no     VARCHAR(128) NOT NULL COMMENT 'provision orderNo, primary local idempotency key',
  platform_order_id     VARCHAR(128) NULL,
  platform_instance_id  VARCHAR(128) NULL COMMENT 'bound on first signed platform entry',
  platform_user_no      VARCHAR(128) NOT NULL COMMENT 'tenant id',
  app_id                VARCHAR(128) NULL,
  app_name              VARCHAR(255) NULL,
  instance_name         VARCHAR(255) NULL,
  user_info_json        TEXT NULL COMMENT 'masked platform user profile only',
  amount                DECIMAL(18, 2) NULL,
  expire_time           BIGINT NULL,
  status                VARCHAR(32) NOT NULL COMMENT 'PENDING_PROVISION / ACTIVE / DEACTIVATED',
  created_at            BIGINT NOT NULL,
  updated_at            BIGINT NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_aix_instance_order_no (platform_order_no),
  UNIQUE KEY uk_aix_instance_platform_id (platform_instance_id),
  KEY idx_aix_instance_user (platform_user_no)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE aix_callback_event (
  id                    BIGINT NOT NULL AUTO_INCREMENT,
  event_type            VARCHAR(64) NOT NULL,
  idempotency_key       VARCHAR(512) NOT NULL,
  platform_instance_id  VARCHAR(128) NULL,
  platform_order_no     VARCHAR(128) NULL,
  platform_user_no      VARCHAR(128) NULL,
  status                VARCHAR(32) NOT NULL COMMENT 'SUCCESS / PENDING_BINDING / FAILED',
  payload_json          MEDIUMTEXT NULL COMMENT 'raw signed request body for deferred application',
  response_json         TEXT NULL,
  error_message         VARCHAR(512) NULL,
  created_at            BIGINT NOT NULL,
  updated_at            BIGINT NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_aix_event_idempotency (idempotency_key),
  KEY idx_aix_event_pending (platform_instance_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE aix_used_nonce (
  scope   VARCHAR(32) NOT NULL COMMENT 'webhook / entry / openapi',
  nonce   VARCHAR(256) NOT NULL,
  used_at BIGINT NOT NULL,
  PRIMARY KEY (scope, nonce),
  KEY idx_aix_nonce_used_at (used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE aix_app_session (
  token_hash        CHAR(64) NOT NULL COMMENT 'SHA-256 of the bearer token; raw token is never stored',
  platform_user_no  VARCHAR(128) NOT NULL,
  instance_id       BIGINT NULL,
  role              VARCHAR(16) NOT NULL COMMENT 'USER / ADMIN',
  csrf_token        CHAR(64) NOT NULL,
  expires_at        BIGINT NOT NULL,
  created_at        BIGINT NOT NULL,
  PRIMARY KEY (token_hash),
  KEY idx_aix_session_user (platform_user_no),
  KEY idx_aix_session_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE aix_totp_account (
  id                BIGINT NOT NULL AUTO_INCREMENT,
  instance_id       BIGINT NOT NULL,
  account_uuid      CHAR(36) NOT NULL,
  label             VARCHAR(255) NOT NULL,
  issuer            VARCHAR(255) NULL,
  secret_iv         VARBINARY(16) NOT NULL COMMENT 'AES-256-GCM IV',
  secret_ciphertext VARBINARY(1024) NOT NULL COMMENT 'AES-256-GCM ciphertext + tag',
  algorithm         VARCHAR(16) NOT NULL,
  digits            INT NOT NULL,
  period            INT NOT NULL,
  created_at        BIGINT NOT NULL,
  updated_at        BIGINT NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_aix_totp_uuid (account_uuid),
  KEY idx_aix_totp_instance (instance_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE aix_security_alert (
  id         BIGINT NOT NULL AUTO_INCREMENT,
  kind       VARCHAR(64) NOT NULL,
  detail     VARCHAR(512) NULL COMMENT 'reason only; never contains a signature or secret',
  client_ip  VARCHAR(64) NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (id),
  KEY idx_aix_alert_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
