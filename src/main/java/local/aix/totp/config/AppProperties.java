package local.aix.totp.config;

import jakarta.annotation.PostConstruct;
import local.aix.totp.util.HexUtil;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZoneId;
import java.util.Base64;

/**
 * Central runtime configuration. Secrets are decoded once at startup and are never
 * exposed through getters that return the original string, logs or HTTP responses.
 */
@Component
@ConfigurationProperties(prefix = "app")
public class AppProperties {

    private String signingKey = "";
    private String signingKeyFormat = "auto";
    private String totpStorageKey = "";
    private String publicOrigin = "http://127.0.0.1:8080";
    private String appId = "";
    private String timeZone = "Asia/Shanghai";
    private long signatureWindowMs = 300_000L;
    private int sessionTtlHours = 8;
    private int nonceTtlHours = 1;
    private boolean localAdminEnabled = false;
    private String localAdminPassword = "";

    private byte[] signingKeyBytes;
    private byte[] totpKeyBytes;
    private byte[] adminPasswordHash;
    private ZoneId zoneId;
    private String normalizedOrigin;

    @PostConstruct
    public void init() {
        this.signingKeyBytes = decodeSigningKey(signingKey, signingKeyFormat);
        String storage = totpStorageKey == null ? "" : totpStorageKey.trim();
        if (storage.isEmpty()) {
            throw new IllegalStateException("TOTP_STORAGE_KEY 未配置：请生成 32 字节随机密钥的 Base64 值");
        }
        try {
            this.totpKeyBytes = Base64.getDecoder().decode(storage);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("TOTP_STORAGE_KEY 必须是合法的 Base64 字符串", e);
        }
        if (this.totpKeyBytes.length != 32) {
            throw new IllegalStateException("TOTP_STORAGE_KEY 必须解码为 32 字节（AES-256），当前为 "
                    + this.totpKeyBytes.length + " 字节");
        }
        try {
            this.zoneId = ZoneId.of(timeZone == null || timeZone.isBlank() ? "Asia/Shanghai" : timeZone.trim());
        } catch (RuntimeException e) {
            throw new IllegalStateException("PLATFORM_TIME_ZONE 无效: " + timeZone, e);
        }
        this.normalizedOrigin = normalizeOrigin(publicOrigin);
        if (localAdminEnabled) {
            if (localAdminPassword == null || localAdminPassword.length() < 8) {
                throw new IllegalStateException("启用本地管理员时 LOCAL_ADMIN_PASSWORD 至少需要 8 个字符");
            }
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                this.adminPasswordHash = digest.digest(
                        ("aix-local-admin\u0000" + localAdminPassword).getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new IllegalStateException("无法初始化本地管理员凭据", e);
            }
        }
    }

    private static byte[] decodeSigningKey(String value, String format) {
        String key = value == null ? "" : value.trim();
        if (key.isEmpty()) {
            throw new IllegalStateException("AIXLONG_SIGNING_KEY 未配置：必须与平台发布页填写的签名密钥一致");
        }
        String f = format == null || format.isBlank() ? "auto" : format.trim().toLowerCase();
        try {
            if ("raw".equals(f)) {
                byte[] raw = key.getBytes(StandardCharsets.UTF_8);
                checkLength(raw);
                return raw;
            }
            if ("base64".equals(f) || ("auto".equals(f) && looksBase64(key))) {
                byte[] decoded = Base64.getDecoder().decode(key);
                if ("base64".equals(f) || decoded.length >= 16) {
                    checkLength(decoded);
                    return decoded;
                }
            }
            byte[] raw = key.getBytes(StandardCharsets.UTF_8);
            checkLength(raw);
            return raw;
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("AIXLONG_SIGNING_KEY 解析失败（格式=" + f + "）", e);
        }
    }

    private static void checkLength(byte[] bytes) {
        if (bytes.length < 16) {
            throw new IllegalStateException("签名密钥长度不足 16 字节，请使用平台签发的完整密钥");
        }
    }

    private static boolean looksBase64(String s) {
        if (s.length() % 4 != 0 || s.length() < 16) {
            return false;
        }
        // Platform-issued raw secrets often look like a 40-char hex string. A pure
        // hex string is valid Base64 alphabet but must stay raw in auto mode.
        if (s.matches("[0-9a-fA-F]+")) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if (!allowed) {
                return false;
            }
        }
        return true;
    }

    private static String normalizeOrigin(String origin) {
        String value = origin == null ? "" : origin.trim();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        try {
            URI uri = URI.create(value);
            String scheme = uri.getScheme();
            if (!("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) || uri.getHost() == null) {
                throw new IllegalArgumentException("必须为 http(s) 绝对地址");
            }
        } catch (RuntimeException e) {
            throw new IllegalStateException("PUBLIC_ORIGIN 无效: " + origin, e);
        }
        return value;
    }

    public String getInstanceUrl() {
        return normalizedOrigin + "/enter";
    }

    public byte[] getSigningKeyBytes() {
        return signingKeyBytes.clone();
    }

    public byte[] getTotpKeyBytes() {
        return totpKeyBytes.clone();
    }

    public byte[] getAdminPasswordHash() {
        return adminPasswordHash == null ? null : adminPasswordHash.clone();
    }

    public byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    public String sha256Hex(String token) {
        return HexUtil.encode(sha256(token));
    }

    public String getPublicOrigin() {
        return normalizedOrigin;
    }

    public ZoneId getZoneId() {
        return zoneId;
    }

    public String getAppId() {
        return appId == null ? "" : appId.trim();
    }

    public long getSignatureWindowMs() {
        return signatureWindowMs;
    }

    public int getSessionTtlHours() {
        return sessionTtlHours;
    }

    public int getNonceTtlHours() {
        return nonceTtlHours;
    }

    public boolean isLocalAdminEnabled() {
        return localAdminEnabled;
    }

    public void setSigningKey(String signingKey) {
        this.signingKey = signingKey;
    }

    public void setSigningKeyFormat(String signingKeyFormat) {
        this.signingKeyFormat = signingKeyFormat;
    }

    public void setTotpStorageKey(String totpStorageKey) {
        this.totpStorageKey = totpStorageKey;
    }

    public void setPublicOrigin(String publicOrigin) {
        this.publicOrigin = publicOrigin;
    }

    public void setAppId(String appId) {
        this.appId = appId;
    }

    public void setTimeZone(String timeZone) {
        this.timeZone = timeZone;
    }

    public void setSignatureWindowMs(long signatureWindowMs) {
        this.signatureWindowMs = signatureWindowMs;
    }

    public void setSessionTtlHours(int sessionTtlHours) {
        this.sessionTtlHours = sessionTtlHours;
    }

    public void setNonceTtlHours(int nonceTtlHours) {
        this.nonceTtlHours = nonceTtlHours;
    }

    public void setLocalAdminEnabled(boolean localAdminEnabled) {
        this.localAdminEnabled = localAdminEnabled;
    }

    public void setLocalAdminPassword(String localAdminPassword) {
        this.localAdminPassword = localAdminPassword;
    }
}
