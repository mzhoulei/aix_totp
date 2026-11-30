package local.aix.totp.security;

import jakarta.servlet.http.HttpServletRequest;
import local.aix.totp.config.AppProperties;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * HMAC-SHA256 verification for the three signed channels defined by the platform.
 * The signature is always computed over the ORIGINAL request bytes / exact parameter
 * order - never over a re-serialized JSON object.
 */
@Service
public class SignatureService {
    private static final String ALGORITHM = "HmacSHA256";
    private static final String HEADER_TIMESTAMP = "X-Aixlong-Timestamp";
    private static final String HEADER_NONCE = "X-Aixlong-Nonce";
    private static final String HEADER_SIGNATURE = "X-Aixlong-Signature";
    private static final String HEADER_APP_ID = "X-Aixlong-App-Id";

    private final AppProperties props;
    private final NonceService nonces;
    private final SecurityAlertService alerts;

    public SignatureService(AppProperties props, NonceService nonces, SecurityAlertService alerts) {
        this.props = props;
        this.nonces = nonces;
        this.alerts = alerts;
    }

    /** Webhook: timestamp + "\n" + nonce + "\n" + raw request body (UTF-8). */
    public boolean verifyWebhook(HttpServletRequest request, byte[] rawBody) {
        String timestamp = request.getHeader(HEADER_TIMESTAMP);
        String nonce = request.getHeader(HEADER_NONCE);
        String signature = request.getHeader(HEADER_SIGNATURE);
        if (blank(timestamp) || blank(nonce) || blank(signature)) {
            alerts.record("WEBHOOK_SIGNATURE_HEADER_MISSING", "缺少 X-Aixlong 签名请求头", request);
            return false;
        }
        byte[] prefix = (timestamp + "\n" + nonce + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] material = concat(prefix, rawBody == null ? new byte[0] : rawBody);
        return verify("webhook", timestamp, nonce, signature, material, request,
                "WEBHOOK_SIGNATURE_INVALID");
    }

    /**
     * Signed platform entry link. Parameter order is fixed by the protocol:
     * platformAppId, platformInstanceId, platformOrderNo, platformUserNo,
     * platformEntry, timestamp, nonce.
     */
    public boolean verifyEntry(HttpServletRequest request) {
        String appId = request.getParameter("platformAppId");
        String instanceId = request.getParameter("platformInstanceId");
        String orderNo = request.getParameter("platformOrderNo");
        String userNo = request.getParameter("platformUserNo");
        String entry = request.getParameter("platformEntry");
        String timestamp = request.getParameter("timestamp");
        String nonce = request.getParameter("nonce");
        String signature = request.getParameter("signature");
        if (blank(appId) || blank(instanceId) || blank(orderNo) || blank(userNo)
                || blank(entry) || blank(timestamp) || blank(nonce) || blank(signature)) {
            alerts.record("ENTRY_PARAMETER_MISSING", "签名入口参数不完整", request);
            return false;
        }
        String material = String.join("\n", appId, instanceId, orderNo, userNo, entry, timestamp, nonce);
        return verify("entry", timestamp, nonce, signature,
                material.getBytes(StandardCharsets.UTF_8), request, "ENTRY_SIGNATURE_INVALID");
    }

    /**
     * Open API: METHOD + "\n" + URI path (with context prefix) + "\n" + raw query string
     * + "\n" + timestamp + "\n" + nonce + "\n" + raw body. The final empty line MUST
     * be present for GET requests.
     */
    public boolean verifyOpenApi(HttpServletRequest request, byte[] rawBody) {
        String appId = request.getHeader(HEADER_APP_ID);
        String timestamp = request.getHeader(HEADER_TIMESTAMP);
        String nonce = request.getHeader(HEADER_NONCE);
        String signature = request.getHeader(HEADER_SIGNATURE);
        if (blank(appId) || blank(timestamp) || blank(nonce) || blank(signature)) {
            alerts.record("OPENAPI_HEADER_MISSING", "开放 API 签名请求头不完整", request);
            return false;
        }
        String configuredAppId = props.getAppId();
        if (!configuredAppId.isEmpty() && !configuredAppId.equals(appId.trim())) {
            alerts.record("OPENAPI_APP_ID_MISMATCH", "开放 API appId 与配置不一致", request);
            return false;
        }
        String query = request.getQueryString() == null ? "" : request.getQueryString();
        String body = new String(rawBody == null ? new byte[0] : rawBody, StandardCharsets.UTF_8);
        String material = String.join("\n",
                request.getMethod(), request.getRequestURI(), query, timestamp, nonce, body);
        return verify("openapi", timestamp, nonce, signature,
                material.getBytes(StandardCharsets.UTF_8), request, "OPENAPI_SIGNATURE_INVALID");
    }

    /** Used by the opt-in local admin console to produce a test entry link. */
    public String signEntry(String appId, String instanceId, String orderNo,
                            String userNo, String entry, String timestamp, String nonce) {
        String material = String.join("\n", appId, instanceId, orderNo, userNo, entry, timestamp, nonce);
        return Base64.getEncoder().encodeToString(hmac(material.getBytes(StandardCharsets.UTF_8)));
    }

    private boolean verify(String scope, String timestamp, String nonce, String signature,
                           byte[] material, HttpServletRequest request, String alertKind) {
        Long ts;
        try {
            ts = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException e) {
            alerts.record(alertKind, "时间戳不是毫秒整数", request);
            return false;
        }
        long delta = Math.abs(System.currentTimeMillis() - ts);
        if (delta > props.getSignatureWindowMs()) {
            alerts.record(alertKind, "时间戳超出 5 分钟窗口", request);
            return false;
        }
        byte[] expected = hmac(material);
        byte[] provided = signature.getBytes(StandardCharsets.US_ASCII);
        if (!MessageDigest.isEqual(expected, provided)) {
            alerts.record(alertKind, "HMAC 摘要不匹配", request);
            return false;
        }
        if (!nonces.consume(scope, nonce)) {
            alerts.record("NONCE_REPLAY", "nonce 重复或已过期", request);
            return false;
        }
        return true;
    }

    private byte[] hmac(byte[] material) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(props.getSigningKeyBytes(), ALGORITHM));
            return Base64.getEncoder().encode(mac.doFinal(material));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 不可用", e);
        }
    }

    private static byte[] concat(byte[] prefix, byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(prefix.length + body.length);
        out.writeBytes(prefix);
        out.writeBytes(body);
        return out.toByteArray();
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
