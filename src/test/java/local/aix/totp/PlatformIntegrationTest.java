package local.aix.totp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** End-to-end verification of signing, callbacks, entry, sessions, tenant isolation and open API. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.profiles.active=test")
class PlatformIntegrationTest {
    private static final String KEY_BASE64 = "dGVzdC1zaWduaW5nLWtleS1tb3JlLXRoYW4tc2l4dGVlbi1ieXRlcyE=";
    private static final String APP_ID = "aixlong-test-app";
    private static final byte[] KEY = Base64.getDecoder().decode(KEY_BASE64);

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER).build();

    @LocalServerPort
    private int port;

    @Test
    void fullPlatformFlow() throws Exception {
        // 1. CONFIG_CHECK must succeed without creating an instance.
        String config = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":\"" + APP_ID
                + "\",\"appName\":\"集成测试\",\"checkId\":\"check-1\",\"message\":\"\"}";
        JsonNode configResult = json(signedPost("/webhook/aixlong", config, nonce()).body());
        assertTrue(configResult.path("success").asBoolean());
        assertEquals("配置可用", configResult.path("message").asText());

        // 2. Bad signature returns the exact protocol failure body and no business data.
        HttpResponse<String> bad = post("/webhook/aixlong", config, Map.of(
                "X-Aixlong-Timestamp", String.valueOf(System.currentTimeMillis()),
                "X-Aixlong-Nonce", nonce(),
                "X-Aixlong-Signature", Base64.getEncoder().encodeToString("wrong".getBytes())));
        JsonNode badResult = json(bad.body());
        assertFalse(badResult.path("success").asBoolean());
        assertEquals("签名校验失败", badResult.path("message").asText());
        assertFalse(badResult.has("instanceUrl"));

        // 3. Nonce replay is rejected.
        String replayNonce = nonce();
        String ts = String.valueOf(System.currentTimeMillis());
        Map<String, String> replayHeaders = signedHeaders(ts, replayNonce,
                "CONFIG_CHECK", config);
        assertTrue(json(post("/webhook/aixlong", config, replayHeaders).body()).path("success").asBoolean());
        assertFalse(json(post("/webhook/aixlong", config, replayHeaders).body()).path("success").asBoolean());

        // 4. PROVISION has no instanceId and is idempotent by orderNo.
        String orderNo = "IT-" + UUID.randomUUID();
        String platformInstanceId = "IT-INSTANCE-" + UUID.randomUUID();
        String provision = provision(orderNo, "IT-USER-1", "2031-01-01T00:00:00+08:00");
        JsonNode provisionResult = json(signedPost("/webhook/aixlong", provision, nonce()).body());
        assertTrue(provisionResult.path("success").asBoolean());
        assertEquals("实例开通成功", provisionResult.path("message").asText());
        String instanceUrl = provisionResult.path("instanceUrl").asText();
        assertTrue(instanceUrl.endsWith("/enter"));
        JsonNode duplicate = json(signedPost("/webhook/aixlong", provision, nonce()).body());
        assertTrue(duplicate.path("success").asBoolean());
        assertEquals(instanceUrl, duplicate.path("instanceUrl").asText());

        // 5. Local admin login (opt-in) sees exactly one instance.
        HttpResponse<String> loginResponse = post("/api/admin/login",
                "{\"password\":\"local-admin-pass\"}", Map.of());
        JsonNode login = json(loginResponse.body());
        assertTrue(login.path("success").asBoolean());
        String adminCookie = cookie(loginResponse);
        String adminCsrf = login.path("csrfToken").asText();
        JsonNode instances = json(get("/api/admin/instances", Map.of("Cookie", adminCookie)).body());
        assertEquals(1, instances.path("instances").size());

        // 6. Signed entry establishes a session, and the session endpoint exposes the tenant.
        HttpResponse<String> entry = get(entryUrl(orderNo, platformInstanceId, "IT-USER-1", "app"), Map.of());
        assertEquals(302, entry.statusCode());
        assertTrue(entry.headers().firstValue("Location").orElse("").contains("/app"),
                "Location=" + entry.headers().firstValue("Location").orElse("") + " body=" + entry.body());
        String userCookie = cookie(entry);
        assertNotNull(userCookie);
        JsonNode session = json(get("/api/session", Map.of("Cookie", userCookie)).body());
        assertTrue(session.path("authenticated").asBoolean());
        assertEquals("IT-USER-1", session.path("userNo").asText());
        String csrf = session.path("csrfToken").asText();

        // 7. TOTP account needs a CSRF token; secrets are never returned.
        String account = "{\"label\":\"GitHub\",\"issuer\":\"GitHub\",\"secret\":\"JBSWY3DPEHPK3PXP\"}";
        assertEquals(403, post("/api/totp/accounts", account, Map.of("Cookie", userCookie)).statusCode());
        JsonNode created = json(post("/api/totp/accounts", account,
                Map.of("Cookie", userCookie, "X-CSRF-Token", csrf)).body());
        assertTrue(created.path("success").asBoolean());
        assertFalse(created.path("account").toString().contains("secret"));
        JsonNode accounts = json(get("/api/totp/accounts", Map.of("Cookie", userCookie)).body());
        assertEquals(1, accounts.path("accounts").size());
        assertEquals(6, accounts.path("accounts").get(0).path("code").asText().length());

        // 8. Renewal updates expiry, renewal refund rolls it back without deactivating.
        String renew = "{\"eventType\":\"RENEW_INSTANCE\",\"orderId\":\"r-1\",\"orderNo\":\"RENEW-1\","
                + "\"userNo\":\"IT-USER-1\",\"appId\":\"" + APP_ID + "\",\"appName\":\"测试\","
                + "\"instanceId\":\"" + platformInstanceId + "\",\"instanceName\":\"实例\","
                + "\"amount\":\"1.00\",\"expireTime\":\"2035-01-01T00:00:00+08:00\",\"message\":\"\"}";
        assertTrue(json(signedPost("/webhook/aixlong", renew, nonce()).body()).path("success").asBoolean());
        JsonNode afterRenew = openApiInstance(platformInstanceId);
        assertNotNull(afterRenew.path("data").path("expireTime").asText());
        String renewalRefund = "{\"eventType\":\"REFUND_RENEWAL_INSTANCE\",\"orderNo\":\"RENEW-1\","
                + "\"refundNo\":\"RF-1\",\"userNo\":\"IT-USER-1\",\"appId\":\"" + APP_ID + "\","
                + "\"instanceId\":\"" + platformInstanceId + "\",\"amount\":\"1.00\","
                + "\"expireTime\":null,\"previousExpireTime\":\"2031-01-01T00:00:00+08:00\","
                + "\"renewalExpireTime\":\"2035-01-01T00:00:00+08:00\",\"reason\":\"renewal_refund\"}";
        assertTrue(json(signedPost("/webhook/aixlong", renewalRefund, nonce()).body())
                .path("success").asBoolean());
        JsonNode afterRefund = openApiInstance(platformInstanceId);
        assertTrue(afterRefund.path("data").path("expireTime").isNull());
        assertEquals("ACTIVE", afterRefund.path("data").path("status").asText());

        // 9. Ordinary refund deactivates the instance and blocks data APIs.
        String deactivate = "{\"eventType\":\"DEACTIVATE_INSTANCE\",\"orderNo\":\"REFUND-1\","
                + "\"refundNo\":\"RF-2\",\"userNo\":\"IT-USER-1\",\"appId\":\"" + APP_ID + "\","
                + "\"instanceId\":\"" + platformInstanceId + "\",\"reason\":\"refund\"}";
        assertTrue(json(signedPost("/webhook/aixlong", deactivate, nonce()).body())
                .path("success").asBoolean());
        int blockedStatus = get("/api/totp/accounts", Map.of("Cookie", userCookie)).statusCode();
        assertTrue(blockedStatus == 401 || blockedStatus == 403);
        assertEquals("DEACTIVATED", openApiInstance(platformInstanceId).path("data").path("status").asText());

        // 10. Open API signature failure is a 401.
        String apiPath = "/api/openapi/instances/" + platformInstanceId;
        String apiTs = String.valueOf(System.currentTimeMillis());
        String apiNonce = nonce();
        HttpResponse<String> badApi = get(apiPath + "?x=1", Map.of(
                "X-Aixlong-App-Id", APP_ID,
                "X-Aixlong-Timestamp", apiTs,
                "X-Aixlong-Nonce", apiNonce,
                "X-Aixlong-Signature", sign("GET\n" + apiPath + "\n?x=1\n" + apiTs + "\n" + apiNonce + "\n")));
        assertEquals(401, badApi.statusCode());

        // 11. A notification arriving before the signed entry is replayed once bound.
        String earlyOrder = "IT-" + UUID.randomUUID();
        String earlyInstance = "IT-INSTANCE-" + UUID.randomUUID();
        assertTrue(json(signedPost("/webhook/aixlong", provision(earlyOrder, "IT-USER-2", ""), nonce()).body())
                .path("success").asBoolean());
        String earlyRenew = "{\"eventType\":\"RENEW_INSTANCE\",\"orderNo\":\"EARLY-RENEW\","
                + "\"userNo\":\"IT-USER-2\",\"appId\":\"" + APP_ID + "\","
                + "\"instanceId\":\"" + earlyInstance + "\",\"expireTime\":\"2039-01-01T00:00:00+08:00\"}";
        assertTrue(json(signedPost("/webhook/aixlong", earlyRenew, nonce()).body())
                .path("success").asBoolean());
        HttpResponse<String> earlyEntry = get(entryUrl(earlyOrder, earlyInstance, "IT-USER-2", "admin"), Map.of());
        assertEquals(302, earlyEntry.statusCode());
        String earlyExpire = openApiInstance(earlyInstance).path("data").path("expireTime").asText();
        assertNotNull(earlyExpire);
        assertFalse(earlyExpire.isBlank());

        // 12. Entry with an expired timestamp is refused without creating a session.
        HttpResponse<String> expiredEntry = get(expiredEntryUrl(orderNo, platformInstanceId, "IT-USER-1"), Map.of());
        assertEquals(302, expiredEntry.statusCode());
        assertTrue(expiredEntry.headers().firstValue("Location").orElse("").contains("error=signature"));
        assertNull(cookie(expiredEntry));

        // 13. Tenant isolation: a second tenant cannot see the first tenant's TOTP account.
        String otherOrder = "IT-" + UUID.randomUUID();
        String otherInstance = "IT-INSTANCE-" + UUID.randomUUID();
        assertTrue(json(signedPost("/webhook/aixlong", provision(otherOrder, "IT-USER-3", ""), nonce()).body())
                .path("success").asBoolean());
        String otherCookie = cookie(get(entryUrl(otherOrder, otherInstance, "IT-USER-3", "app"), Map.of()));
        JsonNode otherSession = json(get("/api/session", Map.of("Cookie", otherCookie)).body());
        String otherCsrf = otherSession.path("csrfToken").asText();
        post("/api/totp/accounts", "{\"label\":\"自己的账号\",\"secret\":\"JBSWY3DPEHPK3PXP\"}",
                Map.of("Cookie", otherCookie, "X-CSRF-Token", otherCsrf));
        JsonNode otherAccounts = json(get("/api/totp/accounts", Map.of("Cookie", otherCookie)).body());
        assertEquals(1, otherAccounts.path("accounts").size());
        assertEquals("自己的账号", otherAccounts.path("accounts").get(0).path("label").asText());

        assertEquals(3, json(get("/api/admin/instances",
                Map.of("Cookie", adminCookie, "X-CSRF-Token", adminCsrf)).body())
                .path("instances").size());

        // 14. orderId-only retries and later orderNo canonicalisation must not create duplicates.
        String orderIdOnly = "ONLY-ID-" + UUID.randomUUID();
        String orderIdUser = "IT-USER-ID-" + UUID.randomUUID();
        String onlyIdBody = "{\"eventType\":\"PROVISION_INSTANCE\",\"orderId\":\"" + orderIdOnly
                + "\",\"userNo\":\"" + orderIdUser + "\",\"appId\":\"" + APP_ID
                + "\",\"appName\":\"集成测试\",\"instanceName\":\"仅订单ID实例\"}";
        assertTrue(json(signedPost("/webhook/aixlong", onlyIdBody, nonce()).body())
                .path("success").asBoolean());
        assertTrue(json(signedPost("/webhook/aixlong", onlyIdBody, nonce()).body())
                .path("success").asBoolean());
        assertEquals(1, countInstancesWithOrder(adminCookie, adminCsrf, orderIdOnly));
        String canonicalOrder = "CANON-" + UUID.randomUUID();
        String canonicalBody = "{\"eventType\":\"PROVISION_INSTANCE\",\"orderId\":\"" + orderIdOnly
                + "\",\"orderNo\":\"" + canonicalOrder + "\",\"userNo\":\"" + orderIdUser
                + "\",\"appId\":\"" + APP_ID + "\",\"appName\":\"集成测试\",\"instanceName\":\"仅订单ID实例\"}";
        assertTrue(json(signedPost("/webhook/aixlong", canonicalBody, nonce()).body())
                .path("success").asBoolean());
        assertEquals(0, countInstancesWithOrder(adminCookie, adminCsrf, orderIdOnly));
        assertEquals(1, countInstancesWithOrder(adminCookie, adminCsrf, canonicalOrder));

        // 15. A placeholder created by an early entry is reconciled to the paid tenant.
        String placeholderOrder = "IT-EARLY-" + UUID.randomUUID();
        String placeholderInstance = "IT-INSTANCE-" + UUID.randomUUID();
        String wrongUser = "IT-USER-WRONG-" + UUID.randomUUID();
        String rightUser = "IT-USER-RIGHT-" + UUID.randomUUID();
        assertEquals(302, get(entryUrl(placeholderOrder, placeholderInstance, wrongUser, "app"),
                Map.of()).statusCode());
        assertTrue(json(signedPost("/webhook/aixlong", provision(placeholderOrder, rightUser, ""), nonce()).body())
                .path("success").asBoolean());
        HttpResponse<String> rightEntry = get(entryUrl(placeholderOrder, placeholderInstance,
                rightUser, "app"), Map.of());
        assertTrue(rightEntry.headers().firstValue("Location").orElse("").contains("/app"));
        JsonNode rightSession = json(get("/api/session",
                Map.of("Cookie", cookie(rightEntry))).body());
        assertEquals(rightUser, rightSession.path("userNo").asText());
        HttpResponse<String> wrongEntry = get(entryUrl(placeholderOrder, placeholderInstance,
                wrongUser, "app"), Map.of());
        assertTrue(wrongEntry.headers().firstValue("Location").orElse("").contains("error=tenant"));
        assertNull(cookie(wrongEntry));

        // 16. A DEACTIVATE that arrived before the entry is replayed and blocks the session.
        String deadOrder = "IT-DEAD-" + UUID.randomUUID();
        String deadInstance = "IT-INSTANCE-" + UUID.randomUUID();
        String deadUser = "IT-USER-DEAD-" + UUID.randomUUID();
        assertTrue(json(signedPost("/webhook/aixlong", provision(deadOrder, deadUser, ""), nonce()).body())
                .path("success").asBoolean());
        String earlyDeactivate = "{\"eventType\":\"DEACTIVATE_INSTANCE\",\"orderNo\":\"" + deadOrder
                + "\",\"userNo\":\"" + deadUser + "\",\"appId\":\"" + APP_ID
                + "\",\"instanceId\":\"" + deadInstance + "\",\"reason\":\"refund\"}";
        assertTrue(json(signedPost("/webhook/aixlong", earlyDeactivate, nonce()).body())
                .path("success").asBoolean());
        HttpResponse<String> deadEntry = get(entryUrl(deadOrder, deadInstance, deadUser, "app"), Map.of());
        assertEquals(302, deadEntry.statusCode());
        assertTrue(deadEntry.headers().firstValue("Location").orElse("").contains("error=deactivated"),
                "Location=" + deadEntry.headers().firstValue("Location").orElse(""));
        assertNull(cookie(deadEntry));
    }

    @Test
    void configCheckRetryWithSameNonceIsRejectedAsSignatureFailure() throws Exception {
        // Reproduces the platform retry case: the first CONFIG_CHECK reaches the business
        // layer and consumes the nonce; a corrected retry with the same nonce is then
        // rejected by replay protection and reported as "签名校验失败".
        String valueNonce = nonce();
        String ts = String.valueOf(System.currentTimeMillis());

        String badBody = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":\"" + APP_ID
                + "\",\"appName\":\"集成测试\"}";
        HttpResponse<String> first = post("/webhook/aixlong", badBody,
                signedHeaders(ts, valueNonce, "CONFIG_CHECK", badBody));
        JsonNode firstResult = json(first.body());
        assertFalse(firstResult.path("success").asBoolean());
        assertEquals("CONFIG_CHECK 缺少 appId / appName / checkId", firstResult.path("message").asText());

        String correctedBody = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":\"" + APP_ID
                + "\",\"appName\":\"集成测试\",\"checkId\":\"retry-check\",\"message\":\"\"}";
        HttpResponse<String> retry = post("/webhook/aixlong", correctedBody,
                signedHeaders(ts, valueNonce, "CONFIG_CHECK", correctedBody));
        JsonNode retryResult = json(retry.body());
        assertFalse(retryResult.path("success").asBoolean());
        assertEquals("签名校验失败", retryResult.path("message").asText());
    }

    private int countInstancesWithOrder(String adminCookie, String csrf, String orderNo) throws Exception {
        JsonNode list = json(get("/api/admin/instances",
                Map.of("Cookie", adminCookie, "X-CSRF-Token", csrf)).body());
        int count = 0;
        for (JsonNode node : list.path("instances")) {
            if (orderNo.equals(node.path("platformOrderNo").asText())) {
                count++;
            }
        }
        return count;
    }

    private JsonNode openApiInstance(String instanceId) throws Exception {
        String path = "/api/openapi/instances/" + instanceId;
        String ts = String.valueOf(System.currentTimeMillis());
        String valueNonce = nonce();
        HttpResponse<String> response = get(path, Map.of(
                "X-Aixlong-App-Id", APP_ID,
                "X-Aixlong-Timestamp", ts,
                "X-Aixlong-Nonce", valueNonce,
                "X-Aixlong-Signature", sign("GET\n" + path + "\n\n" + ts + "\n" + valueNonce + "\n")));
        assertEquals(200, response.statusCode(), response.body());
        return json(response.body());
    }

    private HttpResponse<String> signedPost(String path, String body, String valueNonce) throws Exception {
        return post(path, body, signedHeaders(String.valueOf(System.currentTimeMillis()), valueNonce,
                extractEventType(body), body));
    }

    private Map<String, String> signedHeaders(String ts, String valueNonce, String eventType, String body) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Aixlong-Timestamp", ts);
        headers.put("X-Aixlong-Nonce", valueNonce);
        headers.put("X-Aixlong-Signature", sign(ts + "\n" + valueNonce + "\n" + body));
        return headers;
    }

    private HttpResponse<String> post(String path, String body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri(path));
        builder.header("Content-Type", "application/json");
        headers.forEach(builder::header);
        builder.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> get(String path, Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri(path));
        headers.forEach(builder::header);
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    private String provision(String orderNo, String userNo, String expireTime) {
        return "{\"eventType\":\"PROVISION_INSTANCE\",\"orderId\":\"oid-" + orderNo + "\","
                + "\"orderNo\":\"" + orderNo + "\",\"userNo\":\"" + userNo + "\","
                + "\"user\":{\"userNo\":\"" + userNo + "\",\"nickname\":\"集成测试\","
                + "\"avatar\":\"\",\"mobile\":\"138****0000\",\"email\":\"a***@example.com\"},"
                + "\"appId\":\"" + APP_ID + "\",\"appName\":\"集成测试\","
                + "\"instanceName\":\"测试实例\",\"amount\":\"1.00\","
                + "\"expireTime\":" + (expireTime.isBlank() ? "null" : "\"" + expireTime + "\"") + "}";
    }

    private String entryUrl(String orderNo, String instanceId, String userNo, String entry) {
        String ts = String.valueOf(System.currentTimeMillis());
        String valueNonce = nonce();
        String material = APP_ID + "\n" + instanceId + "\n" + orderNo + "\n" + userNo + "\n"
                + entry + "\n" + ts + "\n" + valueNonce;
        return "/enter?" + "platformAppId=" + enc(APP_ID)
                + "&platformInstanceId=" + enc(instanceId)
                + "&platformOrderNo=" + enc(orderNo)
                + "&platformUserNo=" + enc(userNo)
                + "&platformEntry=" + enc(entry)
                + "&timestamp=" + enc(ts) + "&nonce=" + enc(valueNonce)
                + "&signature=" + enc(sign(material));
    }

    private String expiredEntryUrl(String orderNo, String instanceId, String userNo) {
        String ts = String.valueOf(System.currentTimeMillis() - 10 * 60 * 1000L);
        String valueNonce = nonce();
        String material = APP_ID + "\n" + instanceId + "\n" + orderNo + "\n" + userNo + "\napp\n"
                + ts + "\n" + valueNonce;
        return "/enter?platformAppId=" + enc(APP_ID) + "&platformInstanceId=" + enc(instanceId)
                + "&platformOrderNo=" + enc(orderNo) + "&platformUserNo=" + enc(userNo)
                + "&platformEntry=app&timestamp=" + enc(ts) + "&nonce=" + enc(valueNonce)
                + "&signature=" + enc(sign(material));
    }

    private static String extractEventType(String body) {
        int start = body.indexOf("\"eventType\":\"");
        if (start < 0) {
            return "";
        }
        int from = start + "\"eventType\":\"".length();
        return body.substring(from, body.indexOf('"', from));
    }

    private static String nonce() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String cookie(HttpResponse<String> response) {
        return response.headers().firstValue("Set-Cookie")
                .map(value -> value.split(";", 2)[0])
                .filter(value -> value.length() > value.indexOf('=') + 1)
                .orElse(null);
    }

    private JsonNode json(String body) throws Exception {
        return mapper.readTree(body);
    }

    private static String sign(String material) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(KEY, "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(material.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
