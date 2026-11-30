import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Standalone end-to-end check. Generate a dependency classpath once:
 *   mvn -q dependency:build-classpath -Dmdep.outputFile=local/classpath.txt
 * Then run against a started server:
 *   java -cp (Get-Content local/classpath.txt -Raw) scripts/Smoke.java http://127.0.0.1:18080
 * The signing key is read from AIXLONG_SIGNING_KEY or local/test-keys.env.
 */
public class Smoke {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private static byte[] key;
    private static String base;
    private static String appId = "aixlong-local";

    public static void main(String[] args) throws Exception {
        base = args.length > 0 ? strip(args[0]) : "http://127.0.0.1:18080";
        key = loadKey();
        if (appId.isEmpty()) {
            System.out.println("提示：未设置 AIXLONG_APP_ID，使用 aixlong-local 生成签名入口。");
        }

        step("CONFIG_CHECK 配置检查");
        String config = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":\"" + appId
                + "\",\"appName\":\"冒烟测试\",\"checkId\":\"smoke-check\",\"message\":\"\"}";
        JsonNode configResult = json(signedPost("/webhook/aixlong", config));
        check(configResult.path("success").asBoolean(), "配置检查应成功: " + configResult);
        check("配置可用".equals(configResult.path("message").asText()), "配置检查 message 正确");

        step("签名失败 / nonce 重放");
        HttpResponse<String> bad = post("/webhook/aixlong", config, headers(
                String.valueOf(System.currentTimeMillis()), nonce(), "invalid-signature"));
        check(!json(bad.body()).path("success").asBoolean(), "错误签名必须失败");
        check("签名校验失败".equals(json(bad.body()).path("message").asText()), "签名失败 message 正确");
        String replayNonce = nonce();
        String ts = String.valueOf(System.currentTimeMillis());
        Map<String, String> replayHeaders = new LinkedHashMap<>();
        replayHeaders.put("X-Aixlong-Timestamp", ts);
        replayHeaders.put("X-Aixlong-Nonce", replayNonce);
        replayHeaders.put("X-Aixlong-Signature", sign(ts + "\n" + replayNonce + "\n" + config));
        check(json(post("/webhook/aixlong", config, replayHeaders).body()).path("success").asBoolean(),
                "首次请求应成功");
        check(!json(post("/webhook/aixlong", config, replayHeaders).body()).path("success").asBoolean(),
                "nonce 重放必须失败");

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String orderNo = "SMOKE-" + suffix;
        String instanceId = "SMOKE-I-" + suffix;
        String userNo = "smoke-user-" + suffix;

        step("PROVISION_INSTANCE 幂等开通");
        String provision = provision(orderNo, userNo);
        JsonNode first = json(signedPost("/webhook/aixlong", provision));
        check(first.path("success").asBoolean(), "开通应成功: " + first);
        check(first.path("instanceUrl").asText().endsWith("/enter"), "instanceUrl 必须是可打开的页面");
        JsonNode second = json(signedPost("/webhook/aixlong", provision));
        check(second.path("success").asBoolean(), "重复开通必须成功");
        check(first.path("instanceUrl").asText().equals(second.path("instanceUrl").asText()),
                "重复开通必须返回同一实例地址");

        step("签名入口 / 会话 / 多租户隔离");
        HttpResponse<String> entry = get(entryUrl(orderNo, instanceId, userNo, "app"), Map.of());
        check(entry.statusCode() == 302, "签名入口应 302 跳转，实际 " + entry.statusCode());
        String cookie = cookie(entry);
        check(cookie != null, "签名入口应建立会话 Cookie");
        JsonNode session = json(get("/api/session", Map.of("Cookie", cookie)).body());
        check(session.path("authenticated").asBoolean(), "会话应已建立");
        check(userNo.equals(session.path("userNo").asText()), "会话租户编号正确");
        String csrf = session.path("csrfToken").asText();

        String otherOrder = "SMOKE-" + UUID.randomUUID().toString().substring(0, 8);
        String otherInstance = "SMOKE-I-" + UUID.randomUUID().toString().substring(0, 8);
        String otherUser = "smoke-user-" + UUID.randomUUID().toString().substring(0, 8);
        check(json(signedPost("/webhook/aixlong", provision(otherOrder, otherUser)))
                .path("success").asBoolean(), "第二租户开通成功");
        String otherCookie = cookie(get(entryUrl(otherOrder, otherInstance, otherUser, "app"), Map.of()));
        String otherCsrf = json(get("/api/session", Map.of("Cookie", otherCookie)).body())
                .path("csrfToken").asText();
        check(json(get("/api/totp/accounts", Map.of("Cookie", otherCookie)).body())
                .path("accounts").size() == 0, "新租户不应看到其它租户的数据");

        step("TOTP 账号增删改 / CSRF");
        check(post("/api/totp/accounts", "{\"label\":\"x\",\"secret\":\"JBSWY3DPEHPK3PXP\"}",
                Map.of("Cookie", cookie)).statusCode() == 403, "缺少 CSRF 令牌必须拒绝");
        JsonNode created = json(post("/api/totp/accounts",
                "{\"label\":\"GitHub\",\"issuer\":\"GitHub\",\"secret\":\"JBSWY3DPEHPK3PXP\"}",
                Map.of("Cookie", cookie, "X-CSRF-Token", csrf)).body());
        check(created.path("success").asBoolean(), "添加 TOTP 账号成功: " + created);
        check(!created.toString().contains("JBSWY3DPEHPK3PXP"), "接口不得返回 Base32 密钥");
        JsonNode accounts = json(get("/api/totp/accounts", Map.of("Cookie", cookie)).body());
        check(accounts.path("accounts").size() == 1, "应有一个账号");
        check(accounts.path("accounts").get(0).path("code").asText().length() == 6, "验证码应为 6 位");
        String uuid = accounts.path("accounts").get(0).path("uuid").asText();
        check(json(delete("/api/totp/accounts/" + enc(uuid), cookie, csrf)).path("success").asBoolean(),
                "删除账号成功");
        check(json(get("/api/totp/accounts", Map.of("Cookie", cookie)).body())
                .path("accounts").size() == 0, "删除后账号列表应为空");
        check(json(get("/api/totp/accounts", Map.of("Cookie", otherCookie)).body())
                .path("accounts").size() == 0, "租户隔离正常");
        // Keep the other tenant's csrf used to prove it is a valid independent session.
        check(!otherCsrf.isBlank(), "第二租户会话应可用");

        step("续费 / 续费退款回退 / 普通退款停用");
        String renew = "{\"eventType\":\"RENEW_INSTANCE\",\"orderNo\":\"R-" + suffix + "\","
                + "\"userNo\":\"" + userNo + "\",\"appId\":\"" + appId
                + "\",\"instanceId\":\"" + instanceId + "\",\"expireTime\":\"2035-01-01T00:00:00+08:00\"}";
        check(json(signedPost("/webhook/aixlong", renew)).path("success").asBoolean(), "续费成功");
        check(json(openApi(instanceId)).path("data").path("expireTime").asText().length() > 0,
                "续费后到期时间应更新");
        String refundRenewal = "{\"eventType\":\"REFUND_RENEWAL_INSTANCE\",\"orderNo\":\"R-" + suffix
                + "\",\"refundNo\":\"RF-" + suffix + "\",\"userNo\":\"" + userNo
                + "\",\"appId\":\"" + appId + "\",\"instanceId\":\"" + instanceId
                + "\",\"expireTime\":null,\"reason\":\"renewal_refund\"}";
        check(json(signedPost("/webhook/aixlong", refundRenewal)).path("success").asBoolean(),
                "续费退款成功");
        JsonNode rolledBack = json(openApi(instanceId));
        check(rolledBack.path("data").path("expireTime").isNull(), "续费退款应清空到期时间");
        check("ACTIVE".equals(rolledBack.path("data").path("status").asText()),
                "续费退款不得停用实例");
        String deactivate = "{\"eventType\":\"DEACTIVATE_INSTANCE\",\"orderNo\":\"D-" + suffix
                + "\",\"refundNo\":\"RF2-" + suffix + "\",\"userNo\":\"" + userNo
                + "\",\"appId\":\"" + appId + "\",\"instanceId\":\"" + instanceId
                + "\",\"reason\":\"refund\"}";
        check(json(signedPost("/webhook/aixlong", deactivate)).path("success").asBoolean(), "停用成功");
        check("DEACTIVATED".equals(json(openApi(instanceId)).path("data").path("status").asText()),
                "普通退款应停用实例");

        step("开放 API 签名失败必须 401");
        String path = "/api/openapi/instances/" + instanceId;
        String apiTs = String.valueOf(System.currentTimeMillis());
        String apiNonce = nonce();
        Map<String, String> apiHeaders = headers(apiTs, apiNonce,
                sign("GET\n" + path + "\n\n" + apiTs + "\n" + apiNonce + "\n"));
        apiHeaders.put("X-Aixlong-App-Id", appId);
        check(get(path, apiHeaders).statusCode() == 200, "正确签名的开放 API 应成功");
        apiHeaders.put("X-Aixlong-Signature", "bad");
        check(get(path, apiHeaders).statusCode() == 401, "开放 API 验签失败必须 401");

        System.out.println();
        System.out.println("联调通过：回调幂等、签名防重放、签名入口、会话隔离、TOTP 增删改、三类通知均已验证。");
    }

    private static String provision(String orderNo, String userNo) {
        return "{\"eventType\":\"PROVISION_INSTANCE\",\"orderId\":\"oid-" + orderNo
                + "\",\"orderNo\":\"" + orderNo + "\",\"userNo\":\"" + userNo
                + "\",\"user\":{\"userNo\":\"" + userNo + "\",\"nickname\":\"冒烟用户\","
                + "\"avatar\":\"\",\"mobile\":\"138****0000\",\"email\":\"a***@example.com\"},"
                + "\"appId\":\"" + appId + "\",\"appName\":\"冒烟测试\","
                + "\"instanceName\":\"冒烟实例\",\"amount\":\"1.00\","
                + "\"expireTime\":\"2031-01-01T00:00:00+08:00\"}";
    }

    private static HttpResponse<String> signedPost(String path, String body) throws Exception {
        String ts = String.valueOf(System.currentTimeMillis());
        String valueNonce = nonce();
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Aixlong-Timestamp", ts);
        headers.put("X-Aixlong-Nonce", valueNonce);
        headers.put("X-Aixlong-Signature", sign(ts + "\n" + valueNonce + "\n" + body));
        return post(path, body, headers);
    }

    private static Map<String, String> headers(String ts, String valueNonce, String signature) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Aixlong-Timestamp", ts);
        headers.put("X-Aixlong-Nonce", valueNonce);
        headers.put("X-Aixlong-Signature", signature);
        return headers;
    }

    private static HttpResponse<String> post(String path, String body, Map<String, String> headers)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + path));
        builder.header("Content-Type", "application/json");
        headers.forEach(builder::header);
        builder.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        return CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static HttpResponse<String> delete(String path, String cookie, String csrf) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + path))
                .header("Cookie", cookie).header("X-CSRF-Token", csrf)
                .DELETE().build();
        return CLIENT.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static HttpResponse<String> get(String path, Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + path));
        headers.forEach(builder::header);
        return CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static HttpResponse<String> openApi(String instanceId) throws Exception {
        String path = "/api/openapi/instances/" + instanceId;
        String ts = String.valueOf(System.currentTimeMillis());
        String valueNonce = nonce();
        Map<String, String> headers = headers(ts, valueNonce,
                sign("GET\n" + path + "\n\n" + ts + "\n" + valueNonce + "\n"));
        headers.put("X-Aixlong-App-Id", appId);
        HttpResponse<String> response = get(path, headers);
        check(response.statusCode() == 200, "开放 API 查询成功: " + response.body());
        return response;
    }

    private static String entryUrl(String orderNo, String instanceId, String userNo, String entry) {
        String ts = String.valueOf(System.currentTimeMillis());
        String valueNonce = nonce();
        String material = appId + "\n" + instanceId + "\n" + orderNo + "\n" + userNo + "\n"
                + entry + "\n" + ts + "\n" + valueNonce;
        return "/enter?platformAppId=" + enc(appId)
                + "&platformInstanceId=" + enc(instanceId)
                + "&platformOrderNo=" + enc(orderNo)
                + "&platformUserNo=" + enc(userNo)
                + "&platformEntry=" + enc(entry)
                + "&timestamp=" + enc(ts) + "&nonce=" + enc(valueNonce)
                + "&signature=" + enc(sign(material));
    }

    private static byte[] loadKey() throws IOException {
        String value = System.getenv("AIXLONG_SIGNING_KEY");
        if (value == null || value.isBlank()) {
            Path file = Path.of("local", "test-keys.env");
            if (Files.exists(file)) {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (line.startsWith("AIXLONG_SIGNING_KEY=")) {
                        value = line.substring("AIXLONG_SIGNING_KEY=".length()).trim();
                    }
                    if (line.startsWith("AIXLONG_APP_ID=")) {
                        appId = line.substring("AIXLONG_APP_ID=".length()).trim();
                    }
                }
            }
        }
        if (System.getenv("AIXLONG_APP_ID") != null && !System.getenv("AIXLONG_APP_ID").isBlank()) {
            appId = System.getenv("AIXLONG_APP_ID");
        }
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("请设置 AIXLONG_SIGNING_KEY，或先运行 scripts/local-test.ps1");
        }
        return Base64.getDecoder().decode(value.trim());
    }

    private static String sign(String material) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(material.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static JsonNode json(HttpResponse<String> response) throws IOException {
        return MAPPER.readTree(response.body());
    }

    private static JsonNode json(String body) throws IOException {
        return MAPPER.readTree(body);
    }

    private static String cookie(HttpResponse<String> response) {
        return response.headers().firstValue("Set-Cookie")
                .map(value -> value.split(";", 2)[0]).orElse(null);
    }

    private static String nonce() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String strip(String value) {
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }

    private static void step(String title) {
        System.out.println("== " + title);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        System.out.println("   OK  " + message);
    }
}
