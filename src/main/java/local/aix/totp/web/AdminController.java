package local.aix.totp.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.AppSession;
import local.aix.totp.model.Instance;
import local.aix.totp.security.SignatureService;
import local.aix.totp.service.CallbackService;
import local.aix.totp.service.CryptoService;
import local.aix.totp.service.InstanceService;
import local.aix.totp.service.SessionService;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Opt-in LOCAL administrator console. Disabled unless LOCAL_ADMIN_ENABLED=true.
 * It exists solely to verify functionality without the marketplace; never expose it
 * publicly in production.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {
    private final AppProperties props;
    private final SessionService sessions;
    private final InstanceService instances;
    private final CallbackService callbacks;
    private final SignatureService signatures;
    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public AdminController(AppProperties props, SessionService sessions, InstanceService instances,
                           CallbackService callbacks, SignatureService signatures, JdbcTemplate jdbc,
                           ObjectMapper objectMapper) {
        this.props = props;
        this.sessions = sessions;
        this.instances = instances;
        this.callbacks = callbacks;
        this.signatures = signatures;
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, Object> payload,
                                     HttpServletRequest request, HttpServletResponse response) {
        requireEnabled();
        String password = str(payload, "password");
        byte[] expected = props.getAdminPasswordHash();
        byte[] supplied = (password == null || expected == null)
                ? new byte[0] : props.sha256("aix-local-admin\u0000" + password);
        if (!CryptoService.constantEquals(expected == null ? new byte[0] : expected, supplied)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "管理员密码错误");
        }
        SessionService.NewSession session = sessions.create(SessionService.LOCAL_ADMIN_USER, null, "ADMIN");
        sessions.writeAdminCookie(response, session.rawToken());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("csrfToken", session.session().csrfToken());
        return body;
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest request, HttpServletResponse response) {
        sessions.invalidate(sessions.readCookie(request, SessionService.ADMIN_COOKIE));
        sessions.clearAdminCookie(response);
        return Map.of("success", true);
    }

    @GetMapping("/instances")
    public Map<String, Object> instances() {
        requireEnabled();
        var list = instances.findAll().stream().map(instance -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", instance.id());
            row.put("platformOrderNo", instance.platformOrderNo());
            row.put("platformOrderId", instance.platformOrderId());
            row.put("platformInstanceId", instance.platformInstanceId());
            row.put("platformUserNo", instance.platformUserNo());
            row.put("appId", instance.appId());
            row.put("appName", instance.appName());
            row.put("instanceName", instance.instanceName());
            row.put("status", instance.status());
            row.put("expireTime", instance.expireTime());
            row.put("createdAt", instance.createdAt());
            return row;
        }).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("instances", list);
        return body;
    }

    @GetMapping("/events")
    public Map<String, Object> events() {
        requireEnabled();
        var list = jdbc.queryForList("SELECT id, event_type, platform_instance_id, platform_order_no, "
                + "status, error_message, created_at FROM aix_callback_event ORDER BY id DESC LIMIT 200");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("events", list);
        return body;
    }

    @GetMapping("/alerts")
    public Map<String, Object> alerts() {
        requireEnabled();
        var list = jdbc.queryForList("SELECT kind, detail, client_ip, created_at "
                + "FROM aix_security_alert ORDER BY id DESC LIMIT 200");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("alerts", list);
        return body;
    }

    /** Server-side simulation of a signed callback; the signing key is never sent to the browser. */
    @PostMapping("/simulate")
    public Map<String, Object> simulate(@RequestBody Map<String, Object> payload) {
        requireEnabled();
        String eventType = str(payload, "eventType");
        Object rawPayload = payload.get("payload");
        JsonNode body = rawPayload == null ? objectMapper.createObjectNode() : objectMapper.valueToTree(rawPayload);
        return callbacks.handle(eventType, body).toMap();
    }

    /** Builds a correctly signed entry URL for local verification. */
    @PostMapping("/entry-link")
    public Map<String, Object> entryLink(@RequestBody Map<String, Object> payload) {
        requireEnabled();
        String orderNo = str(payload, "platformOrderNo");
        Instance instance = orderNo == null ? null : instances.findByOrderNo(orderNo);
        if (instance == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "开通订单不存在");
        }
        String instanceId = str(payload, "platformInstanceId");
        String warning = null;
        if (instanceId == null && instance.platformInstanceId() != null) {
            instanceId = instance.platformInstanceId();
        }
        if (instanceId == null) {
            instanceId = "local-test-" + instance.platformOrderNo();
            warning = "实例尚未绑定平台实例 ID，使用了本地测试 ID；正式联调请使用平台签名入口";
        }
        String appId = props.getAppId().isEmpty()
                ? (instance.appId() == null ? "aixlong-local" : instance.appId()) : props.getAppId();
        String userNo = str(payload, "platformUserNo");
        if (userNo == null) {
            userNo = instance.platformUserNo();
        }
        String entry = str(payload, "platformEntry");
        if (entry == null) {
            entry = "app";
        }
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String signature = signatures.signEntry(appId, instanceId, instance.platformOrderNo(),
                userNo, entry, timestamp, nonce);
        String url = props.getPublicOrigin() + "/enter?"
                + "platformAppId=" + enc(appId)
                + "&platformInstanceId=" + enc(instanceId)
                + "&platformOrderNo=" + enc(instance.platformOrderNo())
                + "&platformUserNo=" + enc(userNo)
                + "&platformEntry=" + enc(entry)
                + "&timestamp=" + enc(timestamp)
                + "&nonce=" + enc(nonce)
                + "&signature=" + enc(signature);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("url", url);
        if (warning != null) {
            body.put("warning", warning);
        }
        return body;
    }

    /** Impersonate a tenant locally so the user UI can be verified end to end. */
    @PostMapping("/impersonate")
    public Map<String, Object> impersonate(@RequestBody Map<String, Object> payload,
                                           HttpServletResponse response) {
        requireEnabled();
        Object rawId = payload.get("instanceId");
        long id;
        try {
            id = Long.parseLong(String.valueOf(rawId));
        } catch (RuntimeException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "instanceId 无效");
        }
        Instance instance = instances.findById(id);
        if (instance == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "实例不存在");
        }
        SessionService.NewSession session = sessions.create(instance.platformUserNo(), instance.id(), "USER");
        sessions.writeUserCookie(response, session.rawToken());
        return Map.of("success", true);
    }

    private void requireEnabled() {
        if (!props.isLocalAdminEnabled()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "本地管理员未启用");
        }
    }

    private static String enc(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }

    private static String str(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        return value == null || value.toString().isBlank() ? null : value.toString().trim();
    }
}
