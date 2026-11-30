package local.aix.totp.service;

import com.fasterxml.jackson.databind.JsonNode;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.CallbackEvent;
import local.aix.totp.model.Instance;
import local.aix.totp.repository.CallbackEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.Map;

/** Business handling of the five aixlong webhook event types. */
@Service
public class CallbackService {
    private final AppProperties props;
    private final InstanceService instances;
    private final CallbackEventRepository events;
    private final ExpireTimeParser expireParser;

    public CallbackService(AppProperties props, InstanceService instances,
                           CallbackEventRepository events, ExpireTimeParser expireParser) {
        this.props = props;
        this.instances = instances;
        this.events = events;
        this.expireParser = expireParser;
    }

    public record Result(boolean success, String message, Map<String, Object> extra) {
        public static Result ok(String message) {
            return new Result(true, message, Map.of());
        }

        public static Result ok() {
            return new Result(true, "成功", Map.of());
        }

        public static Result fail(String message) {
            return new Result(false, message, Map.of());
        }

        public Map<String, Object> toMap() {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("success", success);
            body.put("message", message == null ? "" : message);
            body.putAll(extra);
            return body;
        }
    }

    @Transactional
    public Result handle(String eventType, JsonNode body) {
        if (eventType == null || eventType.isBlank()) {
            return Result.fail("缺少 eventType");
        }
        if (body == null || !body.isObject()) {
            return Result.fail("请求体必须是 JSON 对象");
        }
        return switch (eventType.trim().toUpperCase(java.util.Locale.ROOT)) {
            case "CONFIG_CHECK" -> configCheck(body);
            case "PROVISION_INSTANCE" -> provision(body);
            case "RENEW_INSTANCE" -> notification("RENEW_INSTANCE", body);
            case "DEACTIVATE_INSTANCE" -> notification("DEACTIVATE_INSTANCE", body);
            case "REFUND_RENEWAL_INSTANCE" -> notification("REFUND_RENEWAL_INSTANCE", body);
            default -> Result.fail("未知事件类型: " + eventType);
        };
    }

    /** Pre-publish check: never creates a real instance. */
    private Result configCheck(JsonNode body) {
        String appId = text(body, "appId");
        String appName = text(body, "appName");
        String checkId = text(body, "checkId");
        if (appId == null || appName == null || checkId == null) {
            return Result.fail("CONFIG_CHECK 缺少 appId / appName / checkId");
        }
        String configured = props.getAppId();
        if (!configured.isEmpty() && !configured.equals(appId)) {
            return Result.fail("CONFIG_CHECK 的 appId 与系统配置不一致");
        }
        return Result.ok("配置可用");
    }

    /**
     * Critical paid event. No instanceId in the payload: orderNo (or orderId) is the
     * idempotency key. Repeated / concurrent requests return the existing instance.
     */
    private Result provision(JsonNode body) {
        String orderNo = first(text(body, "orderNo"), text(body, "orderId"));
        String userNo = first(text(body, "userNo"), text(nested(body, "user"), "userNo"));
        if (orderNo == null) {
            return Result.fail("PROVISION_INSTANCE 缺少 orderNo / orderId");
        }
        if (userNo == null) {
            return Result.fail("PROVISION_INSTANCE 缺少 userNo");
        }
        Instance instance = instances.provision(
                orderNo,
                text(body, "orderId"),
                userNo,
                text(body, "appId"),
                text(body, "appName"),
                text(body, "instanceName"),
                nested(body, "user") == null ? null : nested(body, "user").toString(),
                amount(body),
                expireParser.parse(body.get("expireTime")));

        String key = "PROVISION_INSTANCE|" + orderNo;
        events.insertIfAbsent("PROVISION_INSTANCE", key, null, orderNo, userNo, "SUCCESS",
                "{\"success\":true}", System.currentTimeMillis());

        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("instanceUrl", props.getInstanceUrl());
        return new Result(true, "实例开通成功", extra);
    }

    /** Renewal, deactivation and renewal-refund are notifications, never provisioning. */
    private Result notification(String eventType, JsonNode body) {
        String instanceId = text(body, "instanceId");
        if (instanceId == null) {
            return Result.fail(eventType + " 缺少 instanceId");
        }
        String orderNo = first(text(body, "orderNo"), text(body, "orderId"));
        String userNo = first(text(body, "userNo"), text(nested(body, "user"), "userNo"));
        String refundNo = text(body, "refundNo");
        String key = eventType + "|" + instanceId + "|" + (orderNo == null ? "" : orderNo)
                + "|" + (refundNo == null ? "" : refundNo);

        Long eventId = events.insertIfAbsent(eventType, key, instanceId, orderNo, userNo,
                "PENDING_BINDING", body.toString(), System.currentTimeMillis());
        if (eventId == null) {
            return Result.ok("重复事件已忽略");
        }
        Instance instance = instances.findByPlatformInstanceId(instanceId);
        if (instance == null) {
            // Defer until the signed entry supplies the platformInstanceId binding.
            return Result.ok("事件已记录，等待实例绑定");
        }
        instances.applyNotification(eventType, instance, body);
        events.markStatus(eventId, "SUCCESS", "{\"success\":true}", null, System.currentTimeMillis());
        return Result.ok();
    }

    private static JsonNode nested(JsonNode body, String field) {
        JsonNode node = body == null ? null : body.get(field);
        return node == null || node.isNull() ? null : node;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        String text = value.isValueNode() ? value.asText() : value.toString();
        return text.isBlank() ? null : text.trim();
    }

    private static String first(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private static BigDecimal amount(JsonNode body) {
        JsonNode node = body.get("amount");
        if (node == null || node.isNull()) {
            return null;
        }
        try {
            return node.isNumber() ? node.decimalValue() : new BigDecimal(node.asText().trim());
        } catch (RuntimeException e) {
            return null;
        }
    }
}
