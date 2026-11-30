package local.aix.totp.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import local.aix.totp.config.AppProperties;
import local.aix.totp.model.AppSession;
import local.aix.totp.model.CallbackEvent;
import local.aix.totp.model.Instance;
import local.aix.totp.repository.CallbackEventRepository;
import local.aix.totp.repository.InstanceRepository;
import local.aix.totp.security.SecurityAlertService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.List;

/** Instance lifecycle with database-level idempotency and out-of-order event handling. */
@Service
public class InstanceService {
    private static final Logger log = LoggerFactory.getLogger(InstanceService.class);

    private final InstanceRepository repository;
    private final CallbackEventRepository events;
    private final SessionService sessions;
    private final ExpireTimeParser expireParser;
    private final SecurityAlertService alerts;
    private final ObjectMapper objectMapper;
    private final AppProperties props;

    public InstanceService(InstanceRepository repository, CallbackEventRepository events,
                           SessionService sessions, ExpireTimeParser expireParser,
                           SecurityAlertService alerts, ObjectMapper objectMapper, AppProperties props) {
        this.repository = repository;
        this.events = events;
        this.sessions = sessions;
        this.expireParser = expireParser;
        this.alerts = alerts;
        this.objectMapper = objectMapper;
        this.props = props;
    }

    public Instance findById(long id) {
        return repository.findById(id);
    }

    public Instance findByOrderNo(String orderNo) {
        return repository.findByOrderNo(orderNo);
    }

    public Instance findByPlatformInstanceId(String platformInstanceId) {
        return repository.findByPlatformInstanceId(platformInstanceId);
    }

    public java.util.List<Instance> findAll() {
        return repository.findAll();
    }

    /**
     * One paid provision order maps to exactly one instance. The platform does NOT send
     * instanceId here, so orderNo (fallback orderId) is the only idempotency key.
     */
    @Transactional
    public Instance provision(String orderNo, String orderId, String userNo, String appId,
                              String appName, String instanceName, String userInfoJson,
                              BigDecimal amount, Long expireTime) {
        long now = System.currentTimeMillis();
        Instance existing = findForUpdate(orderNo, orderId);
        if (existing == null) {
            try {
                long id = repository.insert(orderNo, orderId, null, userNo, appId, appName,
                        instanceName, userInfoJson, amount, expireTime, "ACTIVE", now);
                return repository.findById(id);
            } catch (DuplicateKeyException e) {
                existing = findForUpdate(orderNo, orderId);
            } catch (SQLException e) {
                throw new IllegalStateException("创建实例失败", e);
            }
        }
        if (existing == null) {
            throw new IllegalStateException("并发开通冲突，请重试");
        }

        // A retry may carry only one of the two platform order identifiers. Keep both on
        // the canonical row so later callbacks/entries resolve to the same instance.
        if (orderNo != null || orderId != null) {
            Instance conflict = orderNo == null ? null : repository.findByOrderNo(orderNo);
            if (conflict != null && conflict.id() != existing.id()) {
                alerts.record("ORDER_NO_CONFLICT",
                        "开通订单号已属于另一实例，保留原绑定并跳过标识更新", null);
            } else {
                try {
                    repository.updateOrderIdentity(existing.id(), orderNo, orderId, now);
                } catch (DuplicateKeyException e) {
                    alerts.record("ORDER_ID_CONFLICT",
                            "开通订单 ID 已属于另一实例，保留原绑定并跳过标识更新", null);
                }
            }
            existing = repository.findById(existing.id());
        }

        if (!userNo.equals(existing.platformUserNo())) {
            if (existing.isPending()) {
                // An early signed entry created this placeholder under another tenant.
                // The paid callback is authoritative: reconcile it before activation.
                alerts.record("PROVISION_TENANT_RECONCILED",
                        "占位实例租户与开通回调不一致，已按开通回调修正并清除旧租户会话", null);
                sessions.clearAllForUser(existing.platformUserNo());
                repository.reassignTenant(existing.id(), userNo, now);
                existing = repository.findById(existing.id());
            } else {
                alerts.record("PROVISION_TENANT_MISMATCH",
                        "开通回调租户与已激活实例不一致，拒绝变更租户", null);
                throw new IllegalArgumentException("PROVISION_INSTANCE 租户与已有实例不一致");
            }
        }

        if (existing.isPending()) {
            repository.activate(existing.id(), appId, appName, instanceName, userInfoJson,
                    amount, expireTime, now);
            return repository.findById(existing.id());
        }
        return existing;
    }

    private Instance findForUpdate(String orderNo, String orderId) {
        Instance existing = orderNo == null ? null : repository.findByOrderNoForUpdate(orderNo);
        if (existing == null && orderId != null) {
            existing = repository.findByOrderIdForUpdate(orderId);
        }
        return existing;
    }

    /**
     * A signed entry can arrive before PROVISION_INSTANCE. Create a placeholder so that
     * the user is never told "instance does not exist"; the callback will activate it.
     */
    @Transactional
    public Instance findOrCreatePending(String orderNo, String userNo, String appId) {
        long now = System.currentTimeMillis();
        Instance existing = repository.findByOrderNoForUpdate(orderNo);
        if (existing != null) {
            return existing;
        }
        try {
            long id = repository.insert(orderNo, null, null, userNo, appId, null, null, null,
                    null, null, "PENDING_PROVISION", now);
            return repository.findById(id);
        } catch (DuplicateKeyException e) {
            existing = repository.findByOrderNoForUpdate(orderNo);
            if (existing != null) {
                return existing;
            }
            throw new IllegalStateException("并发创建占位实例失败");
        } catch (SQLException e) {
            throw new IllegalStateException("创建占位实例失败", e);
        }
    }

    /**
     * Binds platformInstanceId from a verified signed entry. Notification callbacks do not
     * carry instanceId at provisioning time, so this is the only reliable binding point.
     */
    @Transactional
    public void bindPlatformInstanceId(Instance instance, String platformInstanceId) {
        if (platformInstanceId == null || platformInstanceId.isBlank()) {
            return;
        }
        Instance owner = repository.findByPlatformInstanceId(platformInstanceId);
        if (owner != null && owner.id() != instance.id()) {
            alerts.record("PLATFORM_INSTANCE_ID_CONFLICT",
                    "平台实例 ID 已属于另一开通订单，本次不覆盖绑定", null);
            return;
        }
        if (platformInstanceId.equals(instance.platformInstanceId())) {
            drainPending(platformInstanceId, instance);
            return;
        }
        if (instance.platformInstanceId() != null) {
            alerts.record("PLATFORM_INSTANCE_ID_CHANGED",
                    "签名入口携带的实例 ID 与本地绑定不一致，保留原绑定", null);
            return;
        }
        repository.bindPlatformInstanceId(instance.id(), platformInstanceId, System.currentTimeMillis());
        drainPending(platformInstanceId, repository.findById(instance.id()));
    }

    /** Apply notifications that arrived before the instanceId could be bound. */
    private void drainPending(String platformInstanceId, Instance instance) {
        List<CallbackEvent> pending = events.findPendingByPlatformInstanceId(platformInstanceId);
        for (CallbackEvent event : pending) {
            try {
                JsonNode payload = objectMapper.readTree(event.payloadJson());
                applyNotification(event.eventType(), repository.findById(instance.id()), payload);
                events.markStatus(event.id(), "SUCCESS", "{\"success\":true}", null,
                        System.currentTimeMillis());
            } catch (Exception e) {
                log.warn("回放待绑定事件 {} 失败: {}", event.id(), e.getMessage());
                events.markStatus(event.id(), "FAILED", null, truncate(e.getMessage()),
                        System.currentTimeMillis());
            }
        }
    }

    /** Reuse the exact same state transition for direct callbacks and deferred replay. */
    @Transactional
    public void applyNotification(String eventType, Instance instance, JsonNode payload) {
        if (instance == null) {
            return;
        }
        long now = System.currentTimeMillis();
        switch (eventType) {
            case "RENEW_INSTANCE", "REFUND_RENEWAL_INSTANCE" -> repository.updateExpireTime(
                    instance.id(), expireParser.parse(payload.get("expireTime")), now);
            case "DEACTIVATE_INSTANCE" -> {
                repository.deactivate(instance.id(), now);
                sessions.clearByInstance(instance.id());
            }
            default -> log.warn("忽略未知通知事件类型: {}", eventType);
        }
    }

    private static String truncate(String value) {
        if (value == null) {
            return "";
        }
        return value.length() > 500 ? value.substring(0, 500) : value;
    }

    public String tenantOf(long instanceId) {
        Instance instance = repository.findById(instanceId);
        return instance == null ? null : instance.platformUserNo();
    }
}
