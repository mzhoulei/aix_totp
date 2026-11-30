package local.aix.totp.repository;

import local.aix.totp.model.CallbackEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class CallbackEventRepository {
    private static final String COLUMNS =
            "id, event_type, idempotency_key, platform_instance_id, platform_order_no, platform_user_no, "
                    + "status, payload_json, response_json, error_message, created_at, updated_at";

    private final JdbcTemplate jdbc;
    private final RowMapper<CallbackEvent> mapper = (rs, row) -> new CallbackEvent(
            rs.getLong("id"),
            rs.getString("event_type"),
            rs.getString("idempotency_key"),
            rs.getString("platform_instance_id"),
            rs.getString("platform_order_no"),
            rs.getString("platform_user_no"),
            rs.getString("status"),
            rs.getString("payload_json"),
            rs.getString("response_json"),
            rs.getString("error_message"),
            rs.getLong("created_at"),
            rs.getLong("updated_at"));

    public CallbackEventRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Database-level idempotency. Returns null when the key was already recorded. */
    public Long insertIfAbsent(String eventType, String key, String instanceId, String orderNo,
                               String userNo, String status, String payloadJson, long now) {
        int count = jdbc.update("INSERT IGNORE INTO aix_callback_event(event_type, idempotency_key, "
                        + "platform_instance_id, platform_order_no, platform_user_no, status, payload_json, "
                        + "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                eventType, key, instanceId, orderNo, userNo, status, payloadJson, now, now);
        if (count == 0) {
            return null;
        }
        CallbackEvent saved = findByKey(key);
        return saved == null ? null : saved.id();
    }

    public CallbackEvent findByKey(String key) {
        List<CallbackEvent> values = jdbc.query(
                "SELECT " + COLUMNS + " FROM aix_callback_event WHERE idempotency_key = ?", mapper, key);
        return values.isEmpty() ? null : values.get(0);
    }

    public List<CallbackEvent> findPendingByPlatformInstanceId(String platformInstanceId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM aix_callback_event "
                        + "WHERE platform_instance_id = ? AND status = 'PENDING_BINDING' ORDER BY id ASC",
                mapper, platformInstanceId);
    }

    public void markStatus(long id, String status, String responseJson, String error, long now) {
        jdbc.update("UPDATE aix_callback_event SET status = ?, response_json = COALESCE(?, response_json), "
                        + "error_message = ?, updated_at = ? WHERE id = ?",
                status, responseJson, error, now, id);
    }

    public List<CallbackEvent> findRecent(int limit) {
        return jdbc.query("SELECT " + COLUMNS + " FROM aix_callback_event ORDER BY id DESC LIMIT " + limit, mapper);
    }
}
