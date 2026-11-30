package local.aix.totp.repository;

import local.aix.totp.model.Instance;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

import java.math.BigDecimal;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

@Repository
public class InstanceRepository {
    private static final String COLUMNS =
            "id, platform_order_no, platform_order_id, platform_instance_id, platform_user_no, "
                    + "app_id, app_name, instance_name, user_info_json, amount, expire_time, "
                    + "status, created_at, updated_at";

    private final JdbcTemplate jdbc;
    private final RowMapper<Instance> mapper = (rs, row) -> new Instance(
            rs.getLong("id"),
            rs.getString("platform_order_no"),
            rs.getString("platform_order_id"),
            rs.getString("platform_instance_id"),
            rs.getString("platform_user_no"),
            rs.getString("app_id"),
            rs.getString("app_name"),
            rs.getString("instance_name"),
            rs.getString("user_info_json"),
            rs.getBigDecimal("amount"),
            getNullableLong(rs, "expire_time"),
            rs.getString("status"),
            rs.getLong("created_at"),
            rs.getLong("updated_at"));

    public InstanceRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Instance findById(long id) {
        return first(jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE id = ?", mapper, id));
    }

    public Instance findByOrderNo(String orderNo) {
        return first(jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE platform_order_no = ?",
                mapper, orderNo));
    }

    /** Locking read used to resolve concurrent provisioning of the same order. */
    public Instance findByOrderNoForUpdate(String orderNo) {
        return first(jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE platform_order_no = ? FOR UPDATE",
                mapper, orderNo));
    }

    /** Second idempotency identifier: the platform may retry with orderId only. */
    public Instance findByOrderIdForUpdate(String orderId) {
        return first(jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE platform_order_id = ? FOR UPDATE",
                mapper, orderId));
    }

    public Instance findByPlatformInstanceId(String platformInstanceId) {
        return first(jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE platform_instance_id = ?",
                mapper, platformInstanceId));
    }

    public List<Instance> findByUserNo(String userNo) {
        return jdbc.query("SELECT " + COLUMNS + " FROM aix_instance WHERE platform_user_no = ? ORDER BY id DESC",
                mapper, userNo);
    }

    public List<Instance> findAll() {
        return jdbc.query("SELECT " + COLUMNS + " FROM aix_instance ORDER BY id DESC LIMIT 500", mapper);
    }

    public long insert(String orderNo, String orderId, String platformInstanceId, String userNo,
                       String appId, String appName, String instanceName, String userInfoJson,
                       BigDecimal amount, Long expireTime, String status, long now) throws SQLException {
        KeyHolder keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO aix_instance(platform_order_no, platform_order_id, platform_instance_id, "
                            + "platform_user_no, app_id, app_name, instance_name, user_info_json, amount, "
                            + "expire_time, status, created_at, updated_at) "
                            + "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    Statement.RETURN_GENERATED_KEYS);
            ps.setString(1, orderNo);
            ps.setString(2, orderId);
            ps.setString(3, platformInstanceId);
            ps.setString(4, userNo);
            ps.setString(5, appId);
            ps.setString(6, appName);
            ps.setString(7, instanceName);
            ps.setString(8, userInfoJson);
            ps.setBigDecimal(9, amount);
            if (expireTime == null) {
                ps.setNull(10, java.sql.Types.BIGINT);
            } else {
                ps.setLong(10, expireTime);
            }
            ps.setString(11, status);
            ps.setLong(12, now);
            ps.setLong(13, now);
            return ps;
        }, keyHolder);
        Number key = keyHolder.getKey();
        return key == null ? 0L : key.longValue();
    }

    /** Activates a placeholder row created by an early signed platform entry. */
    public void activate(long id, String appId, String appName, String instanceName,
                         String userInfoJson, BigDecimal amount, Long expireTime, long now) {
        jdbc.update("UPDATE aix_instance SET app_id = ?, app_name = ?, instance_name = ?, "
                        + "user_info_json = ?, amount = ?, expire_time = ?, status = 'ACTIVE', updated_at = ? "
                        + "WHERE id = ? AND status = 'PENDING_PROVISION'",
                appId, appName, instanceName, userInfoJson, amount, expireTime, now, id);
    }

    /**
     * Canonicalises both order identifiers on an existing row. COALESCE keeps a value
     * already written by an earlier callback/entry instead of erasing it with null.
     */
    public void updateOrderIdentity(long id, String orderNo, String orderId, long now) {
        jdbc.update("UPDATE aix_instance SET platform_order_no = COALESCE(?, platform_order_no), "
                        + "platform_order_id = COALESCE(?, platform_order_id), updated_at = ? WHERE id = ?",
                orderNo, orderId, now, id);
    }

    /** Reconcile a placeholder tenant when the paid callback supplies the authoritative tenant. */
    public void reassignTenant(long id, String userNo, long now) {
        jdbc.update("UPDATE aix_instance SET platform_user_no = ?, updated_at = ? WHERE id = ?",
                userNo, now, id);
    }

    public void updateExpireTime(long id, Long expireTime, long now) {
        jdbc.update("UPDATE aix_instance SET expire_time = ?, updated_at = ? WHERE id = ?",
                expireTime, now, id);
    }

    public void deactivate(long id, long now) {
        jdbc.update("UPDATE aix_instance SET status = 'DEACTIVATED', updated_at = ? WHERE id = ?", now, id);
    }

    public void bindPlatformInstanceId(long id, String platformInstanceId, long now) {
        jdbc.update("UPDATE aix_instance SET platform_instance_id = ?, updated_at = ? "
                        + "WHERE id = ? AND platform_instance_id IS NULL",
                platformInstanceId, now, id);
    }

    private static Long getNullableLong(java.sql.ResultSet rs, String column) throws SQLException {
        long value = rs.getLong(column);
        return rs.wasNull() ? null : value;
    }

    private static <T> T first(List<T> values) {
        return values.isEmpty() ? null : values.get(0);
    }
}
