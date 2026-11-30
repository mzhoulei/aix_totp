package local.aix.totp.repository;

import local.aix.totp.model.AppSession;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class SessionRepository {
    private static final String COLUMNS =
            "token_hash, platform_user_no, instance_id, role, csrf_token, expires_at, created_at";

    private final JdbcTemplate jdbc;
    private final RowMapper<AppSession> mapper = (rs, row) -> new AppSession(
            rs.getString("token_hash"),
            rs.getString("platform_user_no"),
            (Long) rs.getObject("instance_id"),
            rs.getString("role"),
            rs.getString("csrf_token"),
            rs.getLong("expires_at"),
            rs.getLong("created_at"));

    public SessionRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(AppSession session) {
        jdbc.update("INSERT INTO aix_app_session(token_hash, platform_user_no, instance_id, role, "
                        + "csrf_token, expires_at, created_at) VALUES (?,?,?,?,?,?,?)",
                session.tokenHash(), session.platformUserNo(), session.instanceId(), session.role(),
                session.csrfToken(), session.expiresAt(), session.createdAt());
    }

    public AppSession findByTokenHash(String tokenHash) {
        List<AppSession> values = jdbc.query(
                "SELECT " + COLUMNS + " FROM aix_app_session WHERE token_hash = ?", mapper, tokenHash);
        return values.isEmpty() ? null : values.get(0);
    }

    public void deleteByTokenHash(String tokenHash) {
        jdbc.update("DELETE FROM aix_app_session WHERE token_hash = ?", tokenHash);
    }

    /** A new signed entry invalidates every prior session of that platform user. */
    public void deleteAllForUser(String userNo) {
        jdbc.update("DELETE FROM aix_app_session WHERE platform_user_no = ? AND role = 'USER'", userNo);
    }

    public void deleteByInstanceId(long instanceId) {
        jdbc.update("DELETE FROM aix_app_session WHERE instance_id = ?", instanceId);
    }

    public void deleteExpired(long now) {
        jdbc.update("DELETE FROM aix_app_session WHERE expires_at < ?", now);
    }
}
